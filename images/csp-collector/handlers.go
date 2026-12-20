package main

import (
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Record field caps (SEC-03): body-derived strings are truncated on rune
// boundaries before shipping/labeling so one 256 KiB report cannot grow the
// queue, batch marshalling, or metric label values without bound.
const (
	maxDocumentURILen    = 2048
	maxBlockedURIRawLen  = 2048
	maxOriginalPolicyLen = 4096
	maxDirectiveLen      = 128
	maxMsgLen            = 256
	maxSampleLen         = 256
	// maxPolicyVersionLen bounds X-CSP-Policy-Version: values longer than
	// this cannot be integers issued by the edge and become "unknown"
	// (SEC-02: defeats the 100,001-char leading-zero Atoi passthrough).
	maxPolicyVersionLen = 16
	// maxAppIDLen bounds X-CSP-App used as a metric label / record field
	// (SEC-01).
	maxAppIDLen = 64
)

// appIDRe is the X-CSP-App charset contract: [a-z0-9._-], 1..maxAppIDLen.
// Anything else (uppercase, spaces, empty, oversized) is treated as a
// missing header.
var appIDRe = regexp.MustCompile(`^[a-z0-9._-]{1,` + strconv.Itoa(maxAppIDLen) + `}$`)

// application wires the HTTP handlers to metrics, optional hostname allowlist
// registry, and the shipping queue.
type application struct {
	metrics  *metrics
	shipper  *shipper
	registry *appsRegistry
	now      func() time.Time
}

// batchItem is one element of a Reporting API (application/reports+json)
// batch. Body is a pointer so an explicit "body":null (or a missing body)
// is distinguishable from a zero-valued report (qa-003).
type batchItem struct {
	Type string      `json:"type"`
	Body *reportBody `json:"body"`
}

// reportBody carries every report field the collector consumes. The JSON
// tags name the spec-hyphenated (legacy) spelling; UnmarshalJSON below
// additionally accepts the key families real browsers actually send over
// the Reporting API (Chromium camelCase, Firefox/Safari URI-caps, legacy
// script-sample).
type reportBody struct {
	EffectiveDirective string `json:"effective-directive"`
	ViolatedDirective  string `json:"violated-directive"`
	BlockedURI         string `json:"blocked-uri"`
	DocumentURI        string `json:"document-uri"`
	OriginalPolicy     string `json:"original-policy"`
	Disposition        string `json:"disposition"`
	Sample             string `json:"sample"`
}

// Accepted JSON key families per field, in precedence order: the
// spec-hyphenated form first (it wins when a payload carries both
// families and both are non-empty), then Chromium's camelCase Reporting
// API keys, then Firefox/Safari URI-caps variants, then the legacy
// script-sample spellings of "sample".
var (
	effectiveDirectiveKeys = []string{"effective-directive", "effectiveDirective"}
	violatedDirectiveKeys  = []string{"violated-directive", "violatedDirective"}
	blockedURIKeys         = []string{"blocked-uri", "blockedURL", "blockedURI", "blockedUri"}
	documentURIKeys        = []string{"document-uri", "documentURL", "documentURI", "documentUri"}
	originalPolicyKeys     = []string{"original-policy", "originalPolicy"}
	dispositionKeys        = []string{"disposition"}
	sampleKeys             = []string{"sample", "script-sample", "scriptSample"}
)

// UnmarshalJSON decodes a report body from any key family real browsers
// emit instead of only the hyphenated spec keys (INPUT-SIDE parse
// widening; everything downstream is unchanged). For each field the first
// alias in precedence order carrying a non-empty string wins, so the
// hyphenated spec key beats every lookalike when both are present. A
// present alias whose value is not a JSON string fails the parse, which
// surfaces as ignored{malformed} exactly like the struct parser did for
// a mistyped spec key. JSON null under an alias is treated as absent.
func (b *reportBody) UnmarshalJSON(data []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	var err error
	if b.EffectiveDirective, err = firstNonEmpty(fields, effectiveDirectiveKeys); err != nil {
		return err
	}
	if b.ViolatedDirective, err = firstNonEmpty(fields, violatedDirectiveKeys); err != nil {
		return err
	}
	if b.BlockedURI, err = firstNonEmpty(fields, blockedURIKeys); err != nil {
		return err
	}
	if b.DocumentURI, err = firstNonEmpty(fields, documentURIKeys); err != nil {
		return err
	}
	if b.OriginalPolicy, err = firstNonEmpty(fields, originalPolicyKeys); err != nil {
		return err
	}
	if b.Disposition, err = firstNonEmpty(fields, dispositionKeys); err != nil {
		return err
	}
	if b.Sample, err = firstNonEmpty(fields, sampleKeys); err != nil {
		return err
	}
	return nil
}

// firstNonEmpty returns the first alias present in fields whose value is a
// non-empty JSON string. Absent aliases and JSON null are skipped; an
// alias present with a non-string value returns the decode error.
func firstNonEmpty(fields map[string]json.RawMessage, aliases []string) (string, error) {
	for _, key := range aliases {
		raw, ok := fields[key]
		if !ok {
			continue
		}
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return "", fmt.Errorf("report field %q: %w", key, err)
		}
		if s != "" {
			return s, nil
		}
	}
	return "", nil
}

func (a *application) routes() http.Handler {
	mux := http.NewServeMux()
	// Method-aware patterns give 405 for wrong verbs on known paths and 404
	// for everything else, per the API contract.
	mux.HandleFunc("POST /ingest", a.handleIngest)
	mux.HandleFunc("GET /metrics", a.handleMetrics)
	mux.HandleFunc("GET /healthz", a.handleHealth)
	mux.HandleFunc("GET /readyz", a.handleHealth)
	return mux
}

// handleIngest accepts a Reporting API batch or a legacy csp-report document.
// Every non-413 outcome is 204, including silently dropped payloads.
func (a *application) handleIngest(w http.ResponseWriter, r *http.Request) {
	// Cheap Content-Length gate first so oversized payloads are rejected
	// before we read them.
	if r.ContentLength > maxBodyBytes {
		http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
		return
	}
	// Cap the read regardless: chunked bodies report ContentLength -1.
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		a.metrics.ignore("malformed")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if len(body) > maxBodyBytes {
		http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
		return
	}

	// X-CSP-App / X-CSP-Policy-Version are set (and client values overwritten)
	// by Envoy Gateway at the edge. When an appsRegistry is mounted
	// (APPS_CONFIG_PATH) and the request arrived via the shared collector
	// route (missing X-CSP-App or X-CSP-App == default_app), each report's
	// hostname is matched against the trusted ConfigMap allowlist before
	// falling back to default_app. Invalid non-empty X-CSP-App headers always
	// fail closed (SEC-01).
	rawApp := r.Header.Get("X-CSP-App")
	if rawApp != "" && !appIDRe.MatchString(rawApp) {
		a.metrics.ignore("missing_app_header")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	snap := a.registry.snapshot()
	useAllowlist := snap != nil && (rawApp == "" || (snap.defaultApp != "" && rawApp == snap.defaultApp))
	if !useAllowlist && rawApp == "" {
		a.metrics.ignore("missing_app_header")
		w.WriteHeader(http.StatusNoContent)
		return
	}

	headerPV := policyVersionFrom(r.Header.Get("X-CSP-Policy-Version"))
	fallbackHost := extractHost(r.Header.Get("Origin"))
	if fallbackHost == "" {
		fallbackHost = extractHost(r.Header.Get("Referer"))
	}
	fallbackApp := rawApp
	fallbackPV := headerPV
	if fallbackApp == "" && snap != nil && snap.defaultApp != "" {
		fallbackApp = snap.defaultApp
		fallbackPV = snap.defaultPolicyVersion
	}

	recordWithAttribution := func(b reportBody) {
		if !useAllowlist {
			a.record(rawApp, headerPV, b)
			return
		}
		if resolvedApp, resolvedPV, ok := snap.resolveHost(b.DocumentURI, fallbackHost); ok {
			a.record(resolvedApp, resolvedPV, b)
			return
		}
		if fallbackApp == "" {
			a.metrics.ignore("missing_app_header")
			return
		}
		a.record(fallbackApp, fallbackPV, b)
	}

	// Only the two contract content types are accepted; anything else
	// (including parameters-stripped lookalikes) is 204 + ignored{malformed}
	// for both legacy and batch shapes (qa-002).
	kind, ok := parseContentType(r.Header.Get("Content-Type"))
	if !ok {
		a.metrics.ignore("malformed")
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if kind == "legacy" {
		report, ok := unwrapLegacy(body)
		if !ok {
			a.metrics.ignore("malformed")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		recordWithAttribution(report)
		w.WriteHeader(http.StatusNoContent)
		return
	}

	var items []batchItem
	if err := json.Unmarshal(body, &items); err != nil {
		a.metrics.ignore("malformed")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	for _, item := range items {
		if item.Type != "csp-violation" {
			a.metrics.ignore("wrong_type")
			continue
		}
		// body:null / missing body is not a violation record (qa-003).
		if item.Body == nil {
			a.metrics.ignore("malformed")
			continue
		}
		recordWithAttribution(*item.Body)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *application) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprint(w, a.metrics.render())
}

func (a *application) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintln(w, "ok")
}

// record normalizes one report and, unless it is dropped as noise, counts and
// queues it for shipping. Body-derived fields are truncated to their
// contract caps on rune boundaries (SEC-03); the shipped strings keep
// everything else verbatim.
func (a *application) record(appID, policyVersion string, b reportBody) {
	if isNoise(b.BlockedURI) {
		a.metrics.ignore("noise_scheme")
		return
	}

	directive := truncateRunes(resolveDirective(b), maxDirectiveLen)
	blockedOrigin := resolveBlockedOrigin(b.BlockedURI, b.DocumentURI)
	disposition := resolveDisposition(b.Disposition)
	sample := truncateRunes(b.Sample, maxSampleLen)

	rec := Record{
		Timestamp:      a.now().UTC().Format(time.RFC3339),
		App:            appID,
		PolicyVersion:  policyVersion,
		Directive:      directive,
		BlockedOrigin:  blockedOrigin,
		BlockedURIRaw:  truncateRunes(b.BlockedURI, maxBlockedURIRawLen),
		DocumentURI:    truncateRunes(b.DocumentURI, maxDocumentURILen),
		ScriptSample:   sample,
		OriginalPolicy: truncateRunes(b.OriginalPolicy, maxOriginalPolicyLen),
		Disposition:    disposition,
		Msg: truncateRunes(
			fmt.Sprintf("%s v%s %s <- %s", appID, policyVersion, directive, blockedOrigin),
			maxMsgLen),
	}

	a.metrics.violation(appID, policyVersion, directive, blockedOrigin, disposition)
	a.shipper.enqueue(rec)
}

// parseContentType accepts ONLY the two contract media types, parsed with
// parameters (e.g. ";charset=utf-8") ignored and case normalized. Anything
// else - missing, malformed, text/plain, application/json - is rejected so
// both legacy and batch shapes fail closed identically (qa-002).
func parseContentType(contentType string) (kind string, ok bool) {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return "", false
	}
	switch strings.ToLower(mediaType) {
	case "application/reports+json":
		return "batch", true
	case "application/csp-report":
		return "legacy", true
	}
	return "", false
}

// unwrapLegacy extracts the report nested under the "csp-report" key of a
// legacy application/csp-report document. Returns false when the key is
// missing or not an object.
func unwrapLegacy(body []byte) (reportBody, bool) {
	var wrapper map[string]json.RawMessage
	if err := json.Unmarshal(body, &wrapper); err != nil {
		return reportBody{}, false
	}
	raw, ok := wrapper["csp-report"]
	if !ok {
		return reportBody{}, false
	}
	var report reportBody
	if err := json.Unmarshal(raw, &report); err != nil {
		return reportBody{}, false
	}
	return report, true
}

// policyVersionFrom passes an integer header value through verbatim and maps
// anything else (including a missing header) to "unknown". The length cap
// bounds the label/field regardless of what strconv.Atoi accepts (SEC-02:
// a 100,001-char leading-zero string parses as an int but is not a
// plausible edge-issued version).
func policyVersionFrom(header string) string {
	if header == "" || len(header) > maxPolicyVersionLen {
		return "unknown"
	}
	if _, err := strconv.Atoi(header); err != nil {
		return "unknown"
	}
	return header
}
