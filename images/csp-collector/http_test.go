package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// TestVector12_BatchTwoViolations: a reports+json array with two
// csp-violation items yields exactly two shipped records.
func TestVector12_BatchTwoViolations(t *testing.T) {
	app, fake := newTestApp(t)
	body := reportingBatch(
		violationItem(t, map[string]any{
			"effective-directive": "script-src",
			"blocked-uri":         "https://cdn.example.com/a.js",
			"document-uri":        "https://app.example.com/page",
		}),
		violationItem(t, map[string]any{
			"effective-directive": "img-src",
			"blocked-uri":         "https://tracker.example.net/pixel.gif",
			"document-uri":        "https://app.example.com/page",
		}),
	)
	rec := postIngest(t, app, "application/reports+json", body, appHeaders)
	if rec.Code != 204 {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	records := fake.waitRecords(t, 2)
	if len(records) != 2 {
		t.Fatalf("shipped %d records, want exactly 2", len(records))
	}
	if records[0].Directive != "script-src" || records[1].Directive != "img-src" {
		t.Errorf("directives = %q, %q; want script-src, img-src", records[0].Directive, records[1].Directive)
	}
	if got := app.metrics.violationTotal(); got != 2 {
		t.Errorf("csp_violations_total = %d, want 2", got)
	}
	for _, r := range records {
		if r.App != "freshrss" || r.PolicyVersion != "1" {
			t.Errorf("record attribution = %s/%s, want freshrss/1", r.App, r.PolicyVersion)
		}
	}
}

// TestVector13_WrongTypeIgnored: batch items that are not csp-violation are
// counted as ignored{reason="wrong_type"} and never recorded.
func TestVector13_WrongTypeIgnored(t *testing.T) {
	app, fake := newTestApp(t)
	body := reportingBatch(`{"type":"deprecation","body":{"x":"y"}}`)
	rec := postIngest(t, app, "application/reports+json", body, appHeaders)
	if rec.Code != 204 {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	if got := app.metrics.ignoredCount("wrong_type"); got != 1 {
		t.Errorf("ignored{wrong_type} = %d, want 1", got)
	}
	if got := app.metrics.violationTotal(); got != 0 {
		t.Errorf("violations recorded = %d, want 0", got)
	}
	if records := fake.snapshot().records; len(records) != 0 {
		t.Errorf("shipped %d records, want 0", len(records))
	}
}

// TestVector14_LegacyCspReport: an application/csp-report body with the
// "csp-report" key unwraps to a single record.
func TestVector14_LegacyCspReport(t *testing.T) {
	app, fake := newTestApp(t)
	body := `{"csp-report":{"effective-directive":"style-src","blocked-uri":"https://cdn.example.com/s.css","document-uri":"https://app.example.com/","original-policy":"style-src 'self'","disposition":"enforce","sample":"body{color:red}"}}`
	rec := postIngest(t, app, "application/csp-report", body, appHeaders)
	if rec.Code != 204 {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	records := fake.waitRecords(t, 1)
	if len(records) != 1 {
		t.Fatalf("shipped %d records, want exactly 1", len(records))
	}
	got := records[0]
	if got.Directive != "style-src" {
		t.Errorf("directive = %q, want style-src", got.Directive)
	}
	if got.BlockedOrigin != "https://cdn.example.com" {
		t.Errorf("origin = %q, want https://cdn.example.com", got.BlockedOrigin)
	}
	if got.OriginalPolicy != "style-src 'self'" {
		t.Errorf("original_policy = %q, want verbatim", got.OriginalPolicy)
	}
	if got.Disposition != "enforce" {
		t.Errorf("disposition = %q, want enforce", got.Disposition)
	}
	if got.ScriptSample != "body{color:red}" {
		t.Errorf("script_sample = %q, want body{color:red}", got.ScriptSample)
	}
}

// TestVector15_MalformedJSON: unparseable payloads are acknowledged with 204
// and counted as ignored{reason="malformed"}.
func TestVector15_MalformedJSON(t *testing.T) {
	app, fake := newTestApp(t)
	cases := []struct {
		contentType string
		body        string
	}{
		{"application/reports+json", `{"type":"csp-violation","body":{`}, // truncated object
		{"application/reports+json", `not json at all`},                  // garbage
		{"application/reports+json", `[{"type":`},                        // truncated array
		{"application/csp-report", `{"nope":1}`},                         // legacy wrapper without csp-report key
	}
	for _, tc := range cases {
		rec := postIngest(t, app, tc.contentType, tc.body, appHeaders)
		if rec.Code != 204 {
			t.Errorf("body %q: status = %d, want 204", tc.body, rec.Code)
		}
	}
	if got := app.metrics.ignoredCount("malformed"); got != uint64(len(cases)) {
		t.Errorf("ignored{malformed} = %d, want %d", got, len(cases))
	}
	if got := app.metrics.violationTotal(); got != 0 {
		t.Errorf("violations recorded = %d, want 0", got)
	}
	if records := fake.snapshot().records; len(records) != 0 {
		t.Errorf("shipped %d records, want 0", len(records))
	}
}

// TestVector16_BodyTooLarge413: payloads over 262144 bytes get 413, both via
// the early Content-Length gate and via the capped read (chunked bodies).
func TestVector16_BodyTooLarge413(t *testing.T) {
	app, fake := newTestApp(t)
	oversized := strings.Repeat("x", maxBodyBytes+1)

	// Content-Length declared up front (httptest sets it from the reader).
	req := newIngestRequest(t, "application/reports+json", oversized, appHeaders)
	rec := serve(app, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("content-length path: status = %d, want 413", rec.Code)
	}

	// Chunked body: no usable Content-Length, the read cap must catch it.
	req = newIngestRequest(t, "application/reports+json", oversized, appHeaders)
	req.ContentLength = -1
	rec = serve(app, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("capped-read path: status = %d, want 413", rec.Code)
	}

	if got := app.metrics.violationTotal(); got != 0 {
		t.Errorf("violations recorded = %d, want 0", got)
	}
	if records := fake.snapshot().records; len(records) != 0 {
		t.Errorf("shipped %d records, want 0", len(records))
	}
}

// TestVector16b_BodyBoundaryExact262144 (qa-005): the exact 262144-byte
// body is accepted (204), while the 262145-byte side is covered by
// TestVector16 above.
func TestVector16b_BodyBoundaryExact262144(t *testing.T) {
	app, fake := newTestApp(t)

	// Valid batch padded with spaces to exactly maxBodyBytes -> 204 + record.
	base := reportingBatch(violationItem(t, map[string]any{
		"effective-directive": "script-src",
		"blocked-uri":         "https://cdn.example.com/a.js",
	}))
	if len(base) > maxBodyBytes {
		t.Fatalf("base batch %d bytes, exceeds cap", len(base))
	}
	exact := base + strings.Repeat(" ", maxBodyBytes-len(base))
	if len(exact) != maxBodyBytes {
		t.Fatalf("body = %d bytes, want exactly %d", len(exact), maxBodyBytes)
	}
	rec := postIngest(t, app, "application/reports+json", exact, appHeaders)
	if rec.Code != 204 {
		t.Errorf("valid 262144-byte body: status = %d, want 204", rec.Code)
	}
	if records := fake.waitRecords(t, 1); len(records) != 1 {
		t.Errorf("shipped %d records, want 1", len(records))
	}

	// Junk padded to exactly 262144 -> still 204 + ignored{malformed}.
	junk := "not json at all" + strings.Repeat(" ", maxBodyBytes-len("not json at all"))
	if len(junk) != maxBodyBytes {
		t.Fatalf("junk body = %d bytes, want exactly %d", len(junk), maxBodyBytes)
	}
	rec = postIngest(t, app, "application/reports+json", junk, appHeaders)
	if rec.Code != 204 {
		t.Errorf("junk 262144-byte body: status = %d, want 204", rec.Code)
	}
	if got := app.metrics.ignoredCount("malformed"); got != 1 {
		t.Errorf("ignored{malformed} = %d, want 1", got)
	}
	if got := app.metrics.violationTotal(); got != 1 {
		t.Errorf("violations = %d, want 1", got)
	}
}

// TestVector17_MissingAppHeader: no X-CSP-App means no attribution, so the
// report is dropped, counted, and still acknowledged with 204.
func TestVector17_MissingAppHeader(t *testing.T) {
	app, fake := newTestApp(t)
	body := reportingBatch(violationItem(t, map[string]any{
		"effective-directive": "script-src",
		"blocked-uri":         "https://cdn.example.com/a.js",
	}))
	rec := postIngest(t, app, "application/reports+json", body, hdr("X-CSP-Policy-Version", "1"))
	if rec.Code != 204 {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	if got := app.metrics.ignoredCount("missing_app_header"); got != 1 {
		t.Errorf("ignored{missing_app_header} = %d, want 1", got)
	}
	if got := app.metrics.violationTotal(); got != 0 {
		t.Errorf("violations recorded = %d, want 0", got)
	}
	if rendered := app.metrics.render(); strings.Contains(rendered, "csp_violations_total{") {
		t.Errorf("metrics expose violation rows despite missing app header:\n%s", rendered)
	}
	if records := fake.snapshot().records; len(records) != 0 {
		t.Errorf("shipped %d records, want 0", len(records))
	}
}

// TestVector18_PolicyVersionParsing: "3" passes through, "abc" and a missing
// header both become "unknown".
func TestVector18_PolicyVersionParsing(t *testing.T) {
	cases := []struct {
		name    string
		headers map[string]string
		want    string
	}{
		{"integer", hdr("X-CSP-App", "freshrss", "X-CSP-Policy-Version", "3"), "3"},
		{"non-integer", hdr("X-CSP-App", "freshrss", "X-CSP-Policy-Version", "abc"), "unknown"},
		{"missing", hdr("X-CSP-App", "freshrss"), "unknown"},
	}
	app, fake := newTestApp(t)
	for _, tc := range cases {
		body := reportingBatch(violationItem(t, map[string]any{
			"effective-directive": "script-src",
			"blocked-uri":         "https://cdn.example.com/a.js",
		}))
		if rec := postIngest(t, app, "application/reports+json", body, tc.headers); rec.Code != 204 {
			t.Fatalf("%s: status = %d, want 204", tc.name, rec.Code)
		}
	}
	records := fake.waitRecords(t, len(cases))
	for i, tc := range cases {
		if records[i].PolicyVersion != tc.want {
			t.Errorf("%s: policy_version = %q, want %q", tc.name, records[i].PolicyVersion, tc.want)
		}
	}
}

// TestVector19_RecordFieldSet: the shipped record has EXACTLY the eleven
// contract fields, with the example msg format and timestamp layout.
func TestVector19_RecordFieldSet(t *testing.T) {
	app, fake := newTestApp(t)
	body := reportingBatch(violationItem(t, map[string]any{
		"effective-directive": "script-src",
		"violated-directive":  "script-src 'self'",
		"blocked-uri":         "https://cdn.example.com/lib.js",
		"document-uri":        "https://app.example.com/page",
		"original-policy":     "script-src 'self'",
		"disposition":         "report",
		"sample":              "console.log(1)",
	}))
	if rec := postIngest(t, app, "application/reports+json", body, appHeaders); rec.Code != 204 {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	records := fake.waitRecords(t, 1)

	raw, err := json.Marshal(records[0])
	if err != nil {
		t.Fatalf("marshal record: %v", err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("unmarshal record: %v", err)
	}
	want := map[string]bool{
		"timestamp":       true,
		"app":             true,
		"policy_version":  true,
		"directive":       true,
		"blocked_origin":  true,
		"blocked_uri_raw": true,
		"document_uri":    true,
		"script_sample":   true,
		"original_policy": true,
		"disposition":     true,
		"msg":             true,
	}
	if len(fields) != len(want) {
		t.Errorf("record has %d fields, want %d: %v", len(fields), len(want), fields)
	}
	for key := range want {
		if _, ok := fields[key]; !ok {
			t.Errorf("record missing field %q", key)
		}
	}
	for key := range fields {
		if !want[key] {
			t.Errorf("record has unexpected field %q", key)
		}
	}

	if records[0].Timestamp != "2026-12-18T15:04:05Z" {
		t.Errorf("timestamp = %q, want 2026-12-18T15:04:05Z", records[0].Timestamp)
	}
	if records[0].Msg != "freshrss v1 script-src <- https://cdn.example.com" {
		t.Errorf("msg = %q, want \"freshrss v1 script-src <- https://cdn.example.com\"", records[0].Msg)
	}
	if records[0].BlockedURIRaw != "https://cdn.example.com/lib.js" {
		t.Errorf("blocked_uri_raw = %q, want verbatim", records[0].BlockedURIRaw)
	}
}

// TestVector20_MetricsFamilies: /metrics exposes all three families with
// HELP and TYPE lines.
func TestVector20_MetricsFamilies(t *testing.T) {
	app, _ := newTestApp(t)

	// Generate one violation so the counter family has a sample row.
	body := reportingBatch(violationItem(t, map[string]any{
		"effective-directive": "script-src",
		"blocked-uri":         "https://cdn.example.com/a.js",
	}))
	if rec := postIngest(t, app, "application/reports+json", body, appHeaders); rec.Code != 204 {
		t.Fatalf("status = %d, want 204", rec.Code)
	}

	rec := get(t, app, http.MethodGet, "/metrics")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	rendered := rec.Body.String()
	for _, want := range []string{
		"# HELP csp_violations_total ",
		"# TYPE csp_violations_total counter",
		"csp_violations_total{app=\"freshrss\",policy_version=\"1\",directive=\"script-src\",blocked_origin=\"https://cdn.example.com\",disposition=\"unknown\"} 1",
		"# HELP csp_reports_ignored_total ",
		"# TYPE csp_reports_ignored_total counter",
		"# HELP csp_ship_failures_total ",
		"# TYPE csp_ship_failures_total counter",
		"csp_ship_failures_total 0",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("/metrics missing %q; got:\n%s", want, rendered)
		}
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("Content-Type = %q, want text/plain", ct)
	}
}

// TestVector21_DispositionAndScriptSample: disposition passes through report/
// enforce and defaults to "unknown" (case-insensitive lookalikes included);
// script_sample truncates at 256 chars. Also asserts the metric LABEL
// carries the disposition values (qa-005).
func TestVector21_DispositionAndScriptSample(t *testing.T) {
	cases := []struct {
		name        string
		fields      map[string]any
		wantDisp    string
		wantSample  string
		sampleIsCut bool
	}{
		{
			name:     "report",
			fields:   map[string]any{"disposition": "report"},
			wantDisp: "report",
		},
		{
			name:     "enforce",
			fields:   map[string]any{"disposition": "enforce"},
			wantDisp: "enforce",
		},
		{
			name:     "missing",
			fields:   map[string]any{},
			wantDisp: "unknown",
		},
		{
			name:     "empty-string",
			fields:   map[string]any{"disposition": ""},
			wantDisp: "unknown",
		},
		{
			name:     "upper-report",
			fields:   map[string]any{"disposition": "REPORT"},
			wantDisp: "unknown",
		},
		{
			name:     "title-report",
			fields:   map[string]any{"disposition": "Report"},
			wantDisp: "unknown",
		},
		{
			name:     "other",
			fields:   map[string]any{"disposition": "reportonly"},
			wantDisp: "unknown",
		},
		{
			name:        "sample-truncated",
			fields:      map[string]any{"sample": strings.Repeat("a", 300)},
			wantDisp:    "unknown",
			wantSample:  strings.Repeat("a", 256),
			sampleIsCut: true,
		},
		{
			name:        "sample-1000",
			fields:      map[string]any{"sample": strings.Repeat("a", 1000)},
			wantDisp:    "unknown",
			wantSample:  strings.Repeat("a", 256),
			sampleIsCut: true,
		},
		{
			name:       "sample-absent",
			fields:     map[string]any{},
			wantDisp:   "unknown",
			wantSample: "",
		},
	}
	app, fake := newTestApp(t)
	for _, tc := range cases {
		body := reportingBatch(violationItem(t, tc.fields))
		if rec := postIngest(t, app, "application/reports+json", body, appHeaders); rec.Code != 204 {
			t.Fatalf("%s: status = %d, want 204", tc.name, rec.Code)
		}
	}
	records := fake.waitRecords(t, len(cases))
	for i, tc := range cases {
		if records[i].Disposition != tc.wantDisp {
			t.Errorf("%s: disposition = %q, want %q", tc.name, records[i].Disposition, tc.wantDisp)
		}
		if records[i].ScriptSample != tc.wantSample {
			t.Errorf("%s: script_sample length = %d, want %d", tc.name, len(records[i].ScriptSample), len(tc.wantSample))
		}
		if tc.sampleIsCut && len([]rune(records[i].ScriptSample)) != 256 {
			t.Errorf("%s: script_sample = %d runes, want 256", tc.name, len([]rune(records[i].ScriptSample)))
		}
	}

	// The metric LABEL must carry the same disposition values: report/enforce
	// pass through, everything else collapses to unknown (8 of the 10 cases).
	mrec := get(t, app, http.MethodGet, "/metrics")
	if mrec.Code != http.StatusOK {
		t.Fatalf("/metrics status = %d, want 200", mrec.Code)
	}
	rendered := mrec.Body.String()
	for _, want := range []string{
		`disposition="report"} 1`,
		`disposition="enforce"} 1`,
		`disposition="unknown"} 8`,
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("/metrics missing %q; got:\n%s", want, rendered)
		}
	}
}

// TestRoutingMethodsAndPaths pins the method/path matrix: 404 for unknown
// paths, 405 for wrong verbs on known paths, 200 for health endpoints.
func TestRoutingMethodsAndPaths(t *testing.T) {
	app, _ := newTestApp(t)

	cases := []struct {
		method string
		path   string
		want   int
	}{
		{http.MethodGet, "/ingest", http.StatusMethodNotAllowed},
		{http.MethodDelete, "/ingest", http.StatusMethodNotAllowed},
		{http.MethodPost, "/nope", http.StatusNotFound},
		{http.MethodGet, "/", http.StatusNotFound},
		{http.MethodGet, "/healthz", http.StatusOK},
		{http.MethodGet, "/readyz", http.StatusOK},
		{http.MethodGet, "/metrics", http.StatusOK},
		{http.MethodPost, "/healthz", http.StatusMethodNotAllowed},
	}
	for _, tc := range cases {
		rec := get(t, app, tc.method, tc.path)
		if rec.Code != tc.want {
			t.Errorf("%s %s: status = %d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
	}

	body := get(t, app, http.MethodGet, "/healthz")
	if strings.TrimSpace(body.Body.String()) == "" {
		t.Error("/healthz body is empty, want plain text")
	}
}
