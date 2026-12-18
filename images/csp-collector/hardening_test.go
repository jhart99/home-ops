package main

import (
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

// assertNoRawControlRunes fails if the exposition contains any raw control
// rune other than the '\n' line separators that structure the output.
func assertNoRawControlRunes(t *testing.T, out string) {
	t.Helper()
	for i, r := range out {
		if r == '\n' {
			continue
		}
		if r < 0x20 || r == 0x7f {
			t.Errorf("raw control rune U+%04X at byte %d in /metrics output", r, i)
		}
	}
}

// TestLabelControlCharHygiene (SEC-01/SEC-06/qa-001): CR, TAB, NUL and
// every other C0/DEL rune in label values is replaced with '.' before
// escaping, so /metrics stays single-line with no raw control bytes, while
// VictoriaLogs record fields keep the hostile value verbatim.
func TestLabelControlCharHygiene(t *testing.T) {
	// Handler path: controls ride in on attacker-controlled JSON fields.
	app, fake := newTestApp(t)
	hostileDirective := "script-src\rX\tY\x00Z"
	hostileURI := "https://cdn.example.com/\r\tx"
	body := reportingBatch(violationItem(t, map[string]any{
		"effective-directive": hostileDirective,
		"blocked-uri":         hostileURI,
	}))
	if rec := postIngest(t, app, "application/reports+json", body, appHeaders); rec.Code != 204 {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	records := fake.waitRecords(t, 1)
	if records[0].Directive != hostileDirective {
		t.Errorf("record directive = %q, want verbatim %q", records[0].Directive, hostileDirective)
	}
	if records[0].BlockedURIRaw != hostileURI {
		t.Errorf("record blocked_uri_raw = %q, want verbatim %q", records[0].BlockedURIRaw, hostileURI)
	}

	mrec := get(t, app, http.MethodGet, "/metrics")
	if mrec.Code != http.StatusOK {
		t.Fatalf("/metrics status = %d, want 200", mrec.Code)
	}
	out := mrec.Body.String()
	assertNoRawControlRunes(t, out)
	if strings.Contains(out, "\r") || strings.Contains(out, "\t") || strings.Contains(out, "\x00") {
		t.Errorf("exposition carries raw CR/TAB/NUL:\n%q", out)
	}
	// The directive label is sanitized to dots and lives on exactly one
	// well-formed sample line (no line-break injection).
	var found int
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, `directive="script-src.X.Y.Z"`) {
			continue
		}
		found++
		if !strings.HasPrefix(line, "csp_violations_total{") || !strings.HasSuffix(line, "} 1") {
			t.Errorf("hostile directive not on a single well-formed sample line: %q", line)
		}
	}
	if found != 1 {
		t.Errorf("sanitized directive appears on %d sample lines, want exactly 1", found)
	}

	// Direct label path: hostile controls in EVERY label value.
	m := newMetrics()
	m.violation("ap\x00p", "1", "scr\t\r\x00ipt", "https://ev\ril.example", "re\x00port")
	rendered := m.render()
	assertNoRawControlRunes(t, rendered)
	for _, want := range []string{
		`app="ap.p"`,
		`directive="scr...ipt"`,
		`blocked_origin="https://ev.il.example"`,
		`disposition="re.port"`,
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("rendered metrics missing %q:\n%s", want, rendered)
		}
	}
}

// TestMaxHeaderBytesConfig + TestHeaderTooLargeRejected (SEC-01): the
// server caps request headers at 16384 bytes instead of the 1MiB default.
func TestMaxHeaderBytesConfig(t *testing.T) {
	app, _ := newTestApp(t)
	srv := newServer(app.routes())
	if srv.MaxHeaderBytes != 16384 {
		t.Errorf("MaxHeaderBytes = %d, want 16384", srv.MaxHeaderBytes)
	}
	if srv.ReadHeaderTimeout == 0 {
		t.Error("ReadHeaderTimeout = 0, want a bounded value")
	}
}

func TestHeaderTooLargeRejected(t *testing.T) {
	app, _ := newTestApp(t)
	srv := newServer(app.routes())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go srv.Serve(ln)
	defer srv.Close()

	req, err := http.NewRequest(http.MethodGet, "http://"+ln.Addr().String()+"/healthz", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	// Well past 16384 even with the server's read slop.
	req.Header.Set("X-Big", strings.Repeat("a", 64*1024))
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request with oversized header should be rejected, got transport error: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Errorf("status = %d, want 431 (Request Header Fields Too Large)", resp.StatusCode)
	}
}

// TestAppHeaderValidation (SEC-01): X-CSP-App must be 1..64 chars of
// [a-z0-9._-]; anything else is treated exactly like a missing header.
func TestAppHeaderValidation(t *testing.T) {
	cases := []struct {
		name     string
		app      string
		accepted bool
	}{
		{"valid", "freshrss", true},
		{"valid-chars", "my.app_1-2", true},
		{"max-length-64", strings.Repeat("a", 64), true},
		{"over-length-65", strings.Repeat("a", 65), false},
		{"uppercase", "FreshRSS", false},
		{"embedded-space", "bad app", false},
		{"slash", "ns/app", false},
		{"empty", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app, fake := newTestApp(t)
			body := reportingBatch(violationItem(t, map[string]any{
				"effective-directive": "script-src",
				"blocked-uri":         "https://cdn.example.com/a.js",
			}))
			headers := hdr("X-CSP-App", tc.app, "X-CSP-Policy-Version", "1")
			if rec := postIngest(t, app, "application/reports+json", body, headers); rec.Code != 204 {
				t.Fatalf("status = %d, want 204", rec.Code)
			}
			if tc.accepted {
				records := fake.waitRecords(t, 1)
				if records[0].App != tc.app {
					t.Errorf("record app = %q, want %q", records[0].App, tc.app)
				}
				if got := app.metrics.ignoredCount("missing_app_header"); got != 0 {
					t.Errorf("ignored{missing_app_header} = %d, want 0", got)
				}
				if got := app.metrics.violationTotal(); got != 1 {
					t.Errorf("violations = %d, want 1", got)
				}
				return
			}
			if got := app.metrics.ignoredCount("missing_app_header"); got != 1 {
				t.Errorf("ignored{missing_app_header} = %d, want 1 (invalid header treated as missing)", got)
			}
			if got := app.metrics.violationTotal(); got != 0 {
				t.Errorf("violations = %d, want 0", got)
			}
			if records := fake.snapshot().records; len(records) != 0 {
				t.Errorf("shipped %d records, want 0", len(records))
			}
		})
	}
}

// TestPolicyVersionLengthCap (SEC-02): values longer than 16 bytes map to
// "unknown" regardless of strconv.Atoi's verdict, which closes the
// 100,001-char leading-zero passthrough verified by the security probe.
func TestPolicyVersionLengthCap(t *testing.T) {
	cases := []struct {
		name string
		pv   string
		want string
	}{
		{"16-char-integer", strings.Repeat("0", 15) + "1", strings.Repeat("0", 15) + "1"},
		{"17-char-integer", strings.Repeat("1", 17), "unknown"},
		{"100001-char-leading-zeros", strings.Repeat("0", 100000) + "1", "unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app, fake := newTestApp(t)
			body := reportingBatch(violationItem(t, map[string]any{
				"effective-directive": "script-src",
				"blocked-uri":         "https://cdn.example.com/a.js",
			}))
			headers := hdr("X-CSP-App", "freshrss", "X-CSP-Policy-Version", tc.pv)
			if rec := postIngest(t, app, "application/reports+json", body, headers); rec.Code != 204 {
				t.Fatalf("status = %d, want 204", rec.Code)
			}
			records := fake.waitRecords(t, 1)
			if records[0].PolicyVersion != tc.want {
				t.Errorf("policy_version = %q (len %d), want %q", records[0].PolicyVersion, len(records[0].PolicyVersion), tc.want)
			}
		})
	}
}

// TestRecordFieldCaps (SEC-03): body-derived record fields truncate to
// their contract caps on rune boundaries and stay valid UTF-8.
func TestRecordFieldCaps(t *testing.T) {
	t.Run("ascii-caps", func(t *testing.T) {
		app, fake := newTestApp(t)
		// Long host keeps msg over its 256 cap via a long origin label.
		longHost := strings.Repeat("o", 200) + ".example.com"
		fields := map[string]any{
			"effective-directive": strings.Repeat("d", 300),        // -> 128
			"blocked-uri":         "https://" + longHost + "/x.js", // origin feeds msg
			"document-uri":        strings.Repeat("u", 3000),       // -> 2048
			"original-policy":     strings.Repeat("p", 5000),       // -> 4096
			"sample":              strings.Repeat("s", 1000),       // -> 256
		}
		body := reportingBatch(violationItem(t, fields))
		if rec := postIngest(t, app, "application/reports+json", body, appHeaders); rec.Code != 204 {
			t.Fatalf("status = %d, want 204", rec.Code)
		}
		records := fake.waitRecords(t, 1)
		got := records[0]
		checks := []struct {
			name string
			val  string
			want int
		}{
			{"document_uri", got.DocumentURI, maxDocumentURILen},
			{"original_policy", got.OriginalPolicy, maxOriginalPolicyLen},
			{"script_sample", got.ScriptSample, maxSampleLen},
			{"directive", got.Directive, maxDirectiveLen},
			{"msg", got.Msg, maxMsgLen},
		}
		for _, c := range checks {
			if n := len([]rune(c.val)); n != c.want {
				t.Errorf("%s = %d runes, want %d", c.name, n, c.want)
			}
			if !utf8.ValidString(c.val) {
				t.Errorf("%s is not valid UTF-8 after truncation", c.name)
			}
		}
	})

	t.Run("blocked-uri-raw-cap", func(t *testing.T) {
		app, fake := newTestApp(t)
		body := reportingBatch(violationItem(t, map[string]any{
			"blocked-uri": strings.Repeat("b", 3000),
		}))
		if rec := postIngest(t, app, "application/reports+json", body, appHeaders); rec.Code != 204 {
			t.Fatalf("status = %d, want 204", rec.Code)
		}
		records := fake.waitRecords(t, 1)
		if n := len([]rune(records[0].BlockedURIRaw)); n != maxBlockedURIRawLen {
			t.Errorf("blocked_uri_raw = %d runes, want %d", n, maxBlockedURIRawLen)
		}
	})

	t.Run("rune-boundary", func(t *testing.T) {
		app, fake := newTestApp(t)
		body := reportingBatch(violationItem(t, map[string]any{
			"effective-directive": strings.Repeat("é", 200),  // -> 128 runes
			"document-uri":        strings.Repeat("é", 3000), // -> 2048 runes
			"blocked-uri":         "",
		}))
		if rec := postIngest(t, app, "application/reports+json", body, appHeaders); rec.Code != 204 {
			t.Fatalf("status = %d, want 204", rec.Code)
		}
		records := fake.waitRecords(t, 1)
		got := records[0]
		if n := len([]rune(got.Directive)); n != maxDirectiveLen {
			t.Errorf("directive = %d runes, want %d", n, maxDirectiveLen)
		}
		if n := len([]rune(got.DocumentURI)); n != maxDocumentURILen {
			t.Errorf("document_uri = %d runes, want %d", n, maxDocumentURILen)
		}
		if !utf8.ValidString(got.Directive) || !utf8.ValidString(got.DocumentURI) {
			t.Error("truncated fields are not valid UTF-8 (cut split a rune)")
		}
		if got.DocumentURI != strings.Repeat("é", maxDocumentURILen) {
			t.Error("document_uri head not preserved exactly")
		}
	})
}

var blockedOriginLabelRe = regexp.MustCompile(`blocked_origin="([^"]*)"`)

// countSeries returns the value of the csp_violations_total line carrying
// the given blocked_origin label value (0 when no such series exists).
func countSeries(t *testing.T, rendered, origin string) (lines int, value string) {
	t.Helper()
	for _, line := range strings.Split(rendered, "\n") {
		if !strings.HasPrefix(line, "csp_violations_total{") {
			continue
		}
		m := blockedOriginLabelRe.FindStringSubmatch(line)
		if m == nil || m[1] != origin {
			continue
		}
		lines++
		value = line[strings.LastIndex(line, " ")+1:]
	}
	return lines, value
}

// TestBlockedOriginCardinalityCap (SEC-04): per app, at most 500 distinct
// blocked_origin label values keep their own series across policy_versions;
// the 501st distinct origin aggregates into __other__ while the shipped
// record keeps the raw origin.
func TestBlockedOriginCardinalityCap(t *testing.T) {
	app, fake := newTestApp(t)
	origin := func(i int) string { return fmt.Sprintf("https://cdn%03d.example.com", i) }

	for i := 1; i <= 501; i++ {
		pv := "1"
		if i > 400 { // the cap spans policy_versions, not per-version
			pv = "2"
		}
		body := reportingBatch(violationItem(t, map[string]any{
			"effective-directive": "script-src",
			"blocked-uri":         fmt.Sprintf("https://cdn%03d.example.com/a.js", i),
		}))
		headers := hdr("X-CSP-App", "freshrss", "X-CSP-Policy-Version", pv)
		if rec := postIngest(t, app, "application/reports+json", body, headers); rec.Code != 204 {
			t.Fatalf("origin %d: status = %d, want 204", i, rec.Code)
		}
	}
	records := fake.waitRecords(t, 501)
	if n := len(records); n != 501 {
		t.Fatalf("shipped %d records, want 501", n)
	}
	// The record side keeps the raw origin: no __other__ ever ships.
	if records[500].BlockedOrigin != origin(501) {
		t.Errorf("501st record origin = %q, want raw %q", records[500].BlockedOrigin, origin(501))
	}
	for i, r := range records {
		if r.BlockedOrigin == otherOriginLabel {
			t.Errorf("record %d shipped aggregate label %q", i, otherOriginLabel)
		}
	}

	rendered := get(t, app, http.MethodGet, "/metrics").Body.String()
	assertNoRawControlRunes(t, rendered)

	// Exactly one __other__ series beyond the 500 real origin series.
	lines, value := countSeries(t, rendered, otherOriginLabel)
	if lines != 1 {
		t.Errorf("__other__ series count = %d, want exactly 1", lines)
	}
	if value != "1" {
		t.Errorf("__other__ series value = %q, want 1 (only the 501st origin)", value)
	}
	for i := 1; i <= 500; i++ {
		lines, value := countSeries(t, rendered, origin(i))
		if lines != 1 {
			t.Errorf("origin %d series count = %d, want 1", i, lines)
		}
		if value != "1" {
			t.Errorf("origin %d series value = %q, want 1", i, value)
		}
	}
	// 501 distinct blocked_origin label values in total: 500 real + __other__.
	seen := map[string]bool{}
	violationLines := 0
	for _, line := range strings.Split(rendered, "\n") {
		if !strings.HasPrefix(line, "csp_violations_total{") {
			continue
		}
		violationLines++
		m := blockedOriginLabelRe.FindStringSubmatch(line)
		if m == nil {
			t.Fatalf("violation line without blocked_origin label: %q", line)
		}
		seen[m[1]] = true
	}
	if len(seen) != maxOriginsPerApp+1 {
		t.Errorf("distinct blocked_origin label values = %d, want %d", len(seen), maxOriginsPerApp+1)
	}
	if violationLines != maxOriginsPerApp+1 {
		t.Errorf("csp_violations_total series = %d, want %d", violationLines, maxOriginsPerApp+1)
	}

	// The 502nd distinct origin folds into the existing __other__ series.
	body := reportingBatch(violationItem(t, map[string]any{
		"effective-directive": "script-src",
		"blocked-uri":         "https://cdn502.example.com/a.js",
	}))
	headers := hdr("X-CSP-App", "freshrss", "X-CSP-Policy-Version", "2")
	if rec := postIngest(t, app, "application/reports+json", body, headers); rec.Code != 204 {
		t.Fatalf("502nd origin: status = %d, want 204", rec.Code)
	}
	_ = fake.waitRecords(t, 502)
	rendered = get(t, app, http.MethodGet, "/metrics").Body.String()
	lines, value = countSeries(t, rendered, otherOriginLabel)
	if lines != 1 || value != "2" {
		t.Errorf("after 502nd origin: __other__ lines=%d value=%q, want lines=1 value=2", lines, value)
	}
}

// TestCardinalityCapConcurrent exercises the per-app origin cap from
// concurrent request paths; the mutex-guarded bookkeeping must neither
// race nor admit more than maxOriginsPerApp+1 distinct label values.
func TestCardinalityCapConcurrent(t *testing.T) {
	m := newMetrics()
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				m.violation("app", "1", "script-src", fmt.Sprintf("https://h%d-%d.example", g, i), "report")
			}
		}(g)
	}
	wg.Wait()

	rendered := m.render()
	seen := map[string]bool{}
	for _, line := range strings.Split(rendered, "\n") {
		if !strings.HasPrefix(line, "csp_violations_total{") {
			continue
		}
		m := blockedOriginLabelRe.FindStringSubmatch(line)
		if m == nil {
			t.Fatalf("violation line without blocked_origin label: %q", line)
		}
		seen[m[1]] = true
	}
	if len(seen) != maxOriginsPerApp+1 {
		t.Errorf("distinct blocked_origin label values = %d, want %d", len(seen), maxOriginsPerApp+1)
	}
	if !seen[otherOriginLabel] {
		t.Error("aggregate __other__ series missing")
	}
}

// TestContentTypeStrict (qa-002): only application/reports+json and
// application/csp-report are accepted (media type parsed, parameters
// ignored); every other content type is 204 + ignored{malformed} for both
// legacy and batch shapes.
func TestContentTypeStrict(t *testing.T) {
	batch := reportingBatch(violationItem(t, map[string]any{
		"effective-directive": "script-src",
		"blocked-uri":         "https://cdn.example.com/a.js",
	}))
	legacy := `{"csp-report":{"effective-directive":"style-src","blocked-uri":"https://cdn.example.com/s.css"}}`

	cases := []struct {
		name          string
		contentType   string
		body          string
		wantRecords   int
		wantMalformed uint64
	}{
		{"batch-plain", "application/reports+json", batch, 1, 0},
		{"batch-with-params", "application/reports+json; charset=utf-8", batch, 1, 0},
		{"legacy-plain", "application/csp-report", legacy, 1, 0},
		{"legacy-with-params", "application/csp-report; charset=UTF-8", legacy, 1, 0},
		{"batch-as-text-plain", "text/plain", batch, 0, 1},
		{"legacy-as-text-plain", "text/plain", legacy, 0, 1},
		{"legacy-as-application-json", "application/json", legacy, 0, 1},
		{"batch-as-form", "application/x-www-form-urlencoded", batch, 0, 1},
		{"missing-content-type", "", batch, 0, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app, fake := newTestApp(t)
			rec := postIngest(t, app, tc.contentType, tc.body, appHeaders)
			if rec.Code != 204 {
				t.Fatalf("status = %d, want 204", rec.Code)
			}
			if got := app.metrics.ignoredCount("malformed"); got != tc.wantMalformed {
				t.Errorf("ignored{malformed} = %d, want %d", got, tc.wantMalformed)
			}
			if got := app.metrics.violationTotal(); got != uint64(tc.wantRecords) {
				t.Errorf("violations = %d, want %d", got, tc.wantRecords)
			}
			if tc.wantRecords > 0 {
				if n := len(fake.waitRecords(t, tc.wantRecords)); n != tc.wantRecords {
					t.Errorf("shipped %d records, want %d", n, tc.wantRecords)
				}
			} else if n := len(fake.snapshot().records); n != 0 {
				t.Errorf("shipped %d records, want 0", n)
			}
		})
	}
}

// TestNullBodyMalformed (qa-003): a batch item with "body": null or no
// body at all is ignored{malformed}, never a violation record.
func TestNullBodyMalformed(t *testing.T) {
	t.Run("explicit-null", func(t *testing.T) {
		app, fake := newTestApp(t)
		body := reportingBatch(`{"type":"csp-violation","body":null}`)
		if rec := postIngest(t, app, "application/reports+json", body, appHeaders); rec.Code != 204 {
			t.Fatalf("status = %d, want 204", rec.Code)
		}
		if got := app.metrics.ignoredCount("malformed"); got != 1 {
			t.Errorf("ignored{malformed} = %d, want 1", got)
		}
		if got := app.metrics.violationTotal(); got != 0 {
			t.Errorf("violations = %d, want 0 (null body is not a violation)", got)
		}
		if n := len(fake.snapshot().records); n != 0 {
			t.Errorf("shipped %d records, want 0", n)
		}
	})

	t.Run("missing-body", func(t *testing.T) {
		app, fake := newTestApp(t)
		body := reportingBatch(`{"type":"csp-violation"}`)
		if rec := postIngest(t, app, "application/reports+json", body, appHeaders); rec.Code != 204 {
			t.Fatalf("status = %d, want 204", rec.Code)
		}
		if got := app.metrics.ignoredCount("malformed"); got != 1 {
			t.Errorf("ignored{malformed} = %d, want 1", got)
		}
		if got := app.metrics.violationTotal(); got != 0 {
			t.Errorf("violations = %d, want 0", got)
		}
		if n := len(fake.snapshot().records); n != 0 {
			t.Errorf("shipped %d records, want 0", n)
		}
	})

	t.Run("mixed-batch", func(t *testing.T) {
		app, fake := newTestApp(t)
		valid := violationItem(t, map[string]any{
			"effective-directive": "script-src",
			"blocked-uri":         "https://cdn.example.com/a.js",
		})
		body := reportingBatch(valid, `{"type":"csp-violation","body":null}`)
		if rec := postIngest(t, app, "application/reports+json", body, appHeaders); rec.Code != 204 {
			t.Fatalf("status = %d, want 204", rec.Code)
		}
		records := fake.waitRecords(t, 1)
		if len(records) != 1 {
			t.Fatalf("shipped %d records, want exactly 1", len(records))
		}
		if records[0].Directive != "script-src" {
			t.Errorf("directive = %q, want script-src", records[0].Directive)
		}
		if got := app.metrics.ignoredCount("malformed"); got != 1 {
			t.Errorf("ignored{malformed} = %d, want 1", got)
		}
		if got := app.metrics.violationTotal(); got != 1 {
			t.Errorf("violations = %d, want 1", got)
		}
	})
}
