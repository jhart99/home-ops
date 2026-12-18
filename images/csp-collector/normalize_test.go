package main

import (
	"testing"
)

// TestVector01_NoiseSchemesDropped covers all six browser-internal schemes:
// each report is dropped and counted as ignored{reason="noise_scheme"}.
func TestVector01_NoiseSchemesDropped(t *testing.T) {
	schemes := []string{
		"chrome-extension:",
		"moz-extension:",
		"safari-extension:",
		"safari-web-extension:",
		"about:",
		"webkit-masked-url:",
	}
	app, fake := newTestApp(t)

	for _, scheme := range schemes {
		t.Run(scheme, func(t *testing.T) {
			body := reportingBatch(violationItem(t, map[string]any{
				"blocked-uri":        scheme + "abc/x.js",
				"document-uri":       "https://app.example.com/page",
				"violated-directive": "script-src",
			}))
			rec := postIngest(t, app, "application/reports+json", body, appHeaders)
			if rec.Code != 204 {
				t.Fatalf("status = %d, want 204", rec.Code)
			}
		})
	}

	if got := app.metrics.ignoredCount("noise_scheme"); got != uint64(len(schemes)) {
		t.Errorf("ignored{noise_scheme} = %d, want %d", got, len(schemes))
	}
	if got := app.metrics.violationTotal(); got != 0 {
		t.Errorf("violations recorded = %d, want 0", got)
	}
	if records := fake.snapshot().records; len(records) != 0 {
		t.Errorf("shipped %d records, want 0", len(records))
	}
}

// TestVector02_EffectiveDirectiveWins: effective-directive takes precedence
// over violated-directive.
func TestVector02_EffectiveDirectiveWins(t *testing.T) {
	app, fake := newTestApp(t)
	body := reportingBatch(violationItem(t, map[string]any{
		"effective-directive": "script-src-elem",
		"violated-directive":  "style-src 'self'",
		"blocked-uri":         "https://cdn.example.com/x.js",
	}))
	if rec := postIngest(t, app, "application/reports+json", body, appHeaders); rec.Code != 204 {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	records := fake.waitRecords(t, 1)
	if records[0].Directive != "script-src-elem" {
		t.Errorf("directive = %q, want script-src-elem", records[0].Directive)
	}
}

// TestVector03_ViolatedDirectiveFirstToken: with no effective-directive, the
// first whitespace token of violated-directive is used.
func TestVector03_ViolatedDirectiveFirstToken(t *testing.T) {
	app, fake := newTestApp(t)
	body := reportingBatch(violationItem(t, map[string]any{
		"violated-directive": "style-src 'self'",
		"blocked-uri":        "https://cdn.example.com/x.css",
	}))
	if rec := postIngest(t, app, "application/reports+json", body, appHeaders); rec.Code != 204 {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	records := fake.waitRecords(t, 1)
	if records[0].Directive != "style-src" {
		t.Errorf("directive = %q, want style-src", records[0].Directive)
	}
}

// TestVector03b_BothDirectivesEmpty: no effective-directive and no
// violated-directive resolve to "unknown".
func TestVector03b_BothDirectivesEmpty(t *testing.T) {
	app, fake := newTestApp(t)
	body := reportingBatch(violationItem(t, map[string]any{
		"blocked-uri": "https://cdn.example.com/x.js",
	}))
	if rec := postIngest(t, app, "application/reports+json", body, appHeaders); rec.Code != 204 {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	records := fake.waitRecords(t, 1)
	if records[0].Directive != "unknown" {
		t.Errorf("directive = %q, want unknown", records[0].Directive)
	}
}

// TestVector04_InlineAndEval: blocked-uri "inline" maps to unsafe-inline and
// "eval" maps to unsafe-eval.
func TestVector04_InlineAndEval(t *testing.T) {
	cases := []struct {
		blocked string
		want    string
	}{
		{"inline", "unsafe-inline"},
		{"eval", "unsafe-eval"},
	}
	app, fake := newTestApp(t)
	for _, tc := range cases {
		body := reportingBatch(violationItem(t, map[string]any{
			"blocked-uri":         tc.blocked,
			"effective-directive": "script-src",
			"document-uri":        "https://app.example.com/page",
		}))
		if rec := postIngest(t, app, "application/reports+json", body, appHeaders); rec.Code != 204 {
			t.Fatalf("blocked-uri %q: status = %d, want 204", tc.blocked, rec.Code)
		}
	}
	records := fake.waitRecords(t, len(cases))
	for i, tc := range cases {
		if records[i].BlockedOrigin != tc.want {
			t.Errorf("blocked-uri %q -> origin %q, want %q", tc.blocked, records[i].BlockedOrigin, tc.want)
		}
	}
}

// TestVector05_SchemeOnlyBlockedURIs: data:, blob: and filesystem: URIs keep
// only the bare scheme with colon.
func TestVector05_SchemeOnlyBlockedURIs(t *testing.T) {
	cases := []struct {
		blocked string
		want    string
	}{
		{"data:image/png;base64,x", "data:"},
		{"blob:https://app.example.com/uuid", "blob:"},
		{"filesystem:https://app.example.com/persistent/x", "filesystem:"},
	}
	app, fake := newTestApp(t)
	for _, tc := range cases {
		body := reportingBatch(violationItem(t, map[string]any{
			"blocked-uri": tc.blocked,
		}))
		if rec := postIngest(t, app, "application/reports+json", body, appHeaders); rec.Code != 204 {
			t.Fatalf("blocked-uri %q: status = %d, want 204", tc.blocked, rec.Code)
		}
	}
	records := fake.waitRecords(t, len(cases))
	for i, tc := range cases {
		if records[i].BlockedOrigin != tc.want {
			t.Errorf("blocked-uri %q -> origin %q, want %q", tc.blocked, records[i].BlockedOrigin, tc.want)
		}
	}
}

// TestVector06_PathQueryFragmentStripped: only scheme://host survives.
func TestVector06_PathQueryFragmentStripped(t *testing.T) {
	app, fake := newTestApp(t)
	body := reportingBatch(violationItem(t, map[string]any{
		"blocked-uri": "https://cdn.example.com/lib/x.js?v=1#f",
	}))
	if rec := postIngest(t, app, "application/reports+json", body, appHeaders); rec.Code != 204 {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	records := fake.waitRecords(t, 1)
	if records[0].BlockedOrigin != "https://cdn.example.com" {
		t.Errorf("origin = %q, want https://cdn.example.com", records[0].BlockedOrigin)
	}
	if records[0].BlockedURIRaw != "https://cdn.example.com/lib/x.js?v=1#f" {
		t.Errorf("blocked_uri_raw = %q, want verbatim input", records[0].BlockedURIRaw)
	}
}

// TestVector07_NonDefaultPortKept: :8443 is not a default port and stays.
func TestVector07_NonDefaultPortKept(t *testing.T) {
	app, fake := newTestApp(t)
	body := reportingBatch(violationItem(t, map[string]any{
		"blocked-uri": "https://cdn.example.com:8443/x.js",
	}))
	if rec := postIngest(t, app, "application/reports+json", body, appHeaders); rec.Code != 204 {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	records := fake.waitRecords(t, 1)
	if records[0].BlockedOrigin != "https://cdn.example.com:8443" {
		t.Errorf("origin = %q, want https://cdn.example.com:8443", records[0].BlockedOrigin)
	}
}

// TestVector08_DefaultPortDropped: http :80 is the default and disappears.
func TestVector08_DefaultPortDropped(t *testing.T) {
	app, fake := newTestApp(t)
	body := reportingBatch(violationItem(t, map[string]any{
		"blocked-uri": "http://cdn.example.com:80/x.js",
	}))
	if rec := postIngest(t, app, "application/reports+json", body, appHeaders); rec.Code != 204 {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	records := fake.waitRecords(t, 1)
	if records[0].BlockedOrigin != "http://cdn.example.com" {
		t.Errorf("origin = %q, want http://cdn.example.com", records[0].BlockedOrigin)
	}
}

// TestVector09_SelfOrigin: a blocked-uri on the document's own origin is
// reported as "self".
func TestVector09_SelfOrigin(t *testing.T) {
	app, fake := newTestApp(t)
	body := reportingBatch(violationItem(t, map[string]any{
		"blocked-uri":  "https://app.example.com/a.js",
		"document-uri": "https://app.example.com/page",
	}))
	if rec := postIngest(t, app, "application/reports+json", body, appHeaders); rec.Code != 204 {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	records := fake.waitRecords(t, 1)
	if records[0].BlockedOrigin != "self" {
		t.Errorf("origin = %q, want self", records[0].BlockedOrigin)
	}
}

// TestVector10_EmptyAndUnparseableBlockedURI: empty -> "unknown", garbage ->
// "invalid".
func TestVector10_EmptyAndUnparseableBlockedURI(t *testing.T) {
	cases := []struct {
		name    string
		blocked string
		want    string
	}{
		{"empty", "", "unknown"},
		{"missing", "", "unknown"},
		{"unparseable", "ht!tp://::", "invalid"},
	}
	app, fake := newTestApp(t)
	posted := 0
	for _, tc := range cases {
		fields := map[string]any{}
		if tc.name != "missing" {
			fields["blocked-uri"] = tc.blocked
		}
		body := reportingBatch(violationItem(t, fields))
		if rec := postIngest(t, app, "application/reports+json", body, appHeaders); rec.Code != 204 {
			t.Fatalf("%s: status = %d, want 204", tc.name, rec.Code)
		}
		posted++
	}
	records := fake.waitRecords(t, posted)
	if records[0].BlockedOrigin != "unknown" {
		t.Errorf("empty blocked-uri -> %q, want unknown", records[0].BlockedOrigin)
	}
	if records[1].BlockedOrigin != "unknown" {
		t.Errorf("missing blocked-uri -> %q, want unknown", records[1].BlockedOrigin)
	}
	if records[2].BlockedOrigin != "invalid" {
		t.Errorf("unparseable blocked-uri -> %q, want invalid", records[2].BlockedOrigin)
	}
}

// TestVector11_HostLowercased: uppercase hosts normalize to lowercase.
func TestVector11_HostLowercased(t *testing.T) {
	app, fake := newTestApp(t)
	body := reportingBatch(violationItem(t, map[string]any{
		"blocked-uri": "https://EXAMPLE.COM/X",
	}))
	if rec := postIngest(t, app, "application/reports+json", body, appHeaders); rec.Code != 204 {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	records := fake.waitRecords(t, 1)
	if records[0].BlockedOrigin != "https://example.com" {
		t.Errorf("origin = %q, want https://example.com", records[0].BlockedOrigin)
	}
}
