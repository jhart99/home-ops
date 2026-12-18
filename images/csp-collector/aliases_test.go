package main

import (
	"strings"
	"testing"
)

// TestAlias_ChromiumCamelCaseBatch: a Chromium-shaped Reporting API batch
// (camelCase keys: documentURL, blockedURL, violatedDirective,
// effectiveDirective, originalPolicy, sample, disposition) maps every
// field into the shipped Record instead of collapsing to unknown/unknown.
// The second item omits effectiveDirective so camelCase violatedDirective
// must feed Directive on its own.
func TestAlias_ChromiumCamelCaseBatch(t *testing.T) {
	app, fake := newTestApp(t)
	full := violationItem(t, map[string]any{
		"effectiveDirective": "script-src-elem",
		"violatedDirective":  "script-src-elem 'self'",
		"blockedURL":         "https://cdn.example.com/a.js",
		"documentURL":        "https://app.example.com/page",
		"originalPolicy":     "script-src-elem 'self'",
		"disposition":        "report",
		"sample":             "console.log(1)",
	})
	violatedOnly := violationItem(t, map[string]any{
		"violatedDirective": "style-src 'self'",
		"blockedURL":        "https://cdn.example.com/s.css",
		"documentURL":       "https://app.example.com/page",
	})
	body := reportingBatch(full, violatedOnly)
	if rec := postIngest(t, app, "application/reports+json", body, appHeaders); rec.Code != 204 {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	records := fake.waitRecords(t, 2)
	if len(records) != 2 {
		t.Fatalf("shipped %d records, want exactly 2", len(records))
	}

	got := records[0]
	if got.Directive != "script-src-elem" {
		t.Errorf("directive = %q, want script-src-elem (effectiveDirective)", got.Directive)
	}
	if got.BlockedURIRaw != "https://cdn.example.com/a.js" {
		t.Errorf("blocked_uri_raw = %q, want blockedURL value", got.BlockedURIRaw)
	}
	if got.BlockedOrigin != "https://cdn.example.com" {
		t.Errorf("blocked_origin = %q, want https://cdn.example.com", got.BlockedOrigin)
	}
	if got.DocumentURI != "https://app.example.com/page" {
		t.Errorf("document_uri = %q, want documentURL value", got.DocumentURI)
	}
	if got.OriginalPolicy != "script-src-elem 'self'" {
		t.Errorf("original_policy = %q, want originalPolicy value", got.OriginalPolicy)
	}
	if got.Disposition != "report" {
		t.Errorf("disposition = %q, want report", got.Disposition)
	}
	if got.ScriptSample != "console.log(1)" {
		t.Errorf("script_sample = %q, want sample value", got.ScriptSample)
	}
	if got.App != "freshrss" || got.PolicyVersion != "1" {
		t.Errorf("attribution = %s/%s, want freshrss/1", got.App, got.PolicyVersion)
	}
	if records[1].Directive != "style-src" {
		t.Errorf("directive = %q, want style-src from violatedDirective", records[1].Directive)
	}
	if records[1].DocumentURI != "https://app.example.com/page" {
		t.Errorf("document_uri = %q, want documentURL value", records[1].DocumentURI)
	}
	if got := app.metrics.violationTotal(); got != 2 {
		t.Errorf("csp_violations_total = %d, want 2", got)
	}
}

// TestAlias_FirefoxURICaps: Firefox/Safari-style documentURI/blockedURI
// (capital URI) keys map; so do the lowercase "Uri" variants listed in
// the alias contract.
func TestAlias_FirefoxURICaps(t *testing.T) {
	app, fake := newTestApp(t)
	capsItem := violationItem(t, map[string]any{
		"effective-directive": "img-src",
		"blockedURI":          "https://tracker.example.net/pixel.gif",
		"documentURI":         "https://app.example.com/page",
	})
	uriItem := violationItem(t, map[string]any{
		"effective-directive": "font-src",
		"blockedUri":          "https://cdn.example.com/font.woff2",
		"documentUri":         "https://app.example.com/other",
	})
	body := reportingBatch(capsItem, uriItem)
	if rec := postIngest(t, app, "application/reports+json", body, appHeaders); rec.Code != 204 {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	records := fake.waitRecords(t, 2)
	if len(records) != 2 {
		t.Fatalf("shipped %d records, want exactly 2", len(records))
	}
	if records[0].Directive != "img-src" {
		t.Errorf("directive = %q, want img-src", records[0].Directive)
	}
	if records[0].BlockedURIRaw != "https://tracker.example.net/pixel.gif" {
		t.Errorf("blocked_uri_raw = %q, want blockedURI value", records[0].BlockedURIRaw)
	}
	if records[0].BlockedOrigin != "https://tracker.example.net" {
		t.Errorf("blocked_origin = %q, want https://tracker.example.net", records[0].BlockedOrigin)
	}
	if records[0].DocumentURI != "https://app.example.com/page" {
		t.Errorf("document_uri = %q, want documentURI value", records[0].DocumentURI)
	}
	if records[1].BlockedURIRaw != "https://cdn.example.com/font.woff2" {
		t.Errorf("blocked_uri_raw = %q, want blockedUri value", records[1].BlockedURIRaw)
	}
	if records[1].DocumentURI != "https://app.example.com/other" {
		t.Errorf("document_uri = %q, want documentUri value", records[1].DocumentURI)
	}
}

// TestAlias_HyphenatedUnchanged: the spec-hyphenated key family (legacy
// report-uri and pre-existing behavior) maps all seven fields exactly as
// before the alias widening.
func TestAlias_HyphenatedUnchanged(t *testing.T) {
	app, fake := newTestApp(t)
	body := reportingBatch(violationItem(t, map[string]any{
		"effective-directive": "script-src",
		"violated-directive":  "script-src 'self'",
		"blocked-uri":         "https://cdn.example.com/lib.js",
		"document-uri":        "https://app.example.com/page",
		"original-policy":     "script-src 'self'",
		"disposition":         "enforce",
		"sample":              "console.log(1)",
	}))
	if rec := postIngest(t, app, "application/reports+json", body, appHeaders); rec.Code != 204 {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	records := fake.waitRecords(t, 1)
	got := records[0]
	if got.Directive != "script-src" {
		t.Errorf("directive = %q, want script-src", got.Directive)
	}
	if got.BlockedURIRaw != "https://cdn.example.com/lib.js" {
		t.Errorf("blocked_uri_raw = %q, want verbatim", got.BlockedURIRaw)
	}
	if got.BlockedOrigin != "https://cdn.example.com" {
		t.Errorf("blocked_origin = %q, want https://cdn.example.com", got.BlockedOrigin)
	}
	if got.DocumentURI != "https://app.example.com/page" {
		t.Errorf("document_uri = %q, want verbatim", got.DocumentURI)
	}
	if got.OriginalPolicy != "script-src 'self'" {
		t.Errorf("original_policy = %q, want verbatim", got.OriginalPolicy)
	}
	if got.Disposition != "enforce" {
		t.Errorf("disposition = %q, want enforce", got.Disposition)
	}
	if got.ScriptSample != "console.log(1)" {
		t.Errorf("script_sample = %q, want verbatim", got.ScriptSample)
	}
}

// TestAlias_ScriptSampleKey: the legacy "script-sample" spelling feeds
// script_sample, and the 256-rune cap still applies to it.
func TestAlias_ScriptSampleKey(t *testing.T) {
	app, fake := newTestApp(t)
	body := reportingBatch(violationItem(t, map[string]any{
		"blocked-uri":   "https://cdn.example.com/a.js",
		"script-sample": strings.Repeat("s", 300),
	}))
	if rec := postIngest(t, app, "application/reports+json", body, appHeaders); rec.Code != 204 {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	records := fake.waitRecords(t, 1)
	got := records[0]
	if got.ScriptSample != strings.Repeat("s", maxSampleLen) {
		t.Errorf("script_sample = %d runes, want %d (cap applies to script-sample)",
			len([]rune(got.ScriptSample)), maxSampleLen)
	}
	if !strings.HasPrefix(got.ScriptSample, "ssss") {
		t.Errorf("script_sample = %q, want script-sample value", got.ScriptSample)
	}
}

// TestAlias_HyphenatedWins: when both key families are present and
// non-empty, the spec-hyphenated value wins for every field; an empty
// spec value falls through to the camelCase alias.
func TestAlias_HyphenatedWins(t *testing.T) {
	app, fake := newTestApp(t)
	both := violationItem(t, map[string]any{
		"effective-directive": "script-src",
		"effectiveDirective":  "img-src",
		"violated-directive":  "script-src 'self'",
		"violatedDirective":   "img-src 'self'",
		"blocked-uri":         "https://cdn.example.com/a.js",
		"blockedURL":          "https://evil.example.net/x.js",
		"blockedURI":          "https://other.example.org/y.js",
		"document-uri":        "https://app.example.com/page",
		"documentURL":         "https://wrong.example.com/page",
		"documentURI":         "https://wrong.example.com/uri",
		"original-policy":     "script-src 'self'",
		"originalPolicy":      "img-src 'self'",
		"disposition":         "enforce",
		"sample":              "spec-sample",
		"script-sample":       "legacy-sample",
		"scriptSample":        "camel-sample",
	})
	// Empty spec values fall through to the next non-empty alias.
	fallthroughItem := violationItem(t, map[string]any{
		"effective-directive": "",
		"effectiveDirective":  "font-src",
		"blocked-uri":         "",
		"blockedURL":          "https://cdn.example.com/f.woff2",
		"sample":              "",
		"script-sample":       "fallback-sample",
	})
	body := reportingBatch(both, fallthroughItem)
	if rec := postIngest(t, app, "application/reports+json", body, appHeaders); rec.Code != 204 {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	records := fake.waitRecords(t, 2)
	if len(records) != 2 {
		t.Fatalf("shipped %d records, want exactly 2", len(records))
	}

	got := records[0]
	if got.Directive != "script-src" {
		t.Errorf("directive = %q, want hyphenated effective-directive to win", got.Directive)
	}
	if got.BlockedURIRaw != "https://cdn.example.com/a.js" {
		t.Errorf("blocked_uri_raw = %q, want hyphenated blocked-uri to win", got.BlockedURIRaw)
	}
	if got.DocumentURI != "https://app.example.com/page" {
		t.Errorf("document_uri = %q, want hyphenated document-uri to win", got.DocumentURI)
	}
	if got.OriginalPolicy != "script-src 'self'" {
		t.Errorf("original_policy = %q, want hyphenated original-policy to win", got.OriginalPolicy)
	}
	if got.Disposition != "enforce" {
		t.Errorf("disposition = %q, want enforce", got.Disposition)
	}
	if got.ScriptSample != "spec-sample" {
		t.Errorf("script_sample = %q, want sample to beat script-sample/scriptSample", got.ScriptSample)
	}

	ft := records[1]
	if ft.Directive != "font-src" {
		t.Errorf("empty spec key: directive = %q, want font-src from effectiveDirective", ft.Directive)
	}
	if ft.BlockedURIRaw != "https://cdn.example.com/f.woff2" {
		t.Errorf("empty spec key: blocked_uri_raw = %q, want blockedURL value", ft.BlockedURIRaw)
	}
	if ft.ScriptSample != "fallback-sample" {
		t.Errorf("empty spec key: script_sample = %q, want script-sample value", ft.ScriptSample)
	}
}
