package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeAppsConfig(t *testing.T, dir, content string) string {
	t.Helper()
	p := filepath.Join(dir, "apps.json")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write apps.json: %v", err)
	}
	return p
}

func TestAppsRegistryAllowlistResolution(t *testing.T) {
	dir := t.TempDir()
	cfgPath := writeAppsConfig(t, dir, `{
		"default_app": "envoy-baseline",
		"default_policy_version": "1",
		"hosts": {
			"freshrss.rnatr.com": {"app": "freshrss", "policy_version": "3"},
			"immich.rnatr.com":   {"app": "immich",   "policy_version": "2"}
		}
	}`)
	reg, err := newAppsRegistry(cfgPath)
	if err != nil {
		t.Fatalf("newAppsRegistry: %v", err)
	}
	app, fake := newTestApp(t)
	app.registry = reg

	// 1. Shared route (X-CSP-App: envoy-baseline) resolves allowlisted host via document-uri.
	body := reportingBatch(
		violationItem(t, map[string]any{
			"effective-directive": "img-src",
			"blocked-uri":         "https://cdn.example.com/a.png",
			"document-uri":        "https://FRESHRSS.RNATR.COM/i/?a=1",
		}),
		// Unlisted host falls back to default_app (never becomes its own label).
		violationItem(t, map[string]any{
			"effective-directive": "script-src",
			"blocked-uri":         "https://evil.example.net/x.js",
			"document-uri":        "https://attacker-spoof-12345.example/page",
		}),
	)
	sharedHdrs := hdr("X-CSP-App", "envoy-baseline", "X-CSP-Policy-Version", "1")
	if rec := postIngest(t, app, "application/reports+json", body, sharedHdrs); rec.Code != 204 {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	records := fake.waitRecords(t, 2)
	if records[0].App != "freshrss" || records[0].PolicyVersion != "3" {
		t.Errorf("record[0] = %s/v%s, want freshrss/v3", records[0].App, records[0].PolicyVersion)
	}
	if records[1].App != "envoy-baseline" || records[1].PolicyVersion != "1" {
		t.Errorf("record[1] = %s/v%s, want envoy-baseline/v1", records[1].App, records[1].PolicyVersion)
	}

	// 2. Legacy application/csp-report without X-CSP-App resolves via Origin fallback when document-uri is empty.
	legacy := `{"csp-report":{"effective-directive":"style-src","blocked-uri":"https://cdn.example.com/s.css"}}`
	originHdrs := hdr("Origin", "https://immich.rnatr.com")
	if rec := postIngest(t, app, "application/csp-report", legacy, originHdrs); rec.Code != 204 {
		t.Fatalf("legacy status = %d, want 204", rec.Code)
	}
	records = fake.waitRecords(t, 3)
	if records[2].App != "immich" || records[2].PolicyVersion != "2" {
		t.Errorf("record[2] = %s/v%s, want immich/v2", records[2].App, records[2].PolicyVersion)
	}

	// 3. Explicit per-app X-CSP-App header (legacy route) takes precedence over allowlist.
	explicitHdrs := hdr("X-CSP-App", "custom-route", "X-CSP-Policy-Version", "7")
	single := reportingBatch(violationItem(t, map[string]any{
		"effective-directive": "img-src",
		"blocked-uri":         "https://cdn.example.com/b.png",
		"document-uri":        "https://freshrss.rnatr.com/",
	}))
	if rec := postIngest(t, app, "application/reports+json", single, explicitHdrs); rec.Code != 204 {
		t.Fatalf("explicit status = %d, want 204", rec.Code)
	}
	records = fake.waitRecords(t, 4)
	if records[3].App != "custom-route" || records[3].PolicyVersion != "7" {
		t.Errorf("record[3] = %s/v%s, want custom-route/v7", records[3].App, records[3].PolicyVersion)
	}

	// 4. Invalid non-empty X-CSP-App still fails closed (SEC-01).
	badHdrs := hdr("X-CSP-App", "INVALID UPPER")
	if rec := postIngest(t, app, "application/reports+json", single, badHdrs); rec.Code != 204 {
		t.Fatalf("bad header status = %d, want 204", rec.Code)
	}
	if got := app.metrics.ignoredCount("missing_app_header"); got != 1 {
		t.Errorf("ignored{missing_app_header} = %d, want 1", got)
	}
}

func TestAppsRegistryNoDefaultDropsUnlisted(t *testing.T) {
	dir := t.TempDir()
	cfgPath := writeAppsConfig(t, dir, `{
		"hosts": {
			"freshrss.rnatr.com": {"app": "freshrss", "policy_version": "3"}
		}
	}`)
	reg, err := newAppsRegistry(cfgPath)
	if err != nil {
		t.Fatalf("newAppsRegistry: %v", err)
	}
	app, fake := newTestApp(t)
	app.registry = reg

	body := reportingBatch(violationItem(t, map[string]any{
		"effective-directive": "script-src",
		"blocked-uri":         "https://cdn.example.com/x.js",
		"document-uri":        "https://unlisted.rnatr.com/",
	}))
	if rec := postIngest(t, app, "application/reports+json", body, nil); rec.Code != 204 {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	if got := app.metrics.ignoredCount("missing_app_header"); got != 1 {
		t.Errorf("ignored{missing_app_header} = %d, want 1", got)
	}
	if n := len(fake.snapshot().records); n != 0 {
		t.Errorf("shipped %d records, want 0", n)
	}
}

func TestAppsRegistryHotReloadAndInvalidRetention(t *testing.T) {
	dir := t.TempDir()
	cfgPath := writeAppsConfig(t, dir, `{
		"default_app": "envoy-baseline",
		"default_policy_version": "1",
		"hosts": {
			"freshrss.rnatr.com": {"app": "freshrss", "policy_version": "3"}
		}
	}`)
	now := fixedTime
	reg, err := newAppsRegistryWithClock(cfgPath, 5*time.Second, func() time.Time { return now })
	if err != nil {
		t.Fatalf("newAppsRegistryWithClock: %v", err)
	}

	// Update config with bumped version and new host; advance clock past statInterval.
	writeAppsConfig(t, dir, `{
		"default_app": "envoy-baseline",
		"default_policy_version": "1",
		"hosts": {
			"freshrss.rnatr.com": {"app": "freshrss", "policy_version": "4"},
			"hermes.rnatr.com":   {"app": "hermes",   "policy_version": "1"}
		}
	}`)
	future := now.Add(10 * time.Second)
	if err := os.Chtimes(cfgPath, future, future); err != nil {
		t.Fatalf("chtimes: %v", err)
	}
	now = future

	snap := reg.snapshot()
	if app, pv, ok := snap.resolveHost("https://freshrss.rnatr.com/", ""); !ok || app != "freshrss" || pv != "4" {
		t.Errorf("after reload freshrss = (%q,%q,%v), want (freshrss,4,true)", app, pv, ok)
	}
	if app, pv, ok := snap.resolveHost("https://hermes.rnatr.com/chat", ""); !ok || app != "hermes" || pv != "1" {
		t.Errorf("after reload hermes = (%q,%q,%v), want (hermes,1,true)", app, pv, ok)
	}

	// Corrupt JSON on disk must keep the last valid snapshot.
	writeAppsConfig(t, dir, `{not valid json`)
	future2 := now.Add(10 * time.Second)
	if err := os.Chtimes(cfgPath, future2, future2); err != nil {
		t.Fatalf("chtimes 2: %v", err)
	}
	now = future2

	snap2 := reg.snapshot()
	if app, pv, ok := snap2.resolveHost("https://freshrss.rnatr.com/", ""); !ok || app != "freshrss" || pv != "4" {
		t.Errorf("after corrupt reload freshrss = (%q,%q,%v), want previous snapshot (freshrss,4,true)", app, pv, ok)
	}
}

func TestParseAppsFileValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		json string
	}{
		{"bad-json", `{`},
		{"bad-default-app", `{"default_app":"BAD UPPER"}`},
		{"bad-host-key", `{"hosts":{"https://with-scheme":{"app":"a","policy_version":"1"}}}`},
		{"bad-host-app", `{"hosts":{"a.example":{"app":"BAD","policy_version":"1"}}}`},
		{"bad-policy-version", `{"hosts":{"a.example":{"app":"a","policy_version":"abc"}}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseAppsFile([]byte(tc.json)); err == nil {
				t.Errorf("parseAppsFile(%s) succeeded, want error", tc.name)
			}
		})
	}
}
