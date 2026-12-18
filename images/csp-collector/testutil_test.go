package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fixedTime makes Record timestamps deterministic ("2026-12-18T15:04:05Z").
var fixedTime = time.Date(2026, 12, 18, 15, 4, 5, 0, time.UTC)

// fakeVL is a stand-in VictoriaLogs insert endpoint recording every POST:
// path, raw query, raw body, and the parsed JSON-lines records.
type fakeVL struct {
	mu      sync.Mutex
	records []Record
	paths   []string
	queries []string
	bodies  []string
	srv     *httptest.Server
}

func newFakeVL(t *testing.T) *fakeVL {
	t.Helper()
	f := &fakeVL{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.paths = append(f.paths, r.URL.Path)
		f.queries = append(f.queries, r.URL.RawQuery)
		f.bodies = append(f.bodies, string(body))
		for _, line := range strings.Split(strings.TrimRight(string(body), "\n"), "\n") {
			if line == "" {
				continue
			}
			var rec Record
			if err := json.Unmarshal([]byte(line), &rec); err == nil {
				f.records = append(f.records, rec)
			}
		}
		f.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	return f
}

type fakeVLSnapshot struct {
	records []Record
	paths   []string
	queries []string
	bodies  []string
}

func (f *fakeVL) snapshot() fakeVLSnapshot {
	f.mu.Lock()
	defer f.mu.Unlock()
	return fakeVLSnapshot{
		records: append([]Record(nil), f.records...),
		paths:   append([]string(nil), f.paths...),
		queries: append([]string(nil), f.queries...),
		bodies:  append([]string(nil), f.bodies...),
	}
}

// waitRecords blocks until at least n records have been shipped.
func (f *fakeVL) waitRecords(t *testing.T, n int) []Record {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if snap := f.snapshot(); len(snap.records) >= n {
			return snap.records
		}
		time.Sleep(10 * time.Millisecond)
	}
	records := f.snapshot().records
	t.Fatalf("timed out waiting for %d shipped records, got %d", n, len(records))
	return nil
}

// newTestApp builds an application backed by a fake VictoriaLogs endpoint
// with a fast flush so tests do not wait on the production 2s cadence.
func newTestApp(t *testing.T) (*application, *fakeVL) {
	t.Helper()
	fake := newFakeVL(t)
	m := newMetrics()
	ship := newShipper(fake.srv.URL, m)
	ship.flushInterval = 10 * time.Millisecond
	go ship.run()
	app := &application{metrics: m, shipper: ship, now: func() time.Time { return fixedTime }}
	t.Cleanup(func() {
		ship.close()
		fake.srv.Close()
	})
	return app, fake
}

// hdr builds a header map from key/value pairs.
func hdr(pairs ...string) map[string]string {
	m := make(map[string]string, len(pairs)/2)
	for i := 0; i+1 < len(pairs); i += 2 {
		m[pairs[i]] = pairs[i+1]
	}
	return m
}

// postIngest performs a POST /ingest against the app's router.
func postIngest(t *testing.T, app *application, contentType, body string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/ingest", strings.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	app.routes().ServeHTTP(rec, req)
	return rec
}

// get performs an arbitrary request against the app's router.
func get(t *testing.T, app *application, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	rec := httptest.NewRecorder()
	app.routes().ServeHTTP(rec, req)
	return rec
}

// violationItem wraps report fields in one Reporting API batch item.
func violationItem(t *testing.T, fields map[string]any) string {
	t.Helper()
	body, err := json.Marshal(fields)
	if err != nil {
		t.Fatalf("marshal report body: %v", err)
	}
	return `{"type":"csp-violation","body":` + string(body) + `}`
}

// reportingBatch wraps items in a top-level JSON array.
func reportingBatch(items ...string) string {
	return "[" + strings.Join(items, ",") + "]"
}

// appHeaders is the default trusted-header set written by the edge.
var appHeaders = hdr("X-CSP-App", "freshrss", "X-CSP-Policy-Version", "1")
