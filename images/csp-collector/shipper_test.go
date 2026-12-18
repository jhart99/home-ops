package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// newIngestRequest builds a POST /ingest request; headers are key/value pairs.
func newIngestRequest(t *testing.T, contentType, body string, headers map[string]string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/ingest", strings.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return req
}

func serve(app *application, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	app.routes().ServeHTTP(rec, req)
	return rec
}

// TestVector22_ShipperEndpoint: the shipper POSTs JSON-lines to
// /insert/jsonline with the fixed stream/msg/time query fields.
func TestVector22_ShipperEndpoint(t *testing.T) {
	fake := newFakeVL(t)
	defer fake.srv.Close()

	m := newMetrics()
	ship := newShipper(fake.srv.URL, m)
	ship.flushInterval = 20 * time.Millisecond
	go ship.run()
	defer ship.close()

	for i := 0; i < 3; i++ {
		ship.enqueue(Record{
			Timestamp:     "2026-12-18T15:04:05Z",
			App:           "freshrss",
			PolicyVersion: "1",
			Directive:     "script-src",
			BlockedOrigin: "https://cdn.example.com",
			Msg:           "freshrss v1 script-src <- https://cdn.example.com",
		})
	}
	records := fake.waitRecords(t, 3)

	snap := fake.snapshot()
	if len(snap.paths) == 0 {
		t.Fatal("no POST received")
	}
	if snap.paths[0] != "/insert/jsonline" {
		t.Errorf("POST path = %q, want /insert/jsonline", snap.paths[0])
	}
	if snap.queries[0] != "_stream_fields=app&_msg_field=msg&_time_field=timestamp" {
		t.Errorf("POST query = %q, want _stream_fields=app&_msg_field=msg&_time_field=timestamp", snap.queries[0])
	}

	// The body is JSON-lines: one JSON object per line, all in a single POST
	// for this batch (3 < flushSize).
	if len(snap.bodies) != 1 {
		t.Fatalf("received %d POSTs, want 1", len(snap.bodies))
	}
	lines := strings.Split(strings.TrimRight(snap.bodies[0], "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("body has %d lines, want 3", len(lines))
	}
	for i, line := range lines {
		var rec Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("line %d is not valid JSON: %v (%q)", i, err, line)
		}
		if rec.App != "freshrss" || rec.Directive != "script-src" {
			t.Errorf("line %d = %+v, want freshrss/script-src", i, rec)
		}
		if rec.Timestamp != "2026-12-18T15:04:05Z" {
			t.Errorf("line %d timestamp = %q", i, rec.Timestamp)
		}
	}
	if len(records) != 3 {
		t.Fatalf("parsed %d records, want 3", len(records))
	}
	if m.shipFailures.Load() != 0 {
		t.Errorf("ship failures = %d, want 0", m.shipFailures.Load())
	}
}

// TestShipperFlushesAt256Records: reaching flushSize flushes without waiting
// for the interval tick.
func TestShipperFlushesAt256Records(t *testing.T) {
	fake := newFakeVL(t)
	defer fake.srv.Close()

	m := newMetrics()
	ship := newShipper(fake.srv.URL, m)
	ship.flushInterval = time.Hour // interval must NOT be what flushes here
	ship.flushSize = flushSize
	go ship.run()
	defer ship.close()

	for i := 0; i < flushSize; i++ {
		ship.enqueue(Record{Timestamp: "2026-12-18T15:04:05Z", App: "freshrss", Msg: "x"})
	}
	records := fake.waitRecords(t, flushSize)
	if len(records) != flushSize {
		t.Fatalf("shipped %d records, want %d", len(records), flushSize)
	}
}

// TestQueueFullDropsRecord: a full bounded queue drops the record and counts
// ignored{reason="queue_full"} without blocking the caller.
func TestQueueFullDropsRecord(t *testing.T) {
	m := newMetrics()
	ship := newShipper("http://127.0.0.1:1", m) // run loop intentionally not started
	for i := 0; i < queueSize; i++ {
		ship.enqueue(Record{Msg: "fill"})
	}
	done := make(chan struct{})
	go func() {
		ship.enqueue(Record{Msg: "overflow"})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("enqueue blocked on a full queue")
	}
	if got := m.ignoredCount("queue_full"); got != 1 {
		t.Errorf("ignored{queue_full} = %d, want 1", got)
	}
}

// TestShipFailureCounted: a failing VictoriaLogs POST increments
// csp_ship_failures_total and drops the batch (no retry storm).
func TestShipFailureCounted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusInternalServerError)
	}))
	defer srv.Close()

	m := newMetrics()
	ship := newShipper(srv.URL, m)
	ship.flushInterval = 15 * time.Millisecond
	go ship.run()
	defer ship.close()

	ship.enqueue(Record{Timestamp: "2026-12-18T15:04:05Z", Msg: "x"})

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if m.shipFailures.Load() > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if m.shipFailures.Load() == 0 {
		t.Fatal("csp_ship_failures_total did not increment")
	}
	got := m.shipFailures.Load()
	time.Sleep(100 * time.Millisecond)
	if after := m.shipFailures.Load(); after != got {
		t.Errorf("ship failures kept climbing (%d -> %d): retry storm", got, after)
	}
}
