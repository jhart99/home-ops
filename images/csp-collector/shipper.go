package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// queueSize bounds the in-memory shipping queue; overflow is dropped and
	// counted as ignored{reason="queue_full"}.
	queueSize = 1024
	// flushSize triggers a flush once this many records have accumulated.
	flushSize = 256
	// flushInterval flushes a partial batch at this cadence.
	flushInterval = 2 * time.Second
	// defaultVLURL is the in-cluster VictoriaLogs insert endpoint base.
	defaultVLURL = "http://victoria-logs-server.observability.svc.cluster.local:9428"
	// insertPath is appended to the base URL; query fields are fixed by the
	// VictoriaLogs schema contract.
	insertPath  = "/insert/jsonline"
	insertQuery = "_stream_fields=app&_msg_field=msg&_time_field=timestamp"
)

// Record is one normalized violation shipped to VictoriaLogs. The JSON field
// set is part of the fixed contract and must not change.
type Record struct {
	Timestamp      string `json:"timestamp"`
	App            string `json:"app"`
	PolicyVersion  string `json:"policy_version"`
	Directive      string `json:"directive"`
	BlockedOrigin  string `json:"blocked_origin"`
	BlockedURIRaw  string `json:"blocked_uri_raw"`
	DocumentURI    string `json:"document_uri"`
	ScriptSample   string `json:"script_sample"`
	OriginalPolicy string `json:"original_policy"`
	Disposition    string `json:"disposition"`
	Msg            string `json:"msg"`
}

// shipper drains the bounded queue in the background and POSTs JSON-lines
// batches to VictoriaLogs. A failed POST drops the batch (counted, never
// retried) so a VictoriaLogs outage cannot turn into a retry storm.
type shipper struct {
	queue         chan Record
	baseURL       string
	client        *http.Client
	flushSize     int
	flushInterval time.Duration
	metrics       *metrics

	stop     chan struct{}
	done     chan struct{}
	stopOnce sync.Once
}

func newShipper(baseURL string, m *metrics) *shipper {
	if baseURL == "" {
		baseURL = defaultVLURL
	}
	return &shipper{
		queue:         make(chan Record, queueSize),
		baseURL:       strings.TrimRight(baseURL, "/"),
		client:        &http.Client{Timeout: 5 * time.Second},
		flushSize:     flushSize,
		flushInterval: flushInterval,
		metrics:       m,
		stop:          make(chan struct{}),
		done:          make(chan struct{}),
	}
}

// enqueue never blocks the request path: a full queue drops the record.
func (s *shipper) enqueue(r Record) {
	select {
	case s.queue <- r:
	default:
		s.metrics.ignore("queue_full")
	}
}

// run is the shipping loop: flush at 256 records or every flushInterval,
// whichever comes first, plus a final drain after close.
func (s *shipper) run() {
	defer close(s.done)
	ticker := time.NewTicker(s.flushInterval)
	defer ticker.Stop()

	batch := make([]Record, 0, s.flushSize)
	for {
		select {
		case r := <-s.queue:
			batch = append(batch, r)
			if len(batch) >= s.flushSize {
				s.flush(batch)
				batch = batch[:0]
			}
		case <-ticker.C:
			if len(batch) > 0 {
				s.flush(batch)
				batch = batch[:0]
			}
		case <-s.stop:
			// Graceful shutdown: drain whatever is still queued, then flush.
			for {
				select {
				case r := <-s.queue:
					batch = append(batch, r)
					if len(batch) >= s.flushSize {
						s.flush(batch)
						batch = batch[:0]
					}
					continue
				default:
				}
				break
			}
			if len(batch) > 0 {
				s.flush(batch)
			}
			return
		}
	}
}

// close stops the shipping loop and waits for the final flush.
func (s *shipper) close() {
	s.stopOnce.Do(func() { close(s.stop) })
	<-s.done
}

// flush POSTs the batch as JSON-lines. Failures increment
// csp_ship_failures_total and drop the batch.
func (s *shipper) flush(batch []Record) {
	if len(batch) == 0 {
		return
	}
	var buf bytes.Buffer
	for _, rec := range batch {
		line, err := json.Marshal(rec)
		if err != nil {
			// Record contains only strings; this is unreachable in practice,
			// but a bad line must never break the whole batch.
			continue
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}

	endpoint := s.baseURL + insertPath + "?" + insertQuery
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(buf.Bytes()))
	if err != nil {
		s.metrics.shipFailed()
		return
	}
	req.Header.Set("Content-Type", "application/stream+json")

	resp, err := s.client.Do(req)
	if err != nil {
		log.Printf("ship: POST %s failed: %v", endpoint, err)
		s.metrics.shipFailed()
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		log.Printf("ship: POST %s returned %d", endpoint, resp.StatusCode)
		s.metrics.shipFailed()
	}
}
