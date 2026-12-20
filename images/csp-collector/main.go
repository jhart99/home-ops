// Command csp-collector is a tiny stateless HTTP service that ingests CSP
// violation reports, normalizes them, and ships structured records to
// VictoriaLogs. Standard library only; no third-party dependencies.
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

const (
	// listenAddr is the port Envoy Gateway forwards violation reports to.
	listenAddr = ":8080"
	// maxBodyBytes caps any ingest payload; larger bodies get 413.
	// 256 KiB (was the spec's 16 KB example): real browser Reporting API
	// batches coalesce every pending violation into one POST with each
	// report's full original-policy string, and live batches measure
	// 17-33 KB — a 16 KB cap dropped them. Abuse is bounded by the edge
	// per-client rate limit and the bounded queue, so the cap only needs
	// to be strict, not minimal.
	maxBodyBytes = 256 * 1024
	// maxHeaderBytes bounds request headers (SEC-01): the net/http default
	// is 1MiB, which is far more than the edge-injected X-CSP-* headers
	// plus a normal browser request need.
	maxHeaderBytes = 16 * 1024
	// shutdownGrace bounds the SIGTERM drain (HTTP in-flight + queue flush).
	shutdownGrace = 5 * time.Second
)

// newServer builds the HTTP server with the hardened timeouts and header
// cap; kept as a constructor so tests can assert the configuration.
func newServer(h http.Handler) *http.Server {
	return &http.Server{
		Addr:              listenAddr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		MaxHeaderBytes:    maxHeaderBytes,
	}
}

func main() {
	// Plain-text operational logging only: fluent-bit tails stdout, so JSON
	// records must never appear here or they would be double-ingested.
	log.SetFlags(log.LstdFlags)
	log.SetPrefix("csp-collector: ")

	metrics := newMetrics()
	ship := newShipper(os.Getenv("VICTORIALOGS_URL"), metrics)
	go ship.run()

	var registry *appsRegistry
	if cfgPath := os.Getenv("APPS_CONFIG_PATH"); cfgPath != "" {
		var err error
		registry, err = newAppsRegistry(cfgPath)
		if err != nil {
			log.Fatalf("load APPS_CONFIG_PATH: %v", err)
		}
		log.Printf("loaded apps allowlist from %s (%d host(s))", cfgPath, len(registry.snapshot().hosts))
	}

	app := &application{metrics: metrics, shipper: ship, registry: registry, now: time.Now}
	srv := newServer(app.routes())

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		log.Printf("listening on %s", listenAddr)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server error: %v", err)
		}
		return
	case <-ctx.Done():
	}

	log.Printf("shutdown signal received; draining in-flight requests")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("graceful shutdown incomplete: %v", err)
	}
	ship.close()
	log.Printf("shutdown complete")
}
