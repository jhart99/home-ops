package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const registryStatInterval = 5 * time.Second

// appConfigEntry is one hostname -> (app, policy_version) mapping in the
// mounted apps.json ConfigMap.
type appConfigEntry struct {
	App           string `json:"app"`
	PolicyVersion string `json:"policy_version"`
}

// appsFile is the JSON schema loaded from APPS_CONFIG_PATH.
type appsFile struct {
	DefaultApp           string                    `json:"default_app"`
	DefaultPolicyVersion string                    `json:"default_policy_version"`
	Hosts                map[string]appConfigEntry `json:"hosts"`
}

type appsSnapshot struct {
	defaultApp           string
	defaultPolicyVersion string
	hosts                map[string]appConfigEntry
}

// appsRegistry resolves a report's (app, policy_version) against a trusted,
// ConfigMap-backed hostname allowlist. Unknown hosts never become Prometheus
// labels — they always fall back to defaultApp/defaultPolicyVersion.
type appsRegistry struct {
	path         string
	statInterval time.Duration
	now          func() time.Time

	mu       sync.RWMutex
	snap     *appsSnapshot
	modTime  time.Time
	fileSize int64
	lastStat time.Time
}

func newAppsRegistry(path string) (*appsRegistry, error) {
	return newAppsRegistryWithClock(path, registryStatInterval, time.Now)
}

func newAppsRegistryWithClock(path string, statInterval time.Duration, now func() time.Time) (*appsRegistry, error) {
	r := &appsRegistry{
		path:         path,
		statInterval: statInterval,
		now:          now,
	}
	if err := r.loadLocked(); err != nil {
		return nil, err
	}
	return r, nil
}

func parseAppsFile(data []byte) (*appsSnapshot, error) {
	var raw appsFile
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("decode apps config: %w", err)
	}
	snap := &appsSnapshot{
		hosts: make(map[string]appConfigEntry, len(raw.Hosts)),
	}
	if raw.DefaultApp != "" {
		if !appIDRe.MatchString(raw.DefaultApp) {
			return nil, fmt.Errorf("invalid default_app %q", raw.DefaultApp)
		}
		snap.defaultApp = raw.DefaultApp
		snap.defaultPolicyVersion = policyVersionFrom(raw.DefaultPolicyVersion)
	}
	for rawHost, entry := range raw.Hosts {
		host := normalizeHostname(rawHost)
		if host == "" {
			return nil, fmt.Errorf("invalid host key %q", rawHost)
		}
		if !appIDRe.MatchString(entry.App) {
			return nil, fmt.Errorf("host %q has invalid app %q", rawHost, entry.App)
		}
		pv := policyVersionFrom(entry.PolicyVersion)
		if pv == "unknown" {
			return nil, fmt.Errorf("host %q has invalid policy_version %q", rawHost, entry.PolicyVersion)
		}
		snap.hosts[host] = appConfigEntry{
			App:           entry.App,
			PolicyVersion: pv,
		}
	}
	return snap, nil
}

func (r *appsRegistry) loadLocked() error {
	info, err := os.Stat(r.path)
	if err != nil {
		return fmt.Errorf("stat apps config %q: %w", r.path, err)
	}
	data, err := os.ReadFile(r.path)
	if err != nil {
		return fmt.Errorf("read apps config %q: %w", r.path, err)
	}
	snap, err := parseAppsFile(data)
	if err != nil {
		return err
	}
	r.snap = snap
	r.modTime = info.ModTime()
	r.fileSize = info.Size()
	r.lastStat = r.now()
	return nil
}

func (r *appsRegistry) snapshot() *appsSnapshot {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	needStat := r.now().Sub(r.lastStat) >= r.statInterval
	snap := r.snap
	r.mu.RUnlock()

	if !needStat {
		return snap
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.now().Sub(r.lastStat) < r.statInterval {
		return r.snap
	}
	r.lastStat = r.now()
	info, err := os.Stat(r.path)
	if err != nil {
		log.Printf("apps config stat failed (keeping previous snapshot): %v", err)
		return r.snap
	}
	if info.ModTime().Equal(r.modTime) && info.Size() == r.fileSize {
		return r.snap
	}
	data, err := os.ReadFile(r.path)
	if err != nil {
		log.Printf("apps config read failed (keeping previous snapshot): %v", err)
		return r.snap
	}
	next, err := parseAppsFile(data)
	if err != nil {
		log.Printf("apps config reload invalid (keeping previous snapshot): %v", err)
		return r.snap
	}
	r.snap = next
	r.modTime = info.ModTime()
	r.fileSize = info.Size()
	log.Printf("reloaded apps config (%d allowlisted host(s))", len(next.hosts))
	return r.snap
}

// resolveForReport maps a report's document_uri (or fallback request host) to
// an allowlisted (app, policy_version). Returns ok=false if the host is not
// allowlisted.
func (s *appsSnapshot) resolveHost(documentURI, fallbackHost string) (appID, policyVersion string, ok bool) {
	if s == nil {
		return "", "", false
	}
	if h := extractHost(documentURI); h != "" {
		if entry, found := s.hosts[h]; found {
			return entry.App, entry.PolicyVersion, true
		}
	}
	if h := normalizeHostname(fallbackHost); h != "" {
		if entry, found := s.hosts[h]; found {
			return entry.App, entry.PolicyVersion, true
		}
	}
	return "", "", false
}

// extractHost parses a URL string and returns its lowercased hostname (without
// port), or "" if invalid or hostless.
func extractHost(rawURL string) string {
	if rawURL == "" {
		return ""
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return normalizeHostname(u.Hostname())
}

// normalizeHostname strips whitespace/trailing dot and lowercases a hostname.
func normalizeHostname(h string) string {
	h = strings.TrimSpace(strings.ToLower(h))
	h = strings.TrimSuffix(h, ".")
	if h == "" || strings.ContainsAny(h, "/ \t\r\n:") {
		return ""
	}
	return h
}
