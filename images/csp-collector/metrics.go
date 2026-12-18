package main

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// violationKey identifies one label combination of csp_violations_total.
type violationKey struct {
	app           string
	policyVersion string
	directive     string
	blockedOrigin string
	disposition   string
}

// maxOriginsPerApp caps the number of distinct blocked_origin label values
// per app (across policy_versions). The 501st and later distinct origins
// aggregate into otherOriginLabel instead of creating new series; the
// VictoriaLogs record keeps the raw origin (SEC-04 cardinality guardrail).
const (
	maxOriginsPerApp = 500
	otherOriginLabel = "__other__"
)

// metrics holds every Prometheus counter the collector exposes. Counter
// increments happen on the request path, so maps are mutex-guarded; the
// label-free ship failure counter is atomic.
type metrics struct {
	mu           sync.Mutex
	violations   map[violationKey]uint64
	ignored      map[string]uint64
	origins      map[string]map[string]struct{} // app -> distinct blocked_origin label values seen
	shipFailures atomic.Uint64
}

func newMetrics() *metrics {
	return &metrics{
		violations: make(map[violationKey]uint64),
		ignored:    make(map[string]uint64),
		origins:    make(map[string]map[string]struct{}),
	}
}

// violation increments one labelled series, applying the per-app
// blocked_origin cap: the first maxOriginsPerApp distinct origins per app
// keep their own series; every further distinct origin is folded into
// otherOriginLabel (already-seen origins keep their series forever).
// Callers hold the record's raw origin separately, so shipping is unaffected.
func (m *metrics) violation(app, policyVersion, directive, blockedOrigin, disposition string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	seen, ok := m.origins[app]
	if !ok {
		seen = make(map[string]struct{})
		m.origins[app] = seen
	}
	labelOrigin := blockedOrigin
	if _, exists := seen[blockedOrigin]; !exists {
		if len(seen) >= maxOriginsPerApp {
			labelOrigin = otherOriginLabel
		} else {
			seen[blockedOrigin] = struct{}{}
		}
	}

	key := violationKey{
		app:           app,
		policyVersion: policyVersion,
		directive:     directive,
		blockedOrigin: labelOrigin,
		disposition:   disposition,
	}
	m.violations[key]++
}

func (m *metrics) ignore(reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ignored[reason]++
}

func (m *metrics) shipFailed() {
	m.shipFailures.Add(1)
}

func (m *metrics) violationTotal() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	var total uint64
	for _, v := range m.violations {
		total += v
	}
	return total
}

func (m *metrics) ignoredCount(reason string) uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ignored[reason]
}

// render produces the Prometheus text exposition for the three metric
// families. HELP/TYPE lines are always present; labelled rows appear only
// once observed (so an untouched counter family shows no samples).
func (m *metrics) render() string {
	m.mu.Lock()
	violations := make(map[violationKey]uint64, len(m.violations))
	for k, v := range m.violations {
		violations[k] = v
	}
	ignored := make(map[string]uint64, len(m.ignored))
	for k, v := range m.ignored {
		ignored[k] = v
	}
	m.mu.Unlock()

	var b strings.Builder

	b.WriteString("# HELP csp_violations_total Total CSP violation reports recorded.\n")
	b.WriteString("# TYPE csp_violations_total counter\n")
	keys := make([]violationKey, 0, len(violations))
	for k := range violations {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, c := keys[i], keys[j]
		if a.app != c.app {
			return a.app < c.app
		}
		if a.policyVersion != c.policyVersion {
			return a.policyVersion < c.policyVersion
		}
		if a.directive != c.directive {
			return a.directive < c.directive
		}
		if a.blockedOrigin != c.blockedOrigin {
			return a.blockedOrigin < c.blockedOrigin
		}
		return a.disposition < c.disposition
	})
	for _, k := range keys {
		fmt.Fprintf(&b, "csp_violations_total{app=%s,policy_version=%s,directive=%s,blocked_origin=%s,disposition=%s} %d\n",
			quoteLabel(k.app), quoteLabel(k.policyVersion), quoteLabel(k.directive),
			quoteLabel(k.blockedOrigin), quoteLabel(k.disposition), violations[k])
	}

	b.WriteString("# HELP csp_reports_ignored_total Total CSP reports ignored, by reason.\n")
	b.WriteString("# TYPE csp_reports_ignored_total counter\n")
	reasons := make([]string, 0, len(ignored))
	for r := range ignored {
		reasons = append(reasons, r)
	}
	sort.Strings(reasons)
	for _, reason := range reasons {
		fmt.Fprintf(&b, "csp_reports_ignored_total{reason=%s} %d\n", quoteLabel(reason), ignored[reason])
	}

	b.WriteString("# HELP csp_ship_failures_total Total failed POSTs of record batches to VictoriaLogs.\n")
	b.WriteString("# TYPE csp_ship_failures_total counter\n")
	fmt.Fprintf(&b, "csp_ship_failures_total %d\n", m.shipFailures.Load())

	return b.String()
}

// quoteLabel sanitizes and escapes a Prometheus label value. Every C0
// control rune (r < 0x20, newline included) and DEL (0x7F) is replaced
// with '.' BEFORE the escaping step, so no raw control byte - CR, TAB, NUL
// or any other - can reach the /metrics exposition (SEC-06/qa-001). The
// three ReplaceAll calls and their order (backslash first) are unchanged;
// after sanitization the newline escape is unreachable, kept as
// defense-in-depth. Only label values are sanitized: VictoriaLogs record
// fields keep their verbatim values.
func quoteLabel(value string) string {
	value = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '.'
		}
		return r
	}, value)
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, "\n", `\n`)
	value = strings.ReplaceAll(value, `"`, `\"`)
	return `"` + value + `"`
}
