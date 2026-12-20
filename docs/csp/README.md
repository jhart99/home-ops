# CSP Discovery & Remediation Pipeline

GitOps-driven Content Security Policy discovery and remediation for the
home-ops cluster. Apps ship a permissive-but-observing Report-Only policy at
the Envoy Gateway edge, violations are collected centrally, and a human-reviewed
PR loop tightens the policy until it can be promoted to enforced CSP.

Spec: "GitOps-Driven CSP Discovery and Remediation (v2.0)".
This document set covers spec sections 2.1, 2.2, 2.4, 2.5, 3 and 4
(section 2.3 is deferred — see [Spec coverage map](#spec-coverage-map)).

## Data flow

```
browser
  -> Envoy Gateway edge
       [onboarded app route (shared collector pattern — default)]
         - set Reporting-Endpoints (csp-endpoint="https://csp-collector.<domain>/ingest")
           + Content-Security-Policy-Report-Only (and Content-Security-Policy once promoted)
         - strip any backend CSP header not overwritten by set
       [non-onboarded internal app]
         - ClientTrafficPolicy addIfAbsent adds Reporting-Endpoints
           (fleet-csp="https://csp-collector.<domain>/ingest") + baseline CSP-Report-Only
       [shared collector route: https://csp-collector.<domain>/ingest (envoy-internal)]
         - SecurityPolicy/csp-collector-cors answers Chromium OPTIONS preflights at the edge
         - BackendTrafficPolicy enforces 256 KiB requestBuffer cap + 120 req/min rate limit
         - stamps default X-CSP-App=envoy-baseline + X-CSP-Policy-Version="1"
       [optional legacy per-app route (/__csp-collector)]
         - same-origin URLRewrite -> /ingest with explicit X-CSP-App + X-CSP-Policy-Version
  -> app backend (normal traffic)  |  csp-collector (observability:8080)
       - resolves document_uri / Origin host against hot-reloaded csp-collector-apps
         ConfigMap (unlisted hosts fall back to envoy-baseline; zero cardinality risk)
  -> Prometheus (counters)  +  VictoriaLogs (structured report records)
  -> Grafana dashboard ($app / $policy_version)  +  scripts/csp-triage.py
  -> MCP remediation agent (see remediation-runbook.md)
  -> GitHub PR (gated by scripts/csp-check.py CI check; human review, never auto-merge)
  -> FluxCD reconciles the cluster
```

## Component inventory

| Component | Location | Notes |
|---|---|---|
| App rule (edge headers) | The app's chart `route` values (app-template 5.3.0+) or its raw `httproute.yaml` for raw-routed apps | `ResponseHeaderModifier` filter: `set` `Reporting-Endpoints` + `Content-Security-Policy-Report-Only` (and `Content-Security-Policy` once promoted); `remove` only headers not overwritten by `set` (spec §2.1) |
| Shared collector HTTPRoute + BTP + CORS | `kubernetes/apps/observability/csp-collector/app/{httproute,backendtrafficpolicy,securitypolicy}.yaml` | Dedicated `csp-collector.${SECRET_DOMAIN}` on `envoy-internal` (`Exact /ingest`), sets default `X-CSP-App: envoy-baseline` + `X-CSP-Policy-Version: "1"`, 256 KiB body cap, 120 req/min per-client rate limit, and Envoy CORS `SecurityPolicy` (`csp-collector-cors`) for cross-origin `OPTIONS` preflights; same namespace as Service so no ReferenceGrant needed |
| Hostname allowlist ConfigMap | `kubernetes/apps/observability/csp-collector/app/configmap.yaml` (`csp-collector-apps`) | Mounted read-only at `/etc/csp-collector/apps.json` (`APPS_CONFIG_PATH`), hot-reloaded every 5s; maps allowlisted hostnames to `{app, policy_version}` (currently `freshrss`, `immich`, `hermes`, `authentik`) so apps need no per-app collector `HTTPRoute`/`BackendTrafficPolicy`/`ReferenceGrant` |
| Per-app collector HTTPRoute + BTP + ReferenceGrant *(optional / legacy)* | App namespace + `observability/csp-collector/app/referencegrant.yaml` | Only needed for apps requiring same-origin `/__csp-collector` reporting or public `envoy-external` collection |
| csp-collector | `observability` namespace (shared) | Stateless stdlib-only Go report collector; `automountServiceAccountToken: false`, read-only root filesystem, strict resource limits, enforces its own 256 KiB body cap |
| ServiceMonitor | `observability` | Scrapes csp-collector `/metrics` every **30s** |
| Prometheus | `observability` | Stores the counter contract below |
| VictoriaLogs | `observability` (`victoria-logs-server.observability.svc.cluster.local:9428`) | **Direct push** from csp-collector via `/insert/jsonline` (no fluent-bit hop: avoids the fluent-bit `app`-label rename collision and yields deterministic fields) |
| Grafana dashboard | `observability` (GrafanaDashboard CR + configMapGenerator) | Variables `$app` and `$policy_version`; datasources: Prometheus + VictoriaLogs (plugin/datasource type `victoriametrics-logs-datasource`) |
| CI linter + Triage CLI | `scripts/csp-check.py`, `scripts/csp-triage.py` (`.github/workflows/schema-check.yaml`) | Pure-stdlib linter (syntax, allowlist, Report-Only suppressor, `--diff-base` version bumps) and live VictoriaLogs triage/simplification CLI |

## Collector HTTP contract (spec §2.2)

- `POST /ingest` (`application/reports+json` or `application/csp-report`) -> `204`.
- Body > 262144 bytes (256 KiB) -> `413` (also enforced at the edge by `requestBuffer.limit`).
  The cap is strict but sized for reality: browsers coalesce all pending
  violations into a single Reporting API POST carrying each report's full
  original-policy string, and real batches on this app have been observed at
  17-33 KB — a 16 KB cap (the spec's example value) dropped them. Abuse of
  the larger body is bounded by the edge per-client rate limit (120
  requests/Minute) and the collector's bounded queue.
- Malformed report -> `204` + `csp_reports_ignored_total{reason="malformed"}`.
- `GET /metrics`, `GET /healthz`, `GET /readyz` -> `200`.
- Attribution priority:
  1. Explicit non-default edge-injected `X-CSP-App` / `X-CSP-Policy-Version`
     (per-app collector route; invalid non-empty `X-CSP-App` always fails closed).
  2. When arriving on the shared route (`X-CSP-App` absent or equal to
     `default_app`), `document_uri` host (fallback `Origin` / `Referer` host) is
     matched against the hot-reloaded `APPS_CONFIG_PATH` allowlist
     (`/etc/csp-collector/apps.json`).
  3. Unlisted hosts fall back to `default_app` (`envoy-baseline`) /
     `default_policy_version` (`"1"`), bounding Prometheus cardinality.
- `script_sample` = report body `sample` (CSP3 `report-sample`), truncated to 256 chars.
- Report-Only baseline v1 (shared collector):
  `default-src 'none'; report-to csp-endpoint; report-uri https://csp-collector.${SECRET_DOMAIN}/ingest`
  plus `Reporting-Endpoints: csp-endpoint="https://csp-collector.${SECRET_DOMAIN}/ingest"`.

## Telemetry contract (spec §2.4)

### Prometheus

| Metric | Labels | Meaning |
|---|---|---|
| `csp_violations_total` | `app`, `policy_version`, `directive`, `blocked_origin`, `disposition` | One count per parsed CSP violation report |
| `csp_reports_ignored_total` | `reason` | Reports the collector could not use (e.g. `malformed`) |
| `csp_ship_failures_total` | — | VictoriaLogs push failures (report still counted in Prometheus) |

### VictoriaLogs records

Shipped with `POST /insert/jsonline?_stream_fields=app&_msg_field=msg&_time_field=timestamp`
to `victoria-logs-server.observability.svc.cluster.local:9428`.

| Field | Content |
|---|---|
| `timestamp` | Report time (`_time_field`) |
| `app` | App id from `X-CSP-App` (stream field) |
| `policy_version` | `X-CSP-Policy-Version` |
| `directive` | Violated directive |
| `blocked_origin` | Normalized origin/source that was blocked |
| `blocked_uri_raw` | Raw blocked URI |
| `document_uri` | Page that triggered the report |
| `script_sample` | CSP3 `sample`, truncated 256 chars |
| `original_policy` | The policy string the browser evaluated |
| `disposition` | `Report-Only` / `Enforce` |
| `msg` | Human-readable summary (`_msg_field`) |

### Telemetry notes

- **PII / sensitive query strings**: `document_uri` (and `blocked_uri_raw`)
  are shipped **verbatim per the field contract** and may carry query-string
  tokens (session ids, magic links). Strip at the source (app URL hygiene)
  or at ship time if sensitive; VictoriaLogs retention and access controls
  must account for the data.
- **Cardinality safety**: the collector caps distinct `blocked_origin`
  label values at **500 per app** (across policy versions); the 501st and
  later distinct origins map to the `__other__` label. This applies to
  **Prometheus labels only** — VictoriaLogs records keep the raw origin —
  and is the spec's cardinality-safety guardrail against unbounded series
  growth. Hostile-page cardinality growth is further bounded by the edge
  rate limit (120 requests/Minute per client bucket).

## Per-app edge pattern (spec §2.1)

### Primary pattern — shared collector + ConfigMap allowlist

Every onboarded app needs only **two** edits (see [onboarding.md](onboarding.md)):

1. **Allowlist entry** in `kubernetes/apps/observability/csp-collector/app/configmap.yaml`
   (`apps.json`, hot-reloaded every 5s): map each app hostname to
   `{"app": "<app-id>", "policy_version": "<int>"}`.
2. **App rule** (in the app's chart route values, or raw `httproute.yaml`):
   a `ResponseHeaderModifier` setting
   `Reporting-Endpoints: 'csp-endpoint="https://csp-collector.${SECRET_DOMAIN}/ingest"'`
   and `Content-Security-Policy-Report-Only: "<policy>; report-to csp-endpoint; report-uri https://csp-collector.${SECRET_DOMAIN}/ingest"`
   (plus `Content-Security-Policy` when keeping an existing enforced policy or
   after promotion; `remove: [Content-Security-Policy]` only during pure
   Report-Only discovery on apps without an enforced header).

### Optional legacy pattern — per-app `/__csp-collector` route

For apps that require same-origin reporting or public `envoy-external`
collection, a separate raw `HTTPRoute` (`PathPrefix /__csp-collector` ->
`URLRewrite /ingest`, `RequestHeaderModifier` setting `X-CSP-App` +
`X-CSP-Policy-Version`) + `BackendTrafficPolicy` + `ReferenceGrant` remains
fully supported (see [onboarding.md](onboarding.md) Steps 1–4).

### Deviation rationale (read this first)

> The spec describes **two rules in one HTTPRoute** with a BackendTrafficPolicy
> targeting "the collector route or backend service". **Envoy Gateway v1.9.2
> cannot target a Service with BackendTrafficPolicy** (allowed `targetRefs`
> kinds are Gateway, ListenerSet, HTTPRoute, GRPCRoute, UDPRoute, TCPRoute,
> TLSRoute — all in group `gateway.networking.k8s.io`), and
> **`requestBuffer.limit` cannot be scoped to a sub-path of a route** — as a
> route-wide policy it would cap app uploads too.
>
> A **separate same-hostname collector HTTPRoute** (higher-specificity path
> match merges cleanly with the app's route) scopes the unauthenticated-POST
> protections (body cap + rate limit) exactly to `/__csp-collector`.
> **Behavioral result is identical to the spec's intent.**

### Fleet baseline interaction

The fleet-wide `ClientTrafficPolicy` in
`kubernetes/apps/network/envoy-gateway/app/envoy.yaml` adds two headers to
every response via `lateResponseHeaders.addIfAbsent`:

- `Reporting-Endpoints: fleet-csp="https://csp-collector.${SECRET_DOMAIN}/ingest"`
- `Content-Security-Policy-Report-Only` (permissive same-domain baseline with
  `report-to fleet-csp; report-uri https://csp-collector.${SECRET_DOMAIN}/ingest`)

Key mechanics to keep in mind:

- **Dedicated collector hostname (`csp-collector.${SECRET_DOMAIN}`):** Envoy
  Gateway evaluates exact hostnames before wildcards (`*.${SECRET_DOMAIN}`), so
  a single wildcard `/__csp-collector` route cannot catch requests to apps that
  have their own exact-hostname `HTTPRoute`. Internal apps therefore report
  cross-origin to `https://csp-collector.${SECRET_DOMAIN}/ingest`. Because
  `application/reports+json` is not a CORS-safelisted `Content-Type`, Chromium
  sends a CORS preflight `OPTIONS /ingest` before delivering batches;
  `SecurityPolicy/csp-collector-cors` answers preflight at Envoy for
  `https://${SECRET_DOMAIN}` and `https://*.${SECRET_DOMAIN}`. Unlisted hosts
  share `X-CSP-App: envoy-baseline`, `X-CSP-Policy-Version: "1"` in Prometheus,
  while VictoriaLogs `document_uri` identifies the exact app URL.
- **No endpoint collision:** The fleet baseline uses endpoint name `fleet-csp`
  while onboarded apps use `csp-endpoint`, preventing fleet headers from ever
  routing into an onboarded app's `/__csp-collector` stream.
- **Onboarded apps (discovery phase):** The app route's `ResponseHeaderModifier`
  `set` makes both `Reporting-Endpoints` and `Content-Security-Policy-Report-Only`
  present first, so `addIfAbsent` does **not** double-add — exactly **one**
  `CSP-Report-Only` header is emitted (`curl -sI https://<app>`).
- **Promoted apps (enforce phase):** If a promoted app only sets
  `Content-Security-Policy` and drops `Content-Security-Policy-Report-Only`,
  `addIfAbsent` will re-inject the fleet baseline `Content-Security-Policy-Report-Only`
  header onto it, causing `envoy-baseline` reports whenever the app's enforced
  policy intentionally allows sources the fleet baseline does not (e.g.
  `img-src https:` on FreshRSS). Promoted apps should therefore keep a matching
  or stricter `Content-Security-Policy-Report-Only` header in `set` alongside
  `Content-Security-Policy` (which also eliminates the need for `remove:` since
  all three headers are overwritten).

## Lifecycle (spec §3)

1. Onboard at **Version 1** with CSP-Report-Only `default-src 'none'`.
2. Collect violations (Prometheus + VictoriaLogs).
3. Run the MCP remediation workflow ([remediation-runbook.md](remediation-runbook.md))
   to draft a PR merging observed `blocked_origin` values and bumping
   `X-CSP-Policy-Version` by 1.
4. **Human review (never auto-merge)**; Flux reconciles.
5. Repeat until zero violations across a full pass plus a soak period.
6. A final PR promotes to **enforced** `Content-Security-Policy` (version bump
   again), optionally retaining a stricter Report-Only layer.

## Guardrails (spec §4)

- **No auto-merge on policy PRs.** Human review prevents allowlisting
  compromised trackers/telemetry.
- **Every CSP change increments `policy_version`** (in `csp-collector-apps`
  ConfigMap or legacy collector `HTTPRoute`) — enforced automatically in CI by
  `scripts/csp-check.py --diff-base` (`.github/workflows/schema-check.yaml`).
- **`'unsafe-inline'` and `'unsafe-eval'` on `script-src` require explicit PR
  justification** (prefer hashes/nonces; use `'wasm-unsafe-eval'` rather than
  `'unsafe-eval'` when only WebAssembly is needed; `style-src` may stay pragmatic).
- Collector runs with **no Kubernetes API access**
  (`automountServiceAccountToken: false`), **read-only root filesystem**,
  **strict resource limits**, **edge rate limiting + 256 KiB body cap**
  (plus its own in-process cap as defense in depth).

## Spec coverage map

| Spec section | Status | Where |
|---|---|---|
| 2.1 Edge integration | Covered | This file ("Per-app edge pattern" + deviation rationale), full YAML in [onboarding.md](onboarding.md) |
| 2.2 Collector HTTP contract | Covered | This file ("Collector HTTP contract") |
| 2.3 Playwright verification suites | **N/A — deferred** | Out of scope for this doc set; tracked as **GitHub issue #2315** |
| 2.4 Telemetry (Prometheus + VictoriaLogs) | Covered | This file ("Telemetry contract") |
| 2.5 MCP remediation workflow | Covered | [remediation-runbook.md](remediation-runbook.md) |
| 3 Lifecycle | Covered | This file ("Lifecycle") + promotion checklist in [onboarding.md](onboarding.md) |
| 4 Guardrails | Covered | This file ("Guardrails") + guardrail section in [remediation-runbook.md](remediation-runbook.md) |

## Related docs

- [onboarding.md](onboarding.md) — step-by-step onboarding for a new app
  (chart-routed and raw-HTTPRoute shapes), version discipline, promotion
  checklist, breakage -> directive troubleshooting.
- [remediation-runbook.md](remediation-runbook.md) — the MCP remediation
  agent workflow (spec §2.5, steps 1-5) with real ToolHive gateway tool names.
