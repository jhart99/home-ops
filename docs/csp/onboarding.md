# Onboarding an app to the CSP pipeline

Step-by-step for putting one app on the CSP discovery loop. Read
[README.md](README.md) first for the architecture and the deviation rationale.

Prerequisites:

- csp-collector is live in `observability` (Deployment + Service + ServiceMonitor).
- The app is served through Envoy Gateway (`envoy-internal` / `envoy-external`).
- You know the app's shape: **chart-routed** (app-template `route` values, e.g.
  freshrss) or **raw-HTTPRoute** (a hand-written `httproute.yaml`, e.g.
  victorialogs-mcp).

Every YAML key below was verified against the app-template 5.3.0 / common-5.3.0
route schema and the Envoy Gateway v1.9.2 CRDs (evidence:
`csp-discovery.json`). Do not add keys that are not shown here — the chart
schemas set `additionalProperties: false`.

## Default path — shared collector via `csp-collector-apps` ConfigMap

This is the standard onboarding flow (used by `freshrss`, `immich`, `hermes`,
and `authentik`). New internal apps do **not** need their own per-app collector
`HTTPRoute`, `BackendTrafficPolicy`, or `ReferenceGrant`:

1. Add the app's hostname(s) to
   `kubernetes/apps/observability/csp-collector/app/configmap.yaml` (`apps.json`,
   hot-reloaded every 5s):
   ```json
   "myapp.${SECRET_DOMAIN}": {
     "app": "myapp",
     "policy_version": "1"
   }
   ```
2. Add `ResponseHeaderModifier` on the app's route pointing at the shared
   collector URL:
   - **New app (no existing CSP):** set `remove: [Content-Security-Policy]` and
     `set`:
     - `Reporting-Endpoints: 'csp-endpoint="https://csp-collector.${SECRET_DOMAIN}/ingest"'`
     - `Content-Security-Policy-Report-Only: "default-src 'none'; report-to csp-endpoint; report-uri https://csp-collector.${SECRET_DOMAIN}/ingest"`
   - **App with an existing enforced CSP** (e.g. `immich`, `hermes`, `authentik`):
     keep the existing enforced `Content-Security-Policy` in `set` (with
     `report-to csp-endpoint; report-uri https://csp-collector.${SECRET_DOMAIN}/ingest`
     appended) alongside `Content-Security-Policy-Report-Only: "default-src 'none'; ..."`
     so discovery runs with zero breakage and zero security regression (no
     `remove:` block needed).
3. Run `./scripts/csp-check.py --diff-base origin/main` to verify syntax,
   allowlist registration, and version bumps.

Unlisted hostnames never create Prometheus labels — they always fall back to
`default_app` (`envoy-baseline`). Explicit per-app `/__csp-collector` routes
(steps 1–4 below) remain supported for apps that require same-origin reporting
or public `envoy-external` collection.

## Step 1 — App rule: inject Reporting-Endpoints + Report-Only CSP

This is the app's normal serving rule. It does two things: **strip** any
upstream CSP header not overwritten by `set` (during Report-Only discovery,
`Content-Security-Policy` must be in `remove:` so the app's own enforced header
doesn't interfere; `set:` already overwrites `Reporting-Endpoints` and
`Content-Security-Policy-Report-Only`), and **set** the edge-managed pair.
Verdict keys used: `route.<name>.rules[].filters[].type` (enum includes
`ResponseHeaderModifier`), `route.<name>.rules[].filters[].responseHeaderModifier.remove[]`
(array of header names, max 16) and `.set[]` (`{name, value}`, both required,
max 16).

### Shape A — chart-routed app (worked example: freshrss)

Edit the app's HelmRelease `route` block
(`kubernetes/apps/default/freshrss/app/helmrelease.yaml`, route block lines
51-62; hostname `freshrss.${SECRET_DOMAIN}`, gateway `envoy-internal`).
The rule previously had only `backendRefs` — add `filters` after it
(repo precedent: `kubernetes/apps/ai/hermes/app/helmrelease.yaml:161-166`):

```yaml
    route:
      app:
        forceRename: "{{ .Release.Name }}"
        hostnames:
          - "freshrss.${SECRET_DOMAIN}"
        parentRefs:
          - name: envoy-internal
            namespace: network
        rules:
          - backendRefs:
              - identifier: app
                port: *port          # 8080, anchor defined earlier in the file
            filters:
              - type: ResponseHeaderModifier
                responseHeaderModifier:
                  remove:
                    - Content-Security-Policy
                    - Content-Security-Policy-Report-Only
                    - Reporting-Endpoints
                  set:
                    - name: Reporting-Endpoints
                      value: 'csp-endpoint="/__csp-collector"'
                    - name: Content-Security-Policy-Report-Only
                      value: "default-src 'none'; report-to csp-endpoint; report-uri /__csp-collector"
```

`<policy>` above is the version-N policy string; at onboarding it is exactly
the version-1 baseline `default-src 'none'`. The `report-to csp-endpoint;
report-uri /__csp-collector` tail is appended by the edge contract and must
never be dropped.

### Shape B — raw-HTTPRoute app

Same filter, appended to the app's existing rule in its `httproute.yaml`
(`rules[].filters[]`, same verified keys; keep the existing `backendRefs`):

```yaml
  rules:
    - backendRefs:
        - name: mcp-victorialogs-mcp-proxy   # existing backend, unchanged
          port: 8080
      filters:
        - type: ResponseHeaderModifier
          responseHeaderModifier:
            remove:
              - Content-Security-Policy
              - Content-Security-Policy-Report-Only
              - Reporting-Endpoints
            set:
              - name: Reporting-Endpoints
                value: 'csp-endpoint="/__csp-collector"'
              - name: Content-Security-Policy-Report-Only
                value: "default-src 'none'; report-to csp-endpoint; report-uri /__csp-collector"
```

## Step 2 — Collector route (separate raw HTTPRoute, same hostname)

One raw HTTPRoute per app, in the **app's namespace**. Verdict keys used:
`rules[].matches[].path.type` (enum `Exact|PathPrefix|RegularExpression`),
`rules[].matches[].path.value`,
`rules[].filters[].type = URLRewrite` + `rules[].filters[].urlRewrite.path.type`
(`ReplaceFullPath|ReplacePrefixMatch`) + `replaceFullPath`,
`rules[].filters[].type = RequestHeaderModifier` + `requestHeaderModifier.set[]`,
`rules[].backendRefs[].{name, namespace, port}` (there is **no** `service` key;
`additionalProperties: false`).

```yaml
# yaml-language-server: $schema=https://k8s-schemas.home-operations.com/gateway.networking.k8s.io/httproute_v1.json
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: freshrss-csp-collector
  namespace: default
spec:
  hostnames:
    - "freshrss.${SECRET_DOMAIN}"        # same hostname as the app route
  parentRefs:
    - name: envoy-internal
      namespace: network
      sectionName: https
  rules:
    - matches:
        - path:
            type: PathPrefix
            value: /__csp-collector
      filters:
        - type: URLRewrite
          urlRewrite:
            path:
              type: ReplaceFullPath
              replaceFullPath: /ingest
        - type: RequestHeaderModifier
          requestHeaderModifier:
            set:
              - name: X-CSP-App
                value: freshrss           # <app-id>, stable across versions
              - name: X-CSP-Policy-Version
                value: "1"                # <int>, bumped on every policy change
      backendRefs:
        - name: csp-collector
          namespace: observability
          port: 8080
```

The `PathPrefix /__csp-collector` match is more specific than the app route's
catch-all rule, so Envoy Gateway merges the two same-hostname routes cleanly
and only collector traffic hits this rule.

## Step 3 — ReferenceGrant (once per app namespace, in `observability`)

Envoy Gateway v1.9.2 rejects a cross-namespace `backendRef` without a matching
ReferenceGrant in the Service's namespace (`RefNotPermitted`). Verdict keys:
`spec.from[].{group, kind, namespace}`, `spec.to[].{group, kind}` (repo
precedent: `kubernetes/apps/security/oauth2proxy/app/referencegrant.yaml`).
If the grant already exists for this app namespace, skip this step.

```yaml
# yaml-language-server: $schema=https://kubernetes-schemas.pages.dev/gateway.networking.k8s.io/referencegrant_v1beta1.json
---
apiVersion: gateway.networking.k8s.io/v1beta1
kind: ReferenceGrant
metadata:
  name: allow-csp-collector-routes
  namespace: observability                 # MUST be the Service's namespace
spec:
  from:
    - group: gateway.networking.k8s.io
      kind: HTTPRoute
      namespace: default                   # <app namespace>
  to:
    - group: ""
      kind: Service
```

## Step 4 — BackendTrafficPolicy on the collector route

Targets the Step-2 HTTPRoute (NOT the Service — Envoy Gateway v1.9.2
`targetRefs` kinds are Gateway/ListenerSet/HTTPRoute/GRPCRoute/UDPRoute/TCPRoute/TLSRoute
only). Verdict keys: `spec.targetRefs[].{group, kind, name}`,
`spec.requestBuffer.limit` (oversized bodies rejected with HTTP 413),
`spec.rateLimit.local.rules[].clientSelectors[].sourceCIDR.{type, value}`
(`type: Distinct` = one bucket per client IP; there is **no** `sourceIP` key),
`spec.rateLimit.local.rules[].limit.{requests, unit}`
(unit enum: Second|Minute|Hour|Day|Week|Month|Year).

```yaml
# yaml-language-server: $schema=https://kubernetes-schemas.pages.dev/gateway.envoyproxy.io/backendtrafficpolicy_v1alpha1.json
---
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: BackendTrafficPolicy
metadata:
  name: freshrss-csp-collector
  namespace: default                       # same namespace as the route
spec:
  targetRefs:
    - group: gateway.networking.k8s.io
      kind: HTTPRoute
      name: freshrss-csp-collector
  requestBuffer:
    limit: 262144                          # >256 KiB POST -> HTTP 413 at the edge
  rateLimit:
    local:
      rules:
        - clientSelectors:
            - sourceCIDR:
                type: Distinct             # per-client bucket
                value: 0.0.0.0/0
          limit:
            requests: 120
            unit: Minute
```

Notes:

- `requestBuffer` buffers the whole request before proxying — it is only safe
  here because the collector route is a small non-streaming POST endpoint; never
  attach it to an app route (it would cap app uploads and break streaming/WebSocket).
- The collector also enforces its own 256 KiB cap in-process (defense in depth).

## Step 5 — Verify

1. Flux reconciles; the new HTTPRoute/BTP show `Accepted` /
   `AcceptedRefs` conditions with no `RefNotPermitted`.
2. `curl -X POST https://<app-host>/__csp-collector -H 'Content-Type: application/reports+json' -d '{...}'`
   returns `204`; a >256 KiB body returns `413`; >120 requests/Minute from one
   client IP start returning `429`.
3. Load the app in a browser: `document.documentElement` carries the injected
   `Content-Security-Policy-Report-Only` and `Reporting-Endpoints`; the
   backend's own CSP header is gone.
4. Trigger a violation (e.g. an inline script) and confirm it lands:
   `csp_violations_total{app="<app-id>", policy_version="1"}` increments in
   Prometheus and a matching record appears in VictoriaLogs (see
   [remediation-runbook.md](remediation-runbook.md) step 2/3).

## Version discipline

- `policy_version` is a positive integer starting at **1** on onboarding. Its
  authoritative source is `kubernetes/apps/observability/csp-collector/app/configmap.yaml`
  (`apps.json`, hot-reloaded every 5s) — or `RequestHeaderModifier set X-CSP-Policy-Version`
  for apps using a legacy per-app collector `HTTPRoute`.
- **Every** CSP policy change increments it by exactly 1 in the same commit/PR
  (enforced in CI by `scripts/csp-check.py --diff-base`). This isolates
  post-change telemetry from stale browser sessions still holding the old policy.
- Because `apps.json` hot-reloads in ~5s while app `HelmRelease`s and open
  browser tabs take slightly longer to refresh, filter VictoriaLogs by both
  `policy_version` and `original_policy` if inspecting reports immediately after
  a rollout.

## Promotion checklist (lifecycle end-game)

- [ ] Onboarded at Version 1 with Report-Only `default-src 'none'`.
- [ ] Remediation loop run repeatedly (see
      [remediation-runbook.md](remediation-runbook.md)) — each iteration merges
      observed `blocked_origin` values and bumps the version.
- [ ] **Zero violations across a full pass plus a soak period** (no
      `csp_violations_total` increase for `app=<target>` at the current
      version for the agreed soak window).
- [ ] Final PR promotes to **enforced** `Content-Security-Policy`:
      - Add `Content-Security-Policy` to the app rule's `set` list (keeping the
        `report-to csp-endpoint; report-uri https://csp-collector.${SECRET_DOMAIN}/ingest`
        tail so violations keep reporting under `disposition="Enforce"`). At
        promotion time, simplify repeated `'self'` directives into
        `default-src 'self'; object-src 'none'` (`./scripts/csp-triage.py simplify <app>`
        generates this snippet automatically).
      - **Retain a matching or stricter `Content-Security-Policy-Report-Only`
        header in `set`** alongside `Content-Security-Policy` (e.g. testing
        `base-uri 'self'; form-action 'self'` — note: do **not** put
        `frame-ancestors` in Report-Only because browsers ignore it there).
        Keeping `Content-Security-Policy-Report-Only` in `set` suppresses the
        gateway `addIfAbsent` fleet baseline so the promoted app does not emit
        `envoy-baseline` noise, and lets you drop `remove:` completely since
        all three headers are overwritten by `set`.
      - **Bump `policy_version`** by 1 in `configmap.yaml` (or collector `HTTPRoute`).
- [ ] Human review + merge; Flux reconciles; confirm enforced header in the
      browser and that violations still report.

### Promoted example (`freshrss` v4)

```yaml
            filters:
              - type: ResponseHeaderModifier
                responseHeaderModifier:
                  set:
                    - name: Reporting-Endpoints
                      value: 'csp-endpoint="https://csp-collector.${SECRET_DOMAIN}/ingest"'
                    - name: Content-Security-Policy
                      value: "default-src 'self'; object-src 'none'; img-src https: data:; report-to csp-endpoint; report-uri https://csp-collector.${SECRET_DOMAIN}/ingest"
                    - name: Content-Security-Policy-Report-Only
                      value: "default-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; img-src https: data:; report-to csp-endpoint; report-uri https://csp-collector.${SECRET_DOMAIN}/ingest"
```

## Troubleshooting: breakage -> directive

| Breakage after a policy change | Directive to inspect |
|---|---|
| Blank page / no JS execution | `script-src` (blocked script or module import) |
| WebSocket connection dead (`wss://` fails) | `connect-src` — **must name `wss://` hosts explicitly; `'self'` is not a reliable wss match** |
| OIDC / login redirect loop | `connect-src` + `form-action` + the IdP origins (`form-action` never falls back to `default-src`) |
| Terminal / app renders unstyled | `style-src` (may stay pragmatic — see guardrails) |
| `EvalError` / "unsafe-eval" console errors | `script-src 'unsafe-eval'` — exception, requires explicit PR justification |
| WebAssembly compilation blocked (`wasm-eval`) | `script-src 'wasm-unsafe-eval'` — preferred over `'unsafe-eval'` (allows Wasm without JS `eval()`, e.g. Immich) |
| Pasted / dropped images broken | `img-src blob:` / `data:` |
| Background or service worker dead | `worker-src blob:` |
| Cross-origin Reporting API `OPTIONS /ingest` 405 | Check `SecurityPolicy/csp-collector-cors` in `observability` (answers preflight for `*.${SECRET_DOMAIN}`) |

Four directive / routing quirks to remember:

- **`connect-src` must name `wss://` hosts explicitly** — `'self'` does not
  reliably match websocket upgrades.
- **`form-action` never falls back to `default-src`** — if it is absent,
  form submissions are governed separately; always set it explicitly when the
  app posts forms (login pages, OIDC).
- **`frame-ancestors` is ignored in `Content-Security-Policy-Report-Only`** —
  per CSP3, browsers ignore it in report-only mode and emit a console warning;
  only include it in enforced `Content-Security-Policy`.
- **Watch for app CSP self-tests triggering `'unsafe-eval'`:** some apps (e.g.
  FreshRSS `main.js`) intentionally run `new Function()` inside a `try/catch`
  to verify that CSP *blocks* `eval`. In Report-Only mode that self-test fires
  a single `script-src` / `eval` report — do **not** allow `'unsafe-eval'`
  without confirming it isn't a self-test or browser extension.
