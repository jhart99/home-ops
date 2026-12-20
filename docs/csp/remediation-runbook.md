# CSP remediation runbook (MCP agent workflow)

Spec section 2.5, steps 1-5, executed by an MCP agent against the ToolHive
gateway. All tool names below were verified against the live gateway
(`find_tool` / github-mcp skill) — never invent tool names; if a name fails to
resolve, stop and report the mismatch instead of falling back to `gh`/`curl`.

Calling convention (ToolHive): every tool is invoked through
`mcp__toolhive__call_tool` with arguments
`{"tool_name": "<exact name>", "parameters": { ... }}` — exactly those two
top-level keys, target params only inside `parameters`.

Target constants:

- Repo: `owner: jhart99`, `repo: home-ops`.
- Prometheus datasource UID: `9589d1e9-4a32-454d-acd4-5d5aefaf2d0d`.
- VictoriaLogs: logs are queried through `victorialogs-mcp_*` tools (LogsQL).

## Step 1 — Read current state

*(CLI shortcut for local runs: `./scripts/csp-triage.py status` and
`./scripts/csp-triage.py triage <app>` automate steps 1–4.)*

`github-mcp_get_file_contents` with `owner: jhart99`, `repo: home-ops`,
`path: kubernetes/apps/<ns>/<app>/app/helmrelease.yaml` (or the app's
`httproute.yaml` for raw-routed apps), `ref: main`.

Parse from the app rule's `Content-Security-Policy-Report-Only` value:

- the **directive map** (each `source-list: 'value'` pair, including the
  `report-to csp-endpoint; report-uri https://csp-collector.${SECRET_DOMAIN}/ingest`
  or `/__csp-collector` tail), and
- the **current policy version** from `kubernetes/apps/observability/csp-collector/app/configmap.yaml`
  (`apps.json` entry for the app's hostname), or from the app's legacy collector
  `HTTPRoute` `X-CSP-Policy-Version` header if it uses a per-app route. This
  integer is the authoritative `policy_version` for steps 2-4.

If either is missing (app not onboarded), stop and report — do not draft a
policy change for an app that has no edge injection.

## Step 2 — Query violations

`grafana-mcp_query_prometheus` with:

```json
{
  "datasourceUid": "9589d1e9-4a32-454d-acd4-5d5aefaf2d0d",
  "expr": "csp_violations_total{app=\"<target>\", policy_version=\"<current>\"}",
  "queryType": "instant"
}
```

**Strict version filtering is mandatory**: `policy_version=<current>` eliminates
stale-tab reports from browser sessions still holding an older policy — those
are noise for the current remediation pass. Aggregate by `directive` and
`blocked_origin` to get the merge list.

Also check `csp_reports_ignored_total{reason}` and `csp_ship_failures_total`
for pipeline health; a spike there means telemetry gaps, not policy problems.

For **fleet-wide discovery** on non-onboarded internal apps (covered by the
gateway `ClientTrafficPolicy` baseline), query `app="envoy-baseline"`,
`policy_version="1"` in Prometheus or group by `document_uri` in VictoriaLogs:

```
app:envoy-baseline policy_version:1 | stats by (document_uri, directive, blocked_origin) count()
```

## Step 3 — Enrich anomalies

When violations involve `'unsafe-inline'`, `'unsafe-eval'`, or unrecognized
external domains, pull the raw report context from VictoriaLogs:

`victorialogs-mcp_query` (LogsQL; params `query`, `start`, `end`, `limit`):

```
app:<target> policy_version:<current> (blocked_origin:"unsafe-inline" OR blocked_origin:"unsafe-eval" OR blocked_origin:"invalid") | fields timestamp, directive, blocked_origin, blocked_uri_raw, document_uri, script_sample, original_policy, disposition, msg
```

Note: `blocked_uri_raw` disambiguates `blocked_origin:"invalid"` hits (e.g.
Chrome Reporting API sends bare `"data"` for `data:` or `"wasm-eval"` for
WebAssembly requiring `'wasm-unsafe-eval'`). Also filter by `original_policy`
if inspecting telemetry immediately after a version bump, since `apps.json`
hot-reloads faster (~5s) than open browser tabs refresh.

Use it to retrieve **`script_sample`** (CSP3 `sample`, 256-char truncated) and
**`document_uri`** — these tell you *which inline script* and *which page*
triggered the report, which is what a reviewer needs to judge a hash/nonce fix
vs. an origin allowlist entry.

Discovery helpers (when you don't yet know the stream/field layout):

- `victorialogs-mcp_streams` — `query: app:<target>`, `start`: RFC3339 — lists
  `_stream` values and result counts.
- `victorialogs-mcp_field_names` — same query — lists the field names actually
  present for that app (confirms the fixed contract fields arrived).

## Step 4 — Synthesize the policy edit

Apply these rules mechanically:

1. **Merge** each new `blocked_origin` into the directive that reported it —
   no duplicate entries; normalize to origin form where the browser reported a
   full URI of an already-listed origin.
2. **Preserve verbatim**: `default-src 'none'` during Report-Only discovery
   (at promotion to enforced CSP, repeated `'self'` directives may be
   simplified to `default-src 'self'; object-src 'none'`), the
   `report-to csp-endpoint; report-uri https://csp-collector.${SECRET_DOMAIN}/ingest`
   (or `/__csp-collector`) tail, and the `Reporting-Endpoints` header value.
3. **Append `'report-sample'`** to source-list directives (e.g.
   `script-src`) when inline violations appear — that is what keeps CSP3
   `script_sample` populated for the next pass.
4. **Increment `policy_version` by exactly 1** — in
   `kubernetes/apps/observability/csp-collector/app/configmap.yaml` (`apps.json`,
   or the legacy collector route's `X-CSP-Policy-Version`) in the same commit/PR.
   Enforced in CI by `scripts/csp-check.py --diff-base`.
5. **`'unsafe-inline'` and `'unsafe-eval'` on `script-src` are never automatic
   merges:** verify via VictoriaLogs and app source before proposing either.
   In particular, single-count `eval` reports can come from app CSP self-tests
   (e.g. FreshRSS `main.js` testing `Function()`) or browser extensions, and
   `blocked_uri_raw:"wasm-eval"` only needs `'wasm-unsafe-eval'` (not `'unsafe-eval'`).
6. **At promotion:** keep a matching or stricter `Content-Security-Policy-Report-Only`
   header in `set` alongside `Content-Security-Policy` so Envoy Gateway's
   `addIfAbsent` fleet baseline does not re-attach and emit `envoy-baseline`
   reports. Do not put `frame-ancestors` in `Content-Security-Policy-Report-Only`.

## Step 5 — Propose

1. `github-mcp_create_branch` — `owner`, `repo`, `branch` (e.g.
   `csp/<app>-v<N>`), `from_branch: main`.
2. `github-mcp_push_files` — `owner`, `repo`, `branch`, `message`
   (`docs:`/`feat:` house style, e.g. `feat(csp): freshrss policy v2`), and
   `files: [{path, content}, ...]` carrying the edited HelmRelease/httproute
   (app rule + collector route version bump together).
   If `push_files` fails to serialize, fall back to per-file
   `github-mcp_create_or_update_file`.
3. `github-mcp_create_pull_request` — `owner`, `repo`, `title`, `head` (the
   branch), `base: main` (required), `body` summarizing:
   - added origins per directive,
   - the version bump (old -> new),
   - VictoriaLogs findings (counts, notable `script_sample` / `document_uri`).
4. **Architectural intervention path**: if a violation needs more than an
   origin merge — risky inline scripts needing hashes/nonces, or suspicious
   third-party telemetry — open `github-mcp_issue_write` (`method: create`,
   `owner`, `repo`, `title`, `body`, and `labels` only if they already exist)
   with the VictoriaLogs evidence **instead of / alongside** the PR.

Never call `github-mcp_merge_pull_request` from this workflow — merging is
always a human action (below).

## Guardrails (spec section 4)

- **Never auto-merge.** A human must review every policy PR; review is the
  control that rejects unwanted trackers or blanket `'unsafe-inline'`
  allowlists smuggled in by an automated merge.
- **Reviewer checklist for the diff:** every added origin is explained by a
  VictoriaLogs record; no tracker/telemetry domain lands without scrutiny;
  `'unsafe-inline'` on `script-src` carries **explicit justification in the PR
  body** (prefer hashes/nonces; `style-src` may stay pragmatic);
  `X-CSP-Policy-Version` incremented by exactly 1 in the same diff.
- **Every policy edit bumps the version** — otherwise post-change telemetry
  cannot be separated from stale browser sessions.
- The agent may open branches, push files, open PRs and issues — never merge,
  never edit `main` directly, never weaken the version filter in step 2.

## Related docs

- [README.md](README.md) — architecture, telemetry contract, deviation
  rationale, guardrails.
- [onboarding.md](onboarding.md) — onboarding a new app, version discipline,
  promotion checklist.
