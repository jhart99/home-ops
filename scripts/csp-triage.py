#!/usr/bin/env python3
"""CSP Violation Triage & Policy Simplification CLI.

Queries VictoriaLogs (via --url / VICTORIALOGS_URL, an existing local port,
automatic `kubectl port-forward`, or offline --from-file JSONL) and pairs live
violation telemetry with the repository's GitOps CSP configuration.

Subcommands:
    status          Offline inventory of CSP headers and collector registrations
    fleet           Rank non-onboarded apps violating the envoy-baseline policy
    triage <app>    Summarize violations for <app>, flag anomalies/self-tests,
                    and propose the next policy version (without auto-allowing
                    'unsafe-inline' or 'unsafe-eval' for scripts)
    simplify <app>  Propose a simplified enforced + stricter Report-Only YAML
                    block ready for promotion

Pure Python standard library (zero external dependencies).
"""

from __future__ import annotations

import argparse
import atexit
import importlib.util
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

DEFAULT_VL_NS = "observability"
DEFAULT_VL_SVC = "svc/victoria-logs-server"
DEFAULT_VL_PORT = 9428

SHARED_COLLECTOR_URL = "https://csp-collector.${SECRET_DOMAIN}/ingest"

# Fetch directives that inherit from default-src when omitted.
DEFAULT_SRC_FALLBACK_DIRECTIVES: Set[str] = {
    "script-src",
    "script-src-elem",
    "style-src",
    "style-src-elem",
    "img-src",
    "font-src",
    "connect-src",
    "media-src",
    "frame-src",
    "child-src",
    "worker-src",
    "manifest-src",
}

# Canonical directive ordering for readable output.
DIRECTIVE_ORDER: List[str] = [
    "default-src",
    "object-src",
    "base-uri",
    "form-action",
    "frame-ancestors",
    "img-src",
    "script-src",
    "script-src-elem",
    "style-src",
    "style-src-elem",
    "font-src",
    "connect-src",
    "media-src",
    "frame-src",
    "worker-src",
    "manifest-src",
    "report-to",
    "report-uri",
]

# Directives normalized when merging raw browser effective-directive names.
DIRECTIVE_MERGE_MAP: Dict[str, str] = {
    "script-src-elem": "script-src",
    "style-src-elem": "style-src",
}

NOISE_SCHEMES: Tuple[str, ...] = (
    "chrome-extension:",
    "moz-extension:",
    "safari-extension:",
    "safari-web-extension:",
    "about:",
    "webkit-masked-url:",
)

WINDOW_RE = re.compile(r"^(\d+)([mhdw])$")


def load_csp_check_module():
    """Import sibling scripts/csp-check.py without requiring a package."""
    mod_path = Path(__file__).resolve().parent / "csp-check.py"
    spec = importlib.util.spec_from_file_location("csp_check", mod_path)
    if not spec or not spec.loader:
        raise RuntimeError(f"Could not load {mod_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["csp_check"] = mod
    spec.loader.exec_module(mod)
    return mod


csp_check = load_csp_check_module()


def parse_window_to_rfc3339(window: str, now: Optional[datetime] = None) -> str:
    """Convert a duration like '24h', '7d', '30m', '2w' into an RFC3339 start timestamp."""
    if now is None:
        now = datetime.now(timezone.utc)
    m = WINDOW_RE.match(window.strip().lower())
    if not m:
        # Allow passing an explicit RFC3339 timestamp directly.
        if "T" in window:
            return window
        raise ValueError(f"Invalid --window {window!r} (expected e.g. 30m, 24h, 7d, 2w, or RFC3339)")
    amount = int(m.group(1))
    unit = m.group(2)
    delta_map = {
        "m": timedelta(minutes=amount),
        "h": timedelta(hours=amount),
        "d": timedelta(days=amount),
        "w": timedelta(weeks=amount),
    }
    return (now - delta_map[unit]).strftime("%Y-%m-%dT%H:%M:%SZ")


class VictoriaLogsClient:
    """Queries VictoriaLogs /select/logsql/query with optional kubectl port-forward."""

    def __init__(self, explicit_url: Optional[str] = None) -> None:
        self.explicit_url = explicit_url or os.environ.get("VICTORIALOGS_URL")
        self.port_forward_proc: Optional[subprocess.Popen[bytes]] = None
        self.base_url = self._resolve_url().rstrip("/")

    @staticmethod
    def _is_port_open(host: str, port: int) -> bool:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.3)
            return s.connect_ex((host, port)) == 0

    @staticmethod
    def _find_free_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            return int(s.getsockname()[1])

    def _resolve_url(self) -> str:
        if self.explicit_url:
            return self.explicit_url

        if self._is_port_open("127.0.0.1", DEFAULT_VL_PORT):
            return f"http://127.0.0.1:{DEFAULT_VL_PORT}"

        local_port = self._find_free_port()
        cmd = [
            "kubectl",
            "port-forward",
            "-n",
            DEFAULT_VL_NS,
            DEFAULT_VL_SVC,
            f"{local_port}:{DEFAULT_VL_PORT}",
        ]
        self.port_forward_proc = subprocess.Popen(
            cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE
        )
        atexit.register(self.cleanup)

        for _ in range(150):
            if self._is_port_open("127.0.0.1", local_port):
                time.sleep(0.2)
                return f"http://127.0.0.1:{local_port}"
            if self.port_forward_proc.poll() is not None:
                _, stderr = self.port_forward_proc.communicate()
                err_msg = stderr.decode().strip() if stderr else "process exited"
                raise RuntimeError(
                    f"Failed to port-forward {DEFAULT_VL_SVC}: {err_msg} "
                    "(pass --url or --from-file to query without kubectl)"
                )
            time.sleep(0.1)

        raise RuntimeError(
            f"Timed out waiting for port-forward to {DEFAULT_VL_SVC} on port {local_port}"
        )

    def cleanup(self) -> None:
        if self.port_forward_proc and self.port_forward_proc.poll() is None:
            self.port_forward_proc.terminate()
            try:
                self.port_forward_proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.port_forward_proc.kill()
            self.port_forward_proc = None

    def query(self, logsql: str, start: str, limit: int = 5000) -> List[Dict[str, Any]]:
        params = urllib.parse.urlencode(
            {"query": logsql, "start": start, "limit": str(limit)}
        )
        url = f"{self.base_url}/select/logsql/query?{params}"
        req = urllib.request.Request(url, headers={"User-Agent": "csp-triage"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8")
        records: List[Dict[str, Any]] = []
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    records.append(obj)
            except json.JSONDecodeError:
                continue
        return records


def load_jsonl_file(path: Path) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        obj = json.loads(line)
        if isinstance(obj, dict):
            records.append(obj)
    return records


@dataclass
class AppInventoryItem:
    app_id: str
    path: str
    namespace: str
    hostnames: List[str]
    mode: str  # "enforce+ro" | "enforce" | "report-only"
    collector_mode: str  # "shared-configmap" | "per-app-route" | "gateway-baseline" | "none"
    policy_version: Optional[str]
    version_source: Optional[str]
    enforce_policy: Optional[str] = None
    report_only_policy: Optional[str] = None
    has_unsafe_script: bool = False


def build_inventory(repo_root: Path) -> Tuple[List[AppInventoryItem], Any]:
    """Scan kubernetes/apps/ and summarize every app's CSP configuration."""
    state = csp_check.scan_repo_apps(repo_root)
    # Run validate_state once to populate state.shared_collector_app_dirs.
    csp_check.validate_state(state)

    routes_by_dir = {str(Path(r.path).parent): r for r in state.collector_routes}
    cfg_hosts = state.apps_config.hosts if state.apps_config else {}

    items: List[AppInventoryItem] = []
    seen_app_dirs: Set[str] = set()

    for mod in state.header_blocks:
        set_map = {h.name.lower(): h.value for h in mod.set_headers}
        enforce = set_map.get(csp_check.CSP_HEADER_ENFORCE)
        ro = set_map.get(csp_check.CSP_HEADER_RO)
        if not enforce and not ro:
            continue

        app_dir = str(Path(mod.path).parent)
        if app_dir in seen_app_dirs:
            continue
        seen_app_dirs.add(app_dir)

        is_gateway = (
            mod.kind == "ClientTrafficPolicy"
            and mod.namespace == "network"
            and "envoy-gateway" in mod.path
        )
        hostnames = sorted(state.app_dir_hostnames.get(app_dir, set()))

        if enforce and ro:
            mode = "enforce+ro"
        elif enforce:
            mode = "enforce"
        else:
            mode = "report-only"

        app_id = mod.doc_name or Path(app_dir).parent.name
        collector_mode = "none"
        policy_version: Optional[str] = None
        version_source: Optional[str] = None

        if is_gateway:
            app_id = "envoy-baseline"
            collector_mode = "gateway-baseline"
            for r in state.collector_routes:
                if r.csp_app == "envoy-baseline":
                    policy_version = r.policy_version
                    version_source = r.path
                    break
        elif app_dir in routes_by_dir:
            r = routes_by_dir[app_dir]
            app_id = r.csp_app or app_id
            collector_mode = "per-app-route"
            policy_version = r.policy_version
            version_source = r.path
        elif app_dir in state.shared_collector_app_dirs:
            collector_mode = "shared-configmap"
            for h in hostnames:
                entry = cfg_hosts.get(h.lower())
                if entry:
                    app_id, policy_version = entry
                    version_source = state.apps_config.path if state.apps_config else None
                    break

        # Detect unsafe script keywords in active policy.
        active = enforce or ro or ""
        dmap = dict(csp_check.parse_csp(active))
        script_tokens = dmap.get("script-src") or dmap.get("script-src-elem") or dmap.get("default-src", [])
        has_unsafe = any(t.lower() in ("'unsafe-inline'", "'unsafe-eval'") for t in script_tokens)

        items.append(
            AppInventoryItem(
                app_id=app_id,
                path=mod.path,
                namespace=mod.namespace,
                hostnames=hostnames,
                mode=mode,
                collector_mode=collector_mode,
                policy_version=policy_version,
                version_source=version_source,
                enforce_policy=enforce,
                report_only_policy=ro,
                has_unsafe_script=has_unsafe,
            )
        )

    items.sort(key=lambda x: (x.app_id == "envoy-baseline", x.app_id, x.path))
    return items, state


def format_csp(directives: Dict[str, List[str]]) -> str:
    """Serialize a directive map into a deterministically ordered CSP string."""
    order_index = {d: i for i, d in enumerate(DIRECTIVE_ORDER)}
    ordered_keys = sorted(directives.keys(), key=lambda k: (order_index.get(k, 999), k))
    parts: List[str] = []
    for key in ordered_keys:
        vals = directives[key]
        if vals:
            parts.append(f"{key} {' '.join(vals)}")
        else:
            parts.append(key)
    return "; ".join(parts)


def normalize_origin_token(blocked_origin: str) -> str:
    """Convert collector normalized blocked_origin values to CSP source-list tokens."""
    low = blocked_origin.strip().lower()
    if low == "self":
        return "'self'"
    if low == "unsafe-inline":
        return "'unsafe-inline'"
    if low == "unsafe-eval":
        return "'unsafe-eval'"
    if low in ("data", "data:"):
        return "data:"
    if low in ("blob", "blob:"):
        return "blob:"
    if low in ("https", "https:"):
        return "https:"
    return blocked_origin.strip()


def is_origin_already_allowed(
    directive: str, token: str, dmap: Dict[str, List[str]]
) -> bool:
    """Return True if token is already permitted by directive (or its fallback)."""
    sources = dmap.get(directive)
    if sources is None and directive in DIRECTIVE_MERGE_MAP:
        sources = dmap.get(DIRECTIVE_MERGE_MAP[directive])
    if sources is None and directive in DEFAULT_SRC_FALLBACK_DIRECTIVES:
        sources = dmap.get("default-src", [])
    if not sources:
        return False
    low_sources = {s.lower() for s in sources}
    low_tok = token.lower()
    if low_tok in low_sources:
        return True
    if "https:" in low_sources and (low_tok.startswith("https://") or low_tok == "'self'"):
        return True
    if "*" in low_sources and low_tok.startswith(("http://", "https://")):
        return True
    return False


@dataclass
class TriageBucketItem:
    directive: str
    token: str
    count: int
    reason: str
    sample_documents: List[str] = field(default_factory=list)
    script_samples: List[str] = field(default_factory=list)


@dataclass
class TriageResult:
    app: str
    policy_version: str
    current_policy: str
    total_records: int
    merge_candidates: List[TriageBucketItem]
    needs_review: List[TriageBucketItem]
    already_allowed: List[TriageBucketItem]
    proposed_policy: Optional[str]


def triage_records(
    app: str,
    policy_version: str,
    current_policy: str,
    records: Sequence[Dict[str, Any]],
) -> TriageResult:
    """Classify VictoriaLogs records and synthesize a safe next-version policy."""
    dmap: Dict[str, List[str]] = {
        k: list(v) for k, v in csp_check.parse_csp(current_policy)
    }

    counts: Counter[Tuple[str, str]] = Counter()
    docs_by_pair: Dict[Tuple[str, str], List[str]] = defaultdict(list)
    samples_by_pair: Dict[Tuple[str, str], List[str]] = defaultdict(list)

    for rec in records:
        raw_dir = str(rec.get("directive", "")).strip().lower()
        raw_origin = str(rec.get("blocked_origin", "")).strip()
        if not raw_dir or not raw_origin:
            continue
        pair = (raw_dir, raw_origin)
        counts[pair] += 1
        doc_uri = str(rec.get("document_uri", "")).strip()
        if doc_uri and doc_uri not in docs_by_pair[pair] and len(docs_by_pair[pair]) < 3:
            docs_by_pair[pair].append(doc_uri)
        sample = str(rec.get("script_sample", "")).strip()
        if sample and sample not in samples_by_pair[pair] and len(samples_by_pair[pair]) < 3:
            samples_by_pair[pair].append(sample)

    merge_candidates: List[TriageBucketItem] = []
    needs_review: List[TriageBucketItem] = []
    already_allowed: List[TriageBucketItem] = []

    proposed_map: Dict[str, List[str]] = {k: list(v) for k, v in dmap.items()}
    has_script_inline_violation = False

    for (raw_dir, raw_origin), count in counts.most_common():
        target_dir = DIRECTIVE_MERGE_MAP.get(raw_dir, raw_dir)
        token = normalize_origin_token(raw_origin)
        item = TriageBucketItem(
            directive=target_dir,
            token=token,
            count=count,
            reason="",
            sample_documents=docs_by_pair[(raw_dir, raw_origin)],
            script_samples=samples_by_pair[(raw_dir, raw_origin)],
        )

        # Unknown / noise / extension schemes
        if raw_dir == "unknown" or raw_origin == "unknown" or any(
            raw_origin.lower().startswith(s) for s in NOISE_SCHEMES
        ):
            item.reason = "noise or unknown directive/origin (do not allowlist)"
            needs_review.append(item)
            continue

        if is_origin_already_allowed(target_dir, token, dmap):
            item.reason = "already covered by current policy"
            already_allowed.append(item)
            continue

        # Never auto-merge unsafe script keywords (spec §4 guardrail).
        if target_dir in ("script-src", "script-src-elem", "script-src-attr") and token in (
            "'unsafe-inline'",
            "'unsafe-eval'",
        ):
            if token == "'unsafe-eval'":
                hint = (
                    "single hit — check for app CSP self-test (e.g. FreshRSS Function() check) or browser extension"
                    if count == 1
                    else "requires explicit PR justification; verify app source vs browser extension"
                )
            else:
                has_script_inline_violation = True
                hint = "requires explicit justification or hash/nonce; inspect script_sample"
            item.reason = hint
            needs_review.append(item)
            continue

        # Safe origin / scheme merge candidate
        item.reason = "observed source"
        merge_candidates.append(item)
        existing = proposed_map.setdefault(target_dir, [])
        if token.lower() not in {t.lower() for t in existing}:
            existing.append(token)

    # Append 'report-sample' on script-src if inline script violations were seen.
    if has_script_inline_violation:
        s_list = proposed_map.setdefault("script-src", ["'self'"])
        if "'report-sample'" not in {t.lower() for t in s_list}:
            s_list.append("'report-sample'")

    proposed_policy: Optional[str] = None
    if merge_candidates or has_script_inline_violation:
        proposed_policy = format_csp(proposed_map)

    return TriageResult(
        app=app,
        policy_version=policy_version,
        current_policy=current_policy,
        total_records=len(records),
        merge_candidates=merge_candidates,
        needs_review=needs_review,
        already_allowed=already_allowed,
        proposed_policy=proposed_policy,
    )


def simplify_policy(policy: str, collector_url: str = SHARED_COLLECTOR_URL) -> Tuple[str, str]:
    """Simplify a CSP policy into (enforced_csp, stricter_report_only_csp).

    Collapses `'self'`-only fallback directives into `default-src 'self'` with
    explicit `object-src 'none'`, removes `'self'` from `img-src` when `https:`
    is already present, and generates a stricter Report-Only layer adding
    `base-uri 'self'` and `form-action 'self'` (never `frame-ancestors`, which
    browsers ignore in Report-Only).
    """
    raw_directives = csp_check.parse_csp(policy)
    dmap: Dict[str, List[str]] = {}
    for name, vals in raw_directives:
        if name in ("report-to", "report-uri"):
            continue
        target = DIRECTIVE_MERGE_MAP.get(name, name)
        existing = dmap.setdefault(target, [])
        for tok in vals:
            if tok.lower() not in {t.lower() for t in existing}:
                existing.append(tok)

    # Switch default-src 'none' -> default-src 'self' + object-src 'none'
    dmap["default-src"] = ["'self'"]
    if "object-src" not in dmap:
        dmap["object-src"] = ["'none'"]

    # Simplify img-src when https: already covers 'self'
    if "img-src" in dmap:
        low_img = {t.lower() for t in dmap["img-src"]}
        if "https:" in low_img and "'self'" in low_img:
            dmap["img-src"] = [t for t in dmap["img-src"] if t.lower() != "'self'"]

    # Drop any fallback directive that is solely ['self'] (now inherited from default-src 'self')
    for key in list(dmap.keys()):
        if key in DEFAULT_SRC_FALLBACK_DIRECTIVES:
            if [t.lower() for t in dmap[key]] == ["'self'"]:
                del dmap[key]

    enforced = dict(dmap)
    enforced["report-to"] = ["csp-endpoint"]
    enforced["report-uri"] = [collector_url]

    # Stricter Report-Only layer (suppresses fleet baseline and tests document hardening).
    report_only = {
        k: list(v)
        for k, v in dmap.items()
        if k not in csp_check.IGNORED_IN_REPORT_ONLY
    }
    report_only.setdefault("base-uri", ["'self'"])
    report_only.setdefault("form-action", ["'self'"])
    report_only["report-to"] = ["csp-endpoint"]
    report_only["report-uri"] = [collector_url]

    return format_csp(enforced), format_csp(report_only)


def extract_host_from_uri(uri: str) -> str:
    if not uri:
        return "(unknown)"
    parsed = urllib.parse.urlparse(uri)
    host = (parsed.hostname or "").lower()
    return host or "(unknown)"


def summarize_fleet_records(
    records: Sequence[Dict[str, Any]], allowlisted_hosts: Set[str]
) -> List[Dict[str, Any]]:
    """Group envoy-baseline records by document_uri hostname for onboarding prioritization."""
    by_host_total: Counter[str] = Counter()
    by_host_pairs: Dict[str, Counter[Tuple[str, str]]] = defaultdict(Counter)

    for rec in records:
        host = extract_host_from_uri(str(rec.get("document_uri", "")))
        directive = str(rec.get("directive", "unknown"))
        origin = str(rec.get("blocked_origin", "unknown"))
        by_host_total[host] += 1
        by_host_pairs[host][(directive, origin)] += 1

    # Normalize allowlisted hosts (strip ${SECRET_DOMAIN} prefix match fallback)
    allowlisted_prefixes = {
        h.split(".", 1)[0].lower() for h in allowlisted_hosts if "." in h
    }

    rows: List[Dict[str, Any]] = []
    for host, total in by_host_total.most_common():
        top_pairs = [
            {"directive": d, "blocked_origin": o, "count": c}
            for (d, o), c in by_host_pairs[host].most_common(5)
        ]
        prefix = host.split(".", 1)[0] if "." in host else host
        onboarded = host in allowlisted_hosts or prefix in allowlisted_prefixes
        rows.append(
            {
                "host": host,
                "violations": total,
                "distinct_pairs": len(by_host_pairs[host]),
                "onboarded": onboarded,
                "top_violations": top_pairs,
            }
        )
    return rows


def cmd_status(args: argparse.Namespace) -> int:
    repo_root = Path(args.root).resolve()
    items, _state = build_inventory(repo_root)
    if args.as_json:
        print(json.dumps([asdict(i) for i in items], indent=2))
        return 0

    print(
        f"{'APP':<18} {'MODE':<12} {'COLLECTOR':<18} {'VER':<4} {'UNSAFE':<7} {'PATH'}"
    )
    print("-" * 92)
    for item in items:
        ver = item.policy_version or "-"
        unsafe = "YES" if item.has_unsafe_script else "no"
        print(
            f"{item.app_id:<18} {item.mode:<12} {item.collector_mode:<18} {ver:<4} {unsafe:<7} {item.path}"
        )
    return 0


def fetch_records(
    args: argparse.Namespace, logsql: str
) -> List[Dict[str, Any]]:
    if args.from_file:
        return load_jsonl_file(Path(args.from_file))
    start = parse_window_to_rfc3339(args.window)
    client = VictoriaLogsClient(explicit_url=args.url)
    return client.query(logsql, start=start, limit=args.limit)


def cmd_fleet(args: argparse.Namespace) -> int:
    repo_root = Path(args.root).resolve()
    _items, state = build_inventory(repo_root)
    allowlisted = set(state.apps_config.hosts.keys()) if state.apps_config else set()

    logsql = f'app:envoy-baseline policy_version:{args.version} | fields document_uri, directive, blocked_origin'
    records = fetch_records(args, logsql)
    rows = summarize_fleet_records(records, allowlisted)

    if args.as_json:
        print(json.dumps({"total_records": len(records), "hosts": rows}, indent=2))
        return 0

    if not rows:
        print(f"No envoy-baseline violations found in window={args.window} (policy_version={args.version}).")
        return 0

    print(f"Fleet baseline violations (window={args.window}, total={len(records)}):")
    print(f"{'HOST':<36} {'COUNT':>7} {'PAIRS':>6} {'ONBOARDED':<10} TOP VIOLATIONS")
    print("-" * 100)
    for r in rows[: args.top]:
        top_str = ", ".join(
            f"{p['directive']}<-{p['blocked_origin']}({p['count']})"
            for p in r["top_violations"][:3]
        )
        status = "yes" if r["onboarded"] else "candidate"
        print(
            f"{r['host']:<36} {r['violations']:>7} {r['distinct_pairs']:>6} {status:<10} {top_str}"
        )
    return 0


def find_app_item(items: Sequence[AppInventoryItem], app: str) -> Optional[AppInventoryItem]:
    for item in items:
        if item.app_id == app:
            return item
    return None


def cmd_triage(args: argparse.Namespace) -> int:
    repo_root = Path(args.root).resolve()
    items, _state = build_inventory(repo_root)
    item = find_app_item(items, args.app)

    policy_version = args.version or (item.policy_version if item else None)
    if not policy_version:
        print(
            f"Error: could not determine policy_version for {args.app!r}; pass --version <N>",
            file=sys.stderr,
        )
        return 1

    current_policy = ""
    if item:
        current_policy = item.report_only_policy or item.enforce_policy or ""

    logsql = (
        f"app:{args.app} policy_version:{policy_version} "
        "| fields directive, blocked_origin, document_uri, script_sample, disposition"
    )
    records = fetch_records(args, logsql)
    result = triage_records(args.app, policy_version, current_policy, records)

    if args.as_json:
        print(json.dumps(asdict(result), indent=2))
        return 0

    print(f"App: {result.app} | policy_version: {result.policy_version} | records: {result.total_records}")
    if item:
        print(f"Manifest: {item.path} (version source: {item.version_source or 'n/a'})")
    if current_policy:
        print(f"Current policy:\n  {current_policy}")

    if result.total_records == 0:
        print("\nZero violations observed in window — ready for soak check / promotion!")
        if current_policy:
            enforced, ro = simplify_policy(current_policy)
            print("\nSuggested promoted policies:")
            print(f"  Content-Security-Policy:\n    {enforced}")
            print(f"  Content-Security-Policy-Report-Only:\n    {ro}")
        return 0

    if result.merge_candidates:
        print("\nMerge candidates (safe observed sources):")
        for c in result.merge_candidates:
            print(f"  + {c.directive}: {c.token}  ({c.count}x)")

    if result.needs_review:
        print("\nNeeds manual review (NOT auto-merged):")
        for r in result.needs_review:
            print(f"  ! {r.directive}: {r.token}  ({r.count}x) — {r.reason}")
            for doc in r.sample_documents:
                print(f"      document_uri:  {doc}")
            for smp in r.script_samples:
                print(f"      script_sample: {smp}")

    if result.already_allowed:
        print("\nAlready covered by current policy:")
        for a in result.already_allowed:
            print(f"  = {a.directive}: {a.token}  ({a.count}x)")

    if result.proposed_policy:
        next_v = int(policy_version) + 1 if policy_version.isdigit() else "?"
        print(f"\nProposed next policy (bump policy_version {policy_version} -> {next_v}):")
        print(f"  {result.proposed_policy}")
    return 0


def cmd_simplify(args: argparse.Namespace) -> int:
    repo_root = Path(args.root).resolve()
    items, _state = build_inventory(repo_root)
    item = find_app_item(items, args.app)
    if not item:
        print(f"Error: app {args.app!r} not found in kubernetes/apps/", file=sys.stderr)
        return 1

    base_policy = item.enforce_policy or item.report_only_policy or ""
    enforced, ro = simplify_policy(base_policy, collector_url=args.collector_url)
    next_v = str(int(item.policy_version) + 1) if item.policy_version and item.policy_version.isdigit() else "1"

    if args.as_json:
        print(
            json.dumps(
                {
                    "app": item.app_id,
                    "path": item.path,
                    "current_version": item.policy_version,
                    "next_version": next_v,
                    "enforced": enforced,
                    "report_only": ro,
                },
                indent=2,
            )
        )
        return 0

    print(f"# App: {item.app_id} ({item.path})")
    print(f"# Bump policy_version in {item.version_source or 'configmap.yaml'}: {item.policy_version or 'new'} -> {next_v}")
    print("            filters:")
    print("              - type: ResponseHeaderModifier")
    print("                responseHeaderModifier:")
    print("                  set:")
    print("                    - name: Reporting-Endpoints")
    print(f"                      value: 'csp-endpoint=\"{args.collector_url}\"'")
    print("                    - name: Content-Security-Policy")
    print(f'                      value: "{enforced}"')
    print("                    - name: Content-Security-Policy-Report-Only")
    print(f'                      value: "{ro}"')
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="CSP violation triage and simplification CLI.")
    parser.add_argument(
        "--root",
        default=str(Path(__file__).resolve().parent.parent),
        help="Repository root directory (default: auto-detected)",
    )
    parser.add_argument("--url", default=None, help="VictoriaLogs base URL (overrides VICTORIALOGS_URL / port-forward)")
    parser.add_argument("--from-file", default=None, help="Read VictoriaLogs JSONL records from a local file instead of querying")
    parser.add_argument("--window", default="24h", help="Lookback window (e.g. 30m, 24h, 7d, 2w, or RFC3339)")
    parser.add_argument("--limit", type=int, default=5000, help="Max VictoriaLogs records to fetch")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("status", help="List all apps with CSP headers / collector config")

    p_fleet = sub.add_parser("fleet", help="Rank non-onboarded apps from envoy-baseline violations")
    p_fleet.add_argument("--version", default="1", help="envoy-baseline policy_version (default: 1)")
    p_fleet.add_argument("--top", type=int, default=20, help="Max hosts to display")

    p_triage = sub.add_parser("triage", help="Triage violations for one app and propose next policy")
    p_triage.add_argument("app", help="App ID (e.g. freshrss)")
    p_triage.add_argument("--version", default=None, help="Override policy_version (default: auto-detected from repo)")

    p_simp = sub.add_parser("simplify", help="Propose simplified enforced + strict Report-Only headers")
    p_simp.add_argument("app", help="App ID (e.g. freshrss, immich, hermes)")
    p_simp.add_argument("--collector-url", default=SHARED_COLLECTOR_URL, help="Reporting URL to embed")

    args = parser.parse_args(argv)
    if args.command == "status":
        return cmd_status(args)
    if args.command == "fleet":
        return cmd_fleet(args)
    if args.command == "triage":
        return cmd_triage(args)
    if args.command == "simplify":
        return cmd_simplify(args)
    return 1


if __name__ == "__main__":
    sys.exit(main())
