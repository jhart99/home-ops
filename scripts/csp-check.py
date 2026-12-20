#!/usr/bin/env python3
"""CSP Policy & Collector Pipeline Linter.

Validates Content-Security-Policy headers, Envoy Gateway header modifiers,
per-app and fleet csp-collector HTTPRoutes, BackendTrafficPolicies, and
ReferenceGrants across kubernetes/apps/.

Pure Python standard library (zero external dependencies) so it runs
identically locally and in GitHub Actions without pip installs.

Usage:
    python3 scripts/csp-check.py
    python3 scripts/csp-check.py --strict
    python3 scripts/csp-check.py --diff-base origin/main
    python3 scripts/csp-check.py --json
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

# Known W3C CSP Level 2/3 directives.
KNOWN_DIRECTIVES: Set[str] = {
    # Fetch directives
    "default-src",
    "script-src",
    "script-src-elem",
    "script-src-attr",
    "style-src",
    "style-src-elem",
    "style-src-attr",
    "img-src",
    "font-src",
    "connect-src",
    "media-src",
    "object-src",
    "frame-src",
    "child-src",
    "worker-src",
    "manifest-src",
    "prefetch-src",
    "fenced-frame-src",
    # Document / navigation directives
    "base-uri",
    "sandbox",
    "form-action",
    "frame-ancestors",
    "navigate-to",
    # Reporting directives
    "report-uri",
    "report-to",
    # Other / legacy directives
    "upgrade-insecure-requests",
    "block-all-mixed-content",
    "plugin-types",
    "require-trusted-types-for",
    "trusted-types",
    "webrtc",
}

# Directives allowed to have no value tokens.
VALUELESS_DIRECTIVES: Set[str] = {
    "upgrade-insecure-requests",
    "block-all-mixed-content",
    "sandbox",
}

# Directives ignored by browsers when delivered via Content-Security-Policy-Report-Only (CSP3 §7.7.1).
IGNORED_IN_REPORT_ONLY: Set[str] = {
    "frame-ancestors",
    "sandbox",
}

# CSP keywords that MUST be single-quoted; bare forms are silently parsed as hostnames.
QUOTED_KEYWORDS: Set[str] = {
    "self",
    "none",
    "unsafe-inline",
    "unsafe-eval",
    "strict-dynamic",
    "report-sample",
    "wasm-unsafe-eval",
    "unsafe-hashes",
    "unsafe-allow-redirects",
    "unsafe-webtransport-hashes",
}

# Matches images/csp-collector/handlers.go appIDRe contract.
APP_ID_RE = re.compile(r"^[a-z0-9._-]{1,64}$")

# Matches RFC 8941 structured dictionary entries: token="url"
REPORTING_ENDPOINT_RE = re.compile(r'([A-Za-z0-9_.*-]+)\s*=\s*"([^"]*)"')

CSP_HEADER_ENFORCE = "content-security-policy"
CSP_HEADER_RO = "content-security-policy-report-only"
REPORTING_ENDPOINTS_HEADER = "reporting-endpoints"


@dataclass
class Finding:
    severity: str  # "ERROR" or "WARN"
    code: str
    path: str
    line: int
    message: str


@dataclass
class HeaderEntry:
    name: str
    value: str
    line: int


@dataclass
class HeaderModifierBlock:
    path: str
    kind: str
    doc_name: str
    namespace: str
    block_kind: str  # responseHeaderModifier | lateResponseHeaders | requestHeaderModifier
    line: int
    set_headers: List[HeaderEntry] = field(default_factory=list)
    remove_headers: List[Tuple[str, int]] = field(default_factory=list)
    hostnames: List[str] = field(default_factory=list)


@dataclass
class CollectorRoute:
    path: str
    name: str
    namespace: str
    line: int
    hostnames: List[str] = field(default_factory=list)
    csp_app: Optional[str] = None
    csp_app_line: int = 0
    policy_version: Optional[str] = None
    policy_version_line: int = 0


@dataclass
class BackendTrafficPolicyInfo:
    path: str
    name: str
    namespace: str
    line: int
    target_httproutes: List[str] = field(default_factory=list)
    has_request_buffer_limit: bool = False
    has_rate_limit: bool = False


@dataclass
class AppsConfigInfo:
    path: str
    line: int
    raw_json: str
    parse_error: Optional[str] = None
    default_app: Optional[str] = None
    default_policy_version: Optional[str] = None
    hosts: Dict[str, Tuple[str, str]] = field(default_factory=dict)


@dataclass
class ScanState:
    header_blocks: List[HeaderModifierBlock] = field(default_factory=list)
    collector_routes: List[CollectorRoute] = field(default_factory=list)
    btps: List[BackendTrafficPolicyInfo] = field(default_factory=list)
    reference_grant_namespaces: Set[str] = field(default_factory=set)
    apps_config: Optional[AppsConfigInfo] = None
    # Map app_dir -> hostnames declared in app manifests
    app_dir_hostnames: Dict[str, Set[str]] = field(default_factory=dict)
    # Map app_dir -> whether app reports to shared csp-collector ConfigMap allowlist
    shared_collector_app_dirs: Set[str] = field(default_factory=set)


def strip_yaml_comment(line: str) -> str:
    """Strip an unquoted trailing YAML comment (# ...) from a line."""
    in_single = False
    in_double = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "'" and not in_double:
            if in_single and i + 1 < n and line[i + 1] == "'":
                i += 2
                continue
            in_single = not in_single
        elif ch == '"' and not in_single:
            if ch == '"' and i > 0 and line[i - 1] == "\\":
                i += 1
                continue
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if i == 0 or line[i - 1].isspace():
                return line[:i].rstrip()
        i += 1
    return line.rstrip()


def unquote_yaml_scalar(raw: str) -> str:
    """Unquote a single-line YAML scalar (single-quoted, double-quoted, or bare)."""
    s = raw.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        inner = s[1:-1]
        return inner.replace('\\"', '"').replace("\\\\", "\\")
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1].replace("''", "'")
    return s


def line_indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def split_yaml_docs(text: str) -> List[List[Tuple[int, str]]]:
    """Split a YAML file into documents, preserving 1-based line numbers."""
    docs: List[List[Tuple[int, str]]] = []
    current: List[Tuple[int, str]] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        if re.match(r"^---\s*(#.*)?$", raw_line):
            if current:
                docs.append(current)
                current = []
            continue
        current.append((lineno, raw_line))
    if current:
        docs.append(current)
    return docs


def extract_indented_block(
    doc_lines: Sequence[Tuple[int, str]], start_idx: int, base_indent: int
) -> List[Tuple[int, str]]:
    """Return lines strictly more indented than base_indent starting after start_idx."""
    block: List[Tuple[int, str]] = []
    for idx in range(start_idx + 1, len(doc_lines)):
        lineno, raw = doc_lines[idx]
        cleaned = strip_yaml_comment(raw)
        if not cleaned.strip():
            continue
        if line_indent(cleaned) <= base_indent:
            break
        block.append((lineno, cleaned))
    return block


def parse_header_list_block(
    lines: Sequence[Tuple[int, str]], start_idx: int, parent_indent: int
) -> List[HeaderEntry]:
    """Parse a YAML list of {name: ..., value: ...} items under set:/addIfAbsent:/add:."""
    entries: List[HeaderEntry] = []
    block = extract_indented_block(lines, start_idx, parent_indent)
    cur_name: Optional[str] = None
    cur_value: Optional[str] = None
    cur_line: int = 0

    def flush() -> None:
        nonlocal cur_name, cur_value, cur_line
        if cur_name is not None and cur_value is not None:
            entries.append(HeaderEntry(name=cur_name, value=cur_value, line=cur_line))
        cur_name = None
        cur_value = None
        cur_line = 0

    for lineno, cleaned in block:
        stripped = cleaned.lstrip()
        if stripped.startswith("- "):
            flush()
            item_body = stripped[2:].strip()
            if ":" in item_body:
                k, v = item_body.split(":", 1)
                k = k.strip()
                v = unquote_yaml_scalar(v)
                if k == "name":
                    cur_name = v
                    cur_line = lineno
                elif k == "value":
                    cur_value = v
                    if not cur_line:
                        cur_line = lineno
        elif ":" in stripped:
            k, v = stripped.split(":", 1)
            k = k.strip()
            v = unquote_yaml_scalar(v)
            if k == "name":
                cur_name = v
                if not cur_line:
                    cur_line = lineno
            elif k == "value":
                cur_value = v
                cur_line = lineno
    flush()
    return entries


def parse_string_list_block(
    lines: Sequence[Tuple[int, str]], start_idx: int, parent_indent: int, inline_rest: str = ""
) -> List[Tuple[str, int]]:
    """Parse a YAML list of strings (block style or inline [a, b])."""
    items: List[Tuple[str, int]] = []
    rest = inline_rest.strip()
    if rest.startswith("[") and rest.endswith("]"):
        lineno = lines[start_idx][0]
        inner = rest[1:-1].strip()
        if inner:
            for part in inner.split(","):
                val = unquote_yaml_scalar(part)
                if val:
                    items.append((val, lineno))
        return items

    block = extract_indented_block(lines, start_idx, parent_indent)
    for lineno, cleaned in block:
        stripped = cleaned.lstrip()
        if stripped.startswith("- "):
            val = unquote_yaml_scalar(stripped[2:])
            if val:
                items.append((val, lineno))
    return items


def infer_namespace(rel_path: str, explicit_ns: Optional[str]) -> str:
    if explicit_ns:
        return explicit_ns
    parts = Path(rel_path).parts
    # Expected shape: kubernetes/apps/<namespace>/...
    if len(parts) >= 3 and parts[0] == "kubernetes" and parts[1] == "apps":
        return parts[2]
    return ""


def parse_doc_metadata(doc_lines: Sequence[Tuple[int, str]]) -> Tuple[str, str, Optional[str]]:
    """Extract top-level kind, metadata.name, and metadata.namespace."""
    kind = ""
    name = ""
    namespace: Optional[str] = None
    in_metadata = False
    meta_indent = 0

    for _lineno, raw in doc_lines:
        cleaned = strip_yaml_comment(raw)
        if not cleaned.strip():
            continue
        ind = line_indent(cleaned)
        stripped = cleaned.strip()

        if ind == 0:
            in_metadata = False
            if stripped.startswith("kind:"):
                kind = unquote_yaml_scalar(stripped.split(":", 1)[1])
            elif stripped == "metadata:":
                in_metadata = True
                meta_indent = 0
            continue

        if in_metadata:
            if ind <= meta_indent:
                in_metadata = False
                continue
            if ind == 2:
                if stripped.startswith("name:"):
                    name = unquote_yaml_scalar(stripped.split(":", 1)[1])
                elif stripped.startswith("namespace:"):
                    namespace = unquote_yaml_scalar(stripped.split(":", 1)[1])
    return kind, name, namespace


def scan_yaml_document(
    rel_path: str, doc_lines: Sequence[Tuple[int, str]], state: ScanState
) -> None:
    kind, doc_name, explicit_ns = parse_doc_metadata(doc_lines)
    if not kind:
        return
    namespace = infer_namespace(rel_path, explicit_ns)
    app_dir = str(Path(rel_path).parent)

    cleaned_lines: List[Tuple[int, str]] = [
        (ln, strip_yaml_comment(raw)) for ln, raw in doc_lines
    ]

    # Collect hostnames anywhere in HelmRelease / HTTPRoute for cross-checking.
    doc_hostnames: List[str] = []
    for idx, (_ln, cleaned) in enumerate(cleaned_lines):
        stripped = cleaned.lstrip()
        if stripped.startswith("hostnames:"):
            rest = stripped.split(":", 1)[1]
            for h, _hln in parse_string_list_block(cleaned_lines, idx, line_indent(cleaned), rest):
                doc_hostnames.append(h)
    if doc_hostnames:
        state.app_dir_hostnames.setdefault(app_dir, set()).update(doc_hostnames)

    # Extract ResponseHeaderModifier / lateResponseHeaders / RequestHeaderModifier blocks.
    doc_req_headers: List[HeaderEntry] = []
    for idx, (lineno, cleaned) in enumerate(cleaned_lines):
        stripped = cleaned.lstrip()
        block_kind: Optional[str] = None
        if stripped == "responseHeaderModifier:":
            block_kind = "responseHeaderModifier"
        elif stripped == "lateResponseHeaders:":
            block_kind = "lateResponseHeaders"
        elif stripped == "requestHeaderModifier:":
            block_kind = "requestHeaderModifier"
        if not block_kind:
            continue

        base_ind = line_indent(cleaned)
        sub_lines = extract_indented_block(cleaned_lines, idx, base_ind)
        # Walk upward to find the nearest enclosing route block's hostnames: key
        # (prevents sibling non-CSP routes in multi-route HelmReleases, e.g. s3 API
        # alongside a UI route, from being required in apps.json).
        scoped_hostnames: List[str] = []
        min_ind = base_ind
        for back_idx in range(idx - 1, -1, -1):
            _bln, bcleaned = cleaned_lines[back_idx]
            if not bcleaned.strip():
                continue
            bind = line_indent(bcleaned)
            if bind < min_ind:
                min_ind = bind
            if bind == min_ind and bcleaned.lstrip().startswith("hostnames:"):
                rest = bcleaned.lstrip().split(":", 1)[1]
                scoped_hostnames = [
                    h for h, _hln in parse_string_list_block(cleaned_lines, back_idx, bind, rest)
                ]
                break

        mod = HeaderModifierBlock(
            path=rel_path,
            kind=kind,
            doc_name=doc_name,
            namespace=namespace,
            block_kind=block_kind,
            line=lineno,
            hostnames=scoped_hostnames or list(doc_hostnames),
        )
        for s_idx, (_sln, scleaned) in enumerate(sub_lines):
            s_stripped = scleaned.lstrip()
            s_ind = line_indent(scleaned)
            if s_stripped.startswith(("set:", "addIfAbsent:", "add:")):
                entries = parse_header_list_block(sub_lines, s_idx, s_ind)
                mod.set_headers.extend(entries)
            elif s_stripped.startswith("remove:"):
                rest = s_stripped.split(":", 1)[1]
                mod.remove_headers.extend(
                    parse_string_list_block(sub_lines, s_idx, s_ind, rest)
                )

        if block_kind == "requestHeaderModifier":
            doc_req_headers.extend(mod.set_headers)
        else:
            state.header_blocks.append(mod)

    # Identify collector HTTPRoutes (backendRefs pointing to csp-collector).
    if kind == "HTTPRoute":
        targets_collector = False
        for idx, (_ln, cleaned) in enumerate(cleaned_lines):
            if cleaned.lstrip() == "backendRefs:":
                b_block = extract_indented_block(cleaned_lines, idx, line_indent(cleaned))
                for _bln, bcleaned in b_block:
                    bstripped = bcleaned.lstrip()
                    if bstripped.startswith("- name:"):
                        val = unquote_yaml_scalar(bstripped.split(":", 1)[1])
                        if val == "csp-collector":
                            targets_collector = True
                    elif bstripped.startswith("name:"):
                        val = unquote_yaml_scalar(bstripped.split(":", 1)[1])
                        if val == "csp-collector":
                            targets_collector = True
        if targets_collector:
            first_line = doc_lines[0][0] if doc_lines else 1
            route = CollectorRoute(
                path=rel_path,
                name=doc_name,
                namespace=namespace,
                line=first_line,
                hostnames=doc_hostnames,
            )
            for h in doc_req_headers:
                lname = h.name.lower()
                if lname == "x-csp-app":
                    route.csp_app = h.value
                    route.csp_app_line = h.line
                elif lname == "x-csp-policy-version":
                    route.policy_version = h.value
                    route.policy_version_line = h.line
            state.collector_routes.append(route)

    # Identify ReferenceGrants in observability allowing HTTPRoutes to csp-collector.
    if kind == "ReferenceGrant" and namespace == "observability":
        allows_collector = False
        from_namespaces: Set[str] = set()
        for idx, (_ln, cleaned) in enumerate(cleaned_lines):
            stripped = cleaned.lstrip()
            if stripped == "to:":
                to_block = extract_indented_block(cleaned_lines, idx, line_indent(cleaned))
                cur_kind = ""
                cur_name: Optional[str] = None

                def eval_to() -> None:
                    nonlocal allows_collector
                    if cur_kind == "Service" and (cur_name is None or cur_name == "csp-collector"):
                        allows_collector = True

                for _tln, tcleaned in to_block:
                    ts = tcleaned.lstrip()
                    if ts.startswith("- "):
                        eval_to()
                        cur_kind = ""
                        cur_name = None
                        ts = ts[2:].strip()
                    if ":" in ts:
                        k, v = ts.split(":", 1)
                        k = k.strip()
                        v = unquote_yaml_scalar(v)
                        if k == "kind":
                            cur_kind = v
                        elif k == "name":
                            cur_name = v
                eval_to()
            elif stripped == "from:":
                from_block = extract_indented_block(cleaned_lines, idx, line_indent(cleaned))
                cur_kind = ""
                cur_ns = ""

                def eval_from() -> None:
                    if cur_kind == "HTTPRoute" and cur_ns:
                        from_namespaces.add(cur_ns)

                for _fln, fcleaned in from_block:
                    fs = fcleaned.lstrip()
                    if fs.startswith("- "):
                        eval_from()
                        cur_kind = ""
                        cur_ns = ""
                        fs = fs[2:].strip()
                    if ":" in fs:
                        k, v = fs.split(":", 1)
                        k = k.strip()
                        v = unquote_yaml_scalar(v)
                        if k == "kind":
                            cur_kind = v
                        elif k == "namespace":
                            cur_ns = v
                eval_from()
        if allows_collector:
            state.reference_grant_namespaces.update(from_namespaces)

    # Identify csp-collector-apps ConfigMap containing apps.json allowlist.
    if kind == "ConfigMap" and doc_name == "csp-collector-apps":
        for idx, (lineno, raw) in enumerate(doc_lines):
            stripped = raw.lstrip()
            if stripped.startswith("apps.json:"):
                key_indent = line_indent(raw)
                body_lines: List[str] = []
                for j in range(idx + 1, len(doc_lines)):
                    _jln, jraw = doc_lines[j]
                    if not jraw.strip():
                        body_lines.append("")
                        continue
                    if line_indent(jraw) <= key_indent:
                        break
                    body_lines.append(jraw)
                # Dedent common leading indentation of the YAML literal scalar.
                non_empty = [l for l in body_lines if l.strip()]
                min_ind = min((line_indent(l) for l in non_empty), default=0)
                raw_json = "\n".join(l[min_ind:] if len(l) >= min_ind else "" for l in body_lines).strip()
                cfg = AppsConfigInfo(path=rel_path, line=lineno, raw_json=raw_json)
                try:
                    data = json.loads(raw_json)
                    if not isinstance(data, dict):
                        cfg.parse_error = "apps.json top-level value must be a JSON object"
                    else:
                        if "default_app" in data:
                            cfg.default_app = str(data["default_app"])
                        if "default_policy_version" in data:
                            cfg.default_policy_version = str(data["default_policy_version"])
                        raw_hosts = data.get("hosts", {})
                        if isinstance(raw_hosts, dict):
                            for h, entry in raw_hosts.items():
                                if isinstance(entry, dict):
                                    cfg.hosts[str(h).strip().lower()] = (
                                        str(entry.get("app", "")),
                                        str(entry.get("policy_version", "")),
                                    )
                                else:
                                    cfg.parse_error = f"hosts[{h!r}] must be an object"
                        else:
                            cfg.parse_error = "apps.json 'hosts' must be a JSON object"
                except json.JSONDecodeError as exc:
                    cfg.parse_error = f"invalid JSON in apps.json: {exc}"
                state.apps_config = cfg
                break

    # Identify BackendTrafficPolicies targeting HTTPRoutes.
    if kind == "BackendTrafficPolicy":
        first_line = doc_lines[0][0] if doc_lines else 1
        btp = BackendTrafficPolicyInfo(
            path=rel_path, name=doc_name, namespace=namespace, line=first_line
        )
        for idx, (_ln, cleaned) in enumerate(cleaned_lines):
            stripped = cleaned.lstrip()
            if stripped == "targetRefs:":
                t_block = extract_indented_block(cleaned_lines, idx, line_indent(cleaned))
                cur_kind = ""
                cur_name = ""

                def eval_ref() -> None:
                    if cur_kind == "HTTPRoute" and cur_name:
                        btp.target_httproutes.append(cur_name)

                for _tln, tcleaned in t_block:
                    ts = tcleaned.lstrip()
                    if ts.startswith("- "):
                        eval_ref()
                        cur_kind = ""
                        cur_name = ""
                        ts = ts[2:].strip()
                    if ":" in ts:
                        k, v = ts.split(":", 1)
                        k = k.strip()
                        v = unquote_yaml_scalar(v)
                        if k == "kind":
                            cur_kind = v
                        elif k == "name":
                            cur_name = v
                eval_ref()
            elif stripped == "requestBuffer:":
                rb_block = extract_indented_block(cleaned_lines, idx, line_indent(cleaned))
                for _rln, rcleaned in rb_block:
                    if rcleaned.lstrip().startswith("limit:"):
                        btp.has_request_buffer_limit = True
            elif stripped == "rateLimit:":
                btp.has_rate_limit = True
        state.btps.append(btp)


def parse_csp(policy: str) -> List[Tuple[str, List[str]]]:
    """Parse a CSP header value into [(directive_name, [tokens...]), ...]."""
    directives: List[Tuple[str, List[str]]] = []
    for raw_part in policy.split(";"):
        part = raw_part.strip()
        if not part:
            continue
        tokens = part.split()
        directives.append((tokens[0].lower(), tokens[1:]))
    return directives


def parse_reporting_endpoints(value: str) -> Dict[str, str]:
    """Parse Reporting-Endpoints header into {endpoint_name: url}."""
    return {m.group(1): m.group(2) for m in REPORTING_ENDPOINT_RE.finditer(value)}


def check_csp_header(
    header: HeaderEntry,
    rel_path: str,
    is_report_only: bool,
    reporting_endpoints: Dict[str, str],
    is_envoy_gateway: bool,
    findings: List[Finding],
) -> Tuple[Optional[str], Optional[str]]:
    """Validate one CSP or CSP-Report-Only header. Returns (report_to, report_uri)."""
    directives = parse_csp(header.value)
    if not directives:
        findings.append(
            Finding("ERROR", "empty-policy", rel_path, header.line, f"{header.name} is empty")
        )
        return None, None

    seen_directives: Set[str] = set()
    directive_map: Dict[str, List[str]] = {}
    report_to: Optional[str] = None
    report_uri: Optional[str] = None

    for name, values in directives:
        if name not in KNOWN_DIRECTIVES:
            findings.append(
                Finding(
                    "ERROR",
                    "unknown-directive",
                    rel_path,
                    header.line,
                    f"{header.name}: unknown directive {name!r} (typo or stray token?)",
                )
            )
            continue

        if name in seen_directives:
            findings.append(
                Finding(
                    "ERROR",
                    "duplicate-directive",
                    rel_path,
                    header.line,
                    f"{header.name}: duplicate directive {name!r} (browsers ignore duplicates)",
                )
            )
            continue
        seen_directives.add(name)
        directive_map[name] = values

        if not values and name not in VALUELESS_DIRECTIVES:
            findings.append(
                Finding(
                    "ERROR",
                    "empty-directive",
                    rel_path,
                    header.line,
                    f"{header.name}: directive {name!r} requires at least one value",
                )
            )
            continue

        if is_report_only and name in IGNORED_IN_REPORT_ONLY:
            findings.append(
                Finding(
                    "ERROR",
                    "ignored-in-report-only",
                    rel_path,
                    header.line,
                    f"{header.name}: directive {name!r} is ignored by browsers in Report-Only mode",
                )
            )

        if name == "report-to":
            report_to = values[0]
            if report_to not in reporting_endpoints:
                findings.append(
                    Finding(
                        "ERROR",
                        "missing-reporting-endpoint",
                        rel_path,
                        header.line,
                        f"{header.name}: report-to {report_to!r} has no matching Reporting-Endpoints entry in this header modifier",
                    )
                )
            if is_envoy_gateway and report_to == "csp-endpoint":
                findings.append(
                    Finding(
                        "ERROR",
                        "fleet-endpoint-collision",
                        rel_path,
                        header.line,
                        "envoy-gateway baseline must not use 'csp-endpoint' (reserved for per-app routes; use 'fleet-csp')",
                    )
                )
            if not is_envoy_gateway and report_to == "fleet-csp":
                findings.append(
                    Finding(
                        "ERROR",
                        "fleet-endpoint-collision",
                        rel_path,
                        header.line,
                        "app route must not use 'fleet-csp' (reserved for envoy-gateway baseline; use 'csp-endpoint')",
                    )
                )
            continue

        if name == "report-uri":
            report_uri = values[0]
            continue

        # Source-list checks
        seen_tokens: Set[str] = set()
        if "'none'" in [v.lower() for v in values] and len(values) > 1:
            findings.append(
                Finding(
                    "ERROR",
                    "none-with-other-sources",
                    rel_path,
                    header.line,
                    f"{header.name}: {name} combines 'none' with other sources",
                )
            )

        for tok in values:
            low = tok.lower()
            if low in QUOTED_KEYWORDS:
                findings.append(
                    Finding(
                        "ERROR",
                        "unquoted-keyword",
                        rel_path,
                        header.line,
                        f"{header.name}: {name} has unquoted keyword {tok!r} (should be '{low}')",
                    )
                )
            if low in seen_tokens:
                findings.append(
                    Finding(
                        "WARN",
                        "duplicate-source",
                        rel_path,
                        header.line,
                        f"{header.name}: {name} repeats source {tok!r}",
                    )
                )
            seen_tokens.add(low)

    # Cross-browser reporting parity check
    if report_to and not report_uri:
        findings.append(
            Finding(
                "WARN",
                "missing-report-uri",
                rel_path,
                header.line,
                f"{header.name}: sets report-to {report_to!r} without report-uri (Firefox/Safari fallback)",
            )
        )
    elif report_uri and not report_to:
        findings.append(
            Finding(
                "WARN",
                "missing-report-to",
                rel_path,
                header.line,
                f"{header.name}: sets report-uri {report_uri!r} without report-to (modern Chromium Reporting API)",
            )
        )

    # Advisory warning for unsafe script-src keywords
    effective_script = directive_map.get("script-src") or directive_map.get("script-src-elem")
    if effective_script is None:
        effective_script = directive_map.get("default-src", [])
    unsafe_used = [
        tok for tok in effective_script if tok.lower() in ("'unsafe-inline'", "'unsafe-eval'")
    ]
    if unsafe_used and not is_envoy_gateway:
        findings.append(
            Finding(
                "WARN",
                "unsafe-script-src",
                rel_path,
                header.line,
                f"{header.name}: allows {', '.join(unsafe_used)} for scripts (requires explicit justification)",
            )
        )

    return report_to, report_uri


def validate_state(state: ScanState) -> List[Finding]:
    findings: List[Finding] = []

    # Index collector routes by (namespace, name) and by namespace + hostname.
    routes_by_ns_name: Dict[Tuple[str, str], CollectorRoute] = {}
    routes_by_ns: Dict[str, List[CollectorRoute]] = {}
    for route in state.collector_routes:
        routes_by_ns_name[(route.namespace, route.name)] = route
        routes_by_ns.setdefault(route.namespace, []).append(route)

    # Index BTPs targeting HTTPRoutes by (namespace, httproute_name).
    btp_by_target: Dict[Tuple[str, str], BackendTrafficPolicyInfo] = {}
    for btp in state.btps:
        for target in btp.target_httproutes:
            btp_by_target[(btp.namespace, target)] = btp

    # 1. Validate every header modifier block that touches CSP or Reporting-Endpoints.
    for mod in state.header_blocks:
        set_map: Dict[str, HeaderEntry] = {h.name.lower(): h for h in mod.set_headers}
        has_csp_activity = any(
            k in set_map
            for k in (CSP_HEADER_ENFORCE, CSP_HEADER_RO, REPORTING_ENDPOINTS_HEADER)
        ) or any(
            r.lower() in (CSP_HEADER_ENFORCE, CSP_HEADER_RO, REPORTING_ENDPOINTS_HEADER)
            for r, _ in mod.remove_headers
        )
        if not has_csp_activity:
            continue

        is_envoy_gateway = (
            mod.kind == "ClientTrafficPolicy"
            and mod.namespace == "network"
            and "envoy-gateway" in mod.path
        )

        # Redundant remove entries already overwritten by set
        for rem_name, rem_line in mod.remove_headers:
            if rem_name.lower() in set_map:
                findings.append(
                    Finding(
                        "WARN",
                        "redundant-remove",
                        mod.path,
                        rem_line,
                        f"remove {rem_name!r} is redundant because set already overwrites it",
                    )
                )

        reporting_endpoints: Dict[str, str] = {}
        if REPORTING_ENDPOINTS_HEADER in set_map:
            re_entry = set_map[REPORTING_ENDPOINTS_HEADER]
            reporting_endpoints = parse_reporting_endpoints(re_entry.value)
            if not reporting_endpoints:
                findings.append(
                    Finding(
                        "ERROR",
                        "malformed-reporting-endpoints",
                        mod.path,
                        re_entry.line,
                        f'Reporting-Endpoints value {re_entry.value!r} does not match name="url" syntax',
                    )
                )

        uses_per_app_collector = any(
            url.startswith("/__csp-collector") for url in reporting_endpoints.values()
        )
        uses_shared_collector = any(
            "csp-collector." in url and url.endswith("/ingest")
            for url in reporting_endpoints.values()
        )

        for hdr_key, is_ro in ((CSP_HEADER_ENFORCE, False), (CSP_HEADER_RO, True)):
            if hdr_key in set_map:
                _rt, ruri = check_csp_header(
                    set_map[hdr_key],
                    mod.path,
                    is_ro,
                    reporting_endpoints,
                    is_envoy_gateway,
                    findings,
                )
                if ruri and ruri.startswith("/__csp-collector"):
                    uses_per_app_collector = True
                if ruri and "csp-collector." in ruri and ruri.endswith("/ingest"):
                    uses_shared_collector = True

        is_onboarded_app = (uses_per_app_collector or uses_shared_collector) and not is_envoy_gateway
        if uses_shared_collector and not is_envoy_gateway:
            state.shared_collector_app_dirs.add(str(Path(mod.path).parent))

        # Promoted app missing Content-Security-Policy-Report-Only suppressor
        if CSP_HEADER_ENFORCE in set_map and CSP_HEADER_RO not in set_map and not is_envoy_gateway:
            if is_onboarded_app:
                findings.append(
                    Finding(
                        "ERROR",
                        "missing-ro-suppressor",
                        mod.path,
                        set_map[CSP_HEADER_ENFORCE].line,
                        "promoted CSP app sets Content-Security-Policy without Content-Security-Policy-Report-Only; "
                        "Envoy Gateway addIfAbsent will re-attach the fleet baseline and emit envoy-baseline noise",
                    )
                )
            else:
                findings.append(
                    Finding(
                        "WARN",
                        "missing-ro-suppressor",
                        mod.path,
                        set_map[CSP_HEADER_ENFORCE].line,
                        "sets Content-Security-Policy without Content-Security-Policy-Report-Only "
                        "(Envoy Gateway addIfAbsent will still attach the fleet baseline report-only header)",
                    )
                )

        # If an app uses /__csp-collector, confirm a matching collector HTTPRoute exists in its namespace.
        if uses_per_app_collector and not is_envoy_gateway:
            app_dir = str(Path(mod.path).parent)
            app_hosts = state.app_dir_hostnames.get(app_dir, set())
            ns_routes = routes_by_ns.get(mod.namespace, [])
            matched_route = False
            for r in ns_routes:
                if not app_hosts or (set(r.hostnames) & app_hosts):
                    matched_route = True
                    break
            if not matched_route:
                findings.append(
                    Finding(
                        "ERROR",
                        "missing-collector-route",
                        mod.path,
                        mod.line,
                        f"references /__csp-collector but no collector HTTPRoute found in namespace {mod.namespace!r} matching {sorted(app_hosts)}",
                    )
                )

        # If an app reports directly to the shared csp-collector URL, verify its host(s) are allowlisted in csp-collector-apps ConfigMap.
        if uses_shared_collector and not is_envoy_gateway:
            app_dir = str(Path(mod.path).parent)
            raw_hosts = mod.hostnames if mod.hostnames else state.app_dir_hostnames.get(app_dir, set())
            app_hosts = {h.strip().lower() for h in raw_hosts}
            cfg = state.apps_config
            if cfg is None:
                findings.append(
                    Finding(
                        "ERROR",
                        "missing-apps-config-host",
                        mod.path,
                        mod.line,
                        "reports to shared csp-collector endpoint but no csp-collector-apps ConfigMap was found",
                    )
                )
            elif app_hosts:
                missing_hosts = sorted(h for h in app_hosts if h not in cfg.hosts)
                if missing_hosts:
                    findings.append(
                        Finding(
                            "ERROR",
                            "missing-apps-config-host",
                            mod.path,
                            mod.line,
                            f"reports to shared csp-collector endpoint but host(s) {missing_hosts} are missing from {cfg.path} (apps.json)",
                        )
                    )

    # 1b. Validate csp-collector-apps ConfigMap if present.
    if state.apps_config is not None:
        cfg = state.apps_config
        if cfg.parse_error:
            findings.append(
                Finding("ERROR", "invalid-apps-config", cfg.path, cfg.line, cfg.parse_error)
            )
        else:
            if cfg.default_app and not APP_ID_RE.match(cfg.default_app):
                findings.append(
                    Finding(
                        "ERROR",
                        "invalid-apps-config",
                        cfg.path,
                        cfg.line,
                        f"apps.json default_app {cfg.default_app!r} does not match {APP_ID_RE.pattern}",
                    )
                )
            if cfg.default_app and (
                not cfg.default_policy_version
                or not cfg.default_policy_version.isdigit()
                or int(cfg.default_policy_version) < 1
            ):
                findings.append(
                    Finding(
                        "ERROR",
                        "invalid-apps-config",
                        cfg.path,
                        cfg.line,
                        f"apps.json default_policy_version must be a positive integer (got {cfg.default_policy_version!r})",
                    )
                )
            for host, (app_id, pv) in sorted(cfg.hosts.items()):
                if not host or any(ch in host for ch in " /:\t\r\n"):
                    findings.append(
                        Finding(
                            "ERROR",
                            "invalid-apps-config",
                            cfg.path,
                            cfg.line,
                            f"apps.json host key {host!r} must be a bare hostname (no scheme or port)",
                        )
                    )
                if not APP_ID_RE.match(app_id):
                    findings.append(
                        Finding(
                            "ERROR",
                            "invalid-apps-config",
                            cfg.path,
                            cfg.line,
                            f"apps.json host {host!r} has invalid app {app_id!r}",
                        )
                    )
                if not pv.isdigit() or int(pv) < 1:
                    findings.append(
                        Finding(
                            "ERROR",
                            "invalid-apps-config",
                            cfg.path,
                            cfg.line,
                            f"apps.json host {host!r} must have positive integer policy_version (got {pv!r})",
                        )
                    )

    # 2. Validate every collector HTTPRoute.
    for route in state.collector_routes:
        if not route.csp_app or not APP_ID_RE.match(route.csp_app):
            findings.append(
                Finding(
                    "ERROR",
                    "invalid-csp-app",
                    route.path,
                    route.csp_app_line or route.line,
                    f"collector HTTPRoute {route.name!r} must set X-CSP-App matching {APP_ID_RE.pattern} (got {route.csp_app!r})",
                )
            )

        if not route.policy_version or not route.policy_version.isdigit() or int(route.policy_version) < 1:
            findings.append(
                Finding(
                    "ERROR",
                    "invalid-policy-version",
                    route.path,
                    route.policy_version_line or route.line,
                    f"collector HTTPRoute {route.name!r} must set X-CSP-Policy-Version to a positive integer (got {route.policy_version!r})",
                )
            )

        btp = btp_by_target.get((route.namespace, route.name))
        if not btp:
            findings.append(
                Finding(
                    "ERROR",
                    "missing-collector-btp",
                    route.path,
                    route.line,
                    f"collector HTTPRoute {route.namespace}/{route.name} has no matching BackendTrafficPolicy (body limit + rate limit required)",
                )
            )
        else:
            if not btp.has_request_buffer_limit:
                findings.append(
                    Finding(
                        "ERROR",
                        "missing-request-buffer-limit",
                        btp.path,
                        btp.line,
                        f"BackendTrafficPolicy {btp.name!r} targeting collector route must set requestBuffer.limit",
                    )
                )
            if not btp.has_rate_limit:
                findings.append(
                    Finding(
                        "ERROR",
                        "missing-rate-limit",
                        btp.path,
                        btp.line,
                        f"BackendTrafficPolicy {btp.name!r} targeting collector route must configure rateLimit",
                    )
                )

        if route.namespace != "observability" and route.namespace not in state.reference_grant_namespaces:
            findings.append(
                Finding(
                    "ERROR",
                    "missing-reference-grant",
                    route.path,
                    route.line,
                    f"cross-namespace collector HTTPRoute in {route.namespace!r} is not allowed by observability ReferenceGrant for csp-collector",
                )
            )

    return findings


def scan_repo_apps(repo_root: Path) -> ScanState:
    apps_dir = repo_root / "kubernetes" / "apps"
    state = ScanState()
    if not apps_dir.is_dir():
        return state
    for dirpath, _dirnames, filenames in os.walk(apps_dir):
        for fname in sorted(filenames):
            if not fname.endswith((".yaml", ".yml")):
                continue
            full_path = Path(dirpath) / fname
            rel_path = str(full_path.relative_to(repo_root))
            try:
                text = full_path.read_text(encoding="utf-8")
            except OSError:
                continue
            for doc in split_yaml_docs(text):
                scan_yaml_document(rel_path, doc, state)
    return state


def scan_git_ref_apps(
    repo_root: Path, git_ref: str, target_dirs: Sequence[str]
) -> Optional[ScanState]:
    """Scan only the relevant app directories at a given git ref for diff-based checks."""
    if not target_dirs:
        return ScanState()
    # Verify git_ref resolves first so an invalid ref returns None instead of empty.
    try:
        subprocess.check_output(
            ["git", "rev-parse", "--verify", f"{git_ref}^{{commit}}"],
            cwd=repo_root,
            stderr=subprocess.PIPE,
            text=True,
        )
    except subprocess.CalledProcessError:
        return None

    try:
        ls_out = subprocess.check_output(
            ["git", "ls-tree", "-r", "--name-only", git_ref, "--", *sorted(set(target_dirs))],
            cwd=repo_root,
            stderr=subprocess.PIPE,
            text=True,
        )
    except subprocess.CalledProcessError:
        return None

    state = ScanState()
    for rel_path in ls_out.splitlines():
        if not rel_path.endswith((".yaml", ".yml")):
            continue
        try:
            text = subprocess.check_output(
                ["git", "show", f"{git_ref}:{rel_path}"],
                cwd=repo_root,
                stderr=subprocess.PIPE,
                text=True,
            )
        except subprocess.CalledProcessError:
            continue
        for doc in split_yaml_docs(text):
            scan_yaml_document(rel_path, doc, state)
    return state


def collect_app_csp_policies(state: ScanState) -> Dict[str, Dict[str, str]]:
    """Map app_dir -> {header_name_lower: value} for apps setting CSP headers."""
    policies: Dict[str, Dict[str, str]] = {}
    for mod in state.header_blocks:
        app_dir = str(Path(mod.path).parent)
        for h in mod.set_headers:
            lname = h.name.lower()
            if lname in (CSP_HEADER_ENFORCE, CSP_HEADER_RO):
                policies.setdefault(app_dir, {})[lname] = h.value
    return policies


def check_version_bumps(
    repo_root: Path, diff_base: str, current_state: ScanState
) -> List[Finding]:
    """Verify X-CSP-Policy-Version incremented when an onboarded app's CSP changed."""
    findings: List[Finding] = []
    fleet_policy_dir = "kubernetes/apps/network/envoy-gateway/app"

    cur_routes_by_dir: Dict[str, CollectorRoute] = {
        str(Path(r.path).parent): r for r in current_state.collector_routes
    }
    target_dirs: List[str] = list(cur_routes_by_dir.keys())
    target_dirs.extend(sorted(current_state.shared_collector_app_dirs))
    if current_state.apps_config is not None:
        target_dirs.append(str(Path(current_state.apps_config.path).parent))
    if any(r.csp_app == "envoy-baseline" for r in current_state.collector_routes):
        target_dirs.append(fleet_policy_dir)

    base_state = scan_git_ref_apps(repo_root, diff_base, target_dirs)
    if base_state is None:
        findings.append(
            Finding(
                "WARN",
                "diff-base-unavailable",
                ".",
                0,
                f"could not read git ref {diff_base!r}; skipped version-bump check",
            )
        )
        return findings

    base_policies = collect_app_csp_policies(base_state)
    cur_policies = collect_app_csp_policies(current_state)

    base_routes_by_dir: Dict[str, CollectorRoute] = {
        str(Path(r.path).parent): r for r in base_state.collector_routes
    }

    for route_dir, cur_route in cur_routes_by_dir.items():
        base_route = base_routes_by_dir.get(route_dir)
        if not base_route:
            # Newly onboarded collector route in this diff; v1 check already handled.
            continue
        policy_dir = fleet_policy_dir if cur_route.csp_app == "envoy-baseline" else route_dir
        if base_policies.get(policy_dir) != cur_policies.get(policy_dir):
            try:
                old_v = int(base_route.policy_version or "0")
                new_v = int(cur_route.policy_version or "0")
            except ValueError:
                continue
            if new_v <= old_v:
                findings.append(
                    Finding(
                        "ERROR",
                        "missing-version-bump",
                        cur_route.path,
                        cur_route.policy_version_line or cur_route.line,
                        f"CSP policy in {policy_dir} changed vs {diff_base} but X-CSP-Policy-Version stayed at {new_v} (expected {old_v + 1})",
                    )
                )

    # Check version bumps for apps using the shared csp-collector-apps ConfigMap.
    if current_state.apps_config is not None and base_state.apps_config is not None:
        base_hosts = base_state.apps_config.hosts
        cur_hosts = current_state.apps_config.hosts
        for app_dir in sorted(current_state.shared_collector_app_dirs):
            if app_dir in cur_routes_by_dir:
                continue
            if base_policies.get(app_dir) is None or base_policies.get(app_dir) == cur_policies.get(app_dir):
                continue
            for host in sorted(h.strip().lower() for h in current_state.app_dir_hostnames.get(app_dir, set())):
                if host not in base_hosts or host not in cur_hosts:
                    continue
                try:
                    old_v = int(base_hosts[host][1])
                    new_v = int(cur_hosts[host][1])
                except ValueError:
                    continue
                if new_v <= old_v:
                    findings.append(
                        Finding(
                            "ERROR",
                            "missing-version-bump",
                            current_state.apps_config.path,
                            current_state.apps_config.line,
                            f"CSP policy in {app_dir} changed vs {diff_base} but apps.json policy_version for {host!r} stayed at {new_v} (expected {old_v + 1})",
                        )
                    )
    return findings


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Lint CSP headers and collector routes.")
    parser.add_argument(
        "--root",
        default=str(Path(__file__).resolve().parent.parent),
        help="Repository root directory (default: auto-detected)",
    )
    parser.add_argument(
        "--diff-base",
        default=None,
        help="Git ref to compare against for X-CSP-Policy-Version bump checks (e.g. origin/main)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero on WARN findings as well as ERROR findings",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output findings as JSON",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress summary output when there are no findings",
    )
    args = parser.parse_args(argv)

    repo_root = Path(args.root).resolve()
    state = scan_repo_apps(repo_root)
    findings = validate_state(state)

    if args.diff_base:
        findings.extend(check_version_bumps(repo_root, args.diff_base, state))

    findings.sort(key=lambda f: (0 if f.severity == "ERROR" else 1, f.path, f.line, f.code))

    errors = [f for f in findings if f.severity == "ERROR"]
    warnings = [f for f in findings if f.severity == "WARN"]

    if args.as_json:
        print(
            json.dumps(
                {
                    "errors": len(errors),
                    "warnings": len(warnings),
                    "findings": [asdict(f) for f in findings],
                },
                indent=2,
            )
        )
    else:
        for f in findings:
            loc = f"{f.path}:{f.line}" if f.line else f.path
            print(f"{f.severity} [{f.code}] {loc}: {f.message}")
        if not args.quiet or findings:
            print(
                f"csp-check: {len(errors)} error(s), {len(warnings)} warning(s) "
                f"({len(state.header_blocks)} header block(s), {len(state.collector_routes)} collector route(s) scanned)"
            )

    if errors or (args.strict and warnings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
