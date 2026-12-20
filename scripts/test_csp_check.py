#!/usr/bin/env python3
"""Unit tests for scripts/csp-check.py."""

from __future__ import annotations

import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent / "csp-check.py"
SPEC = importlib.util.spec_from_file_location("csp_check", SCRIPT_PATH)
assert SPEC and SPEC.loader
csp_check = importlib.util.module_from_spec(SPEC)
import sys
sys.modules["csp_check"] = csp_check
SPEC.loader.exec_module(csp_check)


def make_files(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


VALID_COLLECTOR_FIXTURE = {
    "kubernetes/apps/observability/csp-collector/app/referencegrant.yaml": """---
apiVersion: gateway.networking.k8s.io/v1beta1
kind: ReferenceGrant
metadata:
  name: csp-collector
  namespace: observability
spec:
  from:
    - group: gateway.networking.k8s.io
      kind: HTTPRoute
      namespace: default
  to:
    - group: ""
      kind: Service
      name: csp-collector
""",
    "kubernetes/apps/default/demo/app/helmrelease.yaml": """---
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: demo
spec:
  values:
    route:
      app:
        hostnames:
          - "demo.${SECRET_DOMAIN}"
        rules:
          - filters:
              - type: ResponseHeaderModifier
                responseHeaderModifier:
                  set:
                    - name: Reporting-Endpoints
                      value: 'csp-endpoint="/__csp-collector"'
                    - name: Content-Security-Policy
                      value: "default-src 'self'; object-src 'none'; img-src https: data:; report-to csp-endpoint; report-uri /__csp-collector"
                    - name: Content-Security-Policy-Report-Only
                      value: "default-src 'self'; object-src 'none'; base-uri 'self'; img-src https: data:; report-to csp-endpoint; report-uri /__csp-collector"
""",
    "kubernetes/apps/default/demo/app/httproute.yaml": """---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: demo-csp-collector
spec:
  hostnames:
    - "demo.${SECRET_DOMAIN}"
  rules:
    - filters:
        - type: RequestHeaderModifier
          requestHeaderModifier:
            set:
              - name: X-CSP-App
                value: demo
              - name: X-CSP-Policy-Version
                value: "2"
      backendRefs:
        - name: csp-collector
          namespace: observability
          port: 8080
""",
    "kubernetes/apps/default/demo/app/backendtrafficpolicy.yaml": """---
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: BackendTrafficPolicy
metadata:
  name: demo-csp-collector
spec:
  targetRefs:
    - group: gateway.networking.k8s.io
      kind: HTTPRoute
      name: demo-csp-collector
  requestBuffer:
    limit: 262144
  rateLimit:
    local:
      rules:
        - limit:
            requests: 120
            unit: Minute
""",
}


class TestCspCheck(unittest.TestCase):
    def scan(self, files: dict[str, str]):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_files(root, files)
            state = csp_check.scan_repo_apps(root)
            return csp_check.validate_state(state)

    def test_valid_fixture_clean(self):
        findings = self.scan(VALID_COLLECTOR_FIXTURE)
        self.assertEqual(findings, [])

    def test_unknown_directive_and_unquoted_keyword(self):
        files = {
            "kubernetes/apps/default/bad/app/helmrelease.yaml": """---
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: bad
spec:
  values:
    route:
      app:
        rules:
          - filters:
              - type: ResponseHeaderModifier
                responseHeaderModifier:
                  set:
                    - name: Content-Security-Policy-Report-Only
                      value: "default-src self; 'self'; img-src 'none' https:"
"""
        }
        codes = {f.code for f in self.scan(files)}
        self.assertIn("unquoted-keyword", codes)
        self.assertIn("unknown-directive", codes)
        self.assertIn("none-with-other-sources", codes)

    def test_frame_ancestors_ignored_in_report_only(self):
        files = {
            "kubernetes/apps/default/bad/app/helmrelease.yaml": """---
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: bad
spec:
  values:
    route:
      app:
        rules:
          - filters:
              - type: ResponseHeaderModifier
                responseHeaderModifier:
                  set:
                    - name: Content-Security-Policy-Report-Only
                      value: "default-src 'self'; frame-ancestors 'none'"
"""
        }
        codes = {f.code for f in self.scan(files)}
        self.assertIn("ignored-in-report-only", codes)

    def test_missing_reporting_endpoint_and_collision(self):
        files = {
            "kubernetes/apps/default/bad/app/helmrelease.yaml": """---
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: bad
spec:
  values:
    route:
      app:
        rules:
          - filters:
              - type: ResponseHeaderModifier
                responseHeaderModifier:
                  set:
                    - name: Content-Security-Policy-Report-Only
                      value: "default-src 'self'; report-to fleet-csp"
"""
        }
        codes = {f.code for f in self.scan(files)}
        self.assertIn("missing-reporting-endpoint", codes)
        self.assertIn("fleet-endpoint-collision", codes)
        self.assertIn("missing-report-uri", codes)

    def test_promoted_onboarded_app_missing_ro_suppressor_is_error(self):
        files = dict(VALID_COLLECTOR_FIXTURE)
        files["kubernetes/apps/default/demo/app/helmrelease.yaml"] = """---
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: demo
spec:
  values:
    route:
      app:
        hostnames:
          - "demo.${SECRET_DOMAIN}"
        rules:
          - filters:
              - type: ResponseHeaderModifier
                responseHeaderModifier:
                  remove:
                    - Content-Security-Policy
                  set:
                    - name: Reporting-Endpoints
                      value: 'csp-endpoint="/__csp-collector"'
                    - name: Content-Security-Policy
                      value: "default-src 'self'; object-src 'none'; report-to csp-endpoint; report-uri /__csp-collector"
"""
        findings = self.scan(files)
        errors = {f.code for f in findings if f.severity == "ERROR"}
        warns = {f.code for f in findings if f.severity == "WARN"}
        self.assertIn("missing-ro-suppressor", errors)
        self.assertIn("redundant-remove", warns)

    def test_missing_reference_grant_and_btp(self):
        files = {
            "kubernetes/apps/media/radarr/app/httproute.yaml": """---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: radarr-csp-collector
spec:
  hostnames:
    - "radarr.${SECRET_DOMAIN}"
  rules:
    - filters:
        - type: RequestHeaderModifier
          requestHeaderModifier:
            set:
              - name: X-CSP-App
                value: BAD_UPPER
              - name: X-CSP-Policy-Version
                value: "zero"
      backendRefs:
        - name: csp-collector
          namespace: observability
          port: 8080
"""
        }
        errors = {f.code for f in self.scan(files) if f.severity == "ERROR"}
        self.assertIn("invalid-csp-app", errors)
        self.assertIn("invalid-policy-version", errors)
        self.assertIn("missing-collector-btp", errors)
        self.assertIn("missing-reference-grant", errors)

    def test_diff_base_version_bump_enforcement(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_files(root, VALID_COLLECTOR_FIXTURE)
            subprocess.check_call(["git", "init", "-q"], cwd=root)
            subprocess.check_call(["git", "config", "user.email", "test@example.com"], cwd=root)
            subprocess.check_call(["git", "config", "user.name", "Test"], cwd=root)
            subprocess.check_call(["git", "add", "."], cwd=root)
            subprocess.check_call(
                ["git", "commit", "--no-gpg-sign", "-q", "-m", "init"], cwd=root
            )

            # Edit CSP without bumping X-CSP-Policy-Version -> ERROR
            hr = root / "kubernetes/apps/default/demo/app/helmrelease.yaml"
            hr.write_text(
                hr.read_text(encoding="utf-8").replace("img-src https: data:", "img-src 'self' data:"),
                encoding="utf-8",
            )
            state = csp_check.scan_repo_apps(root)
            findings = csp_check.check_version_bumps(root, "HEAD", state)
            self.assertEqual([f.code for f in findings], ["missing-version-bump"])

            # Bump X-CSP-Policy-Version "2" -> "3" -> clean
            route = root / "kubernetes/apps/default/demo/app/httproute.yaml"
            route.write_text(
                route.read_text(encoding="utf-8").replace('value: "2"', 'value: "3"'),
                encoding="utf-8",
            )
            state2 = csp_check.scan_repo_apps(root)
            findings2 = csp_check.check_version_bumps(root, "HEAD", state2)
            self.assertEqual(findings2, [])

    def test_shared_collector_apps_config_validation_and_version_bump(self):
        shared_fixture = {
            "kubernetes/apps/observability/csp-collector/app/configmap.yaml": """---
apiVersion: v1
kind: ConfigMap
metadata:
  name: csp-collector-apps
data:
  apps.json: |
    {
      "default_app": "envoy-baseline",
      "default_policy_version": "1",
      "hosts": {
        "demo.${SECRET_DOMAIN}": {
          "app": "demo",
          "policy_version": "1"
        }
      }
    }
""",
            "kubernetes/apps/default/demo/app/helmrelease.yaml": """---
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: demo
spec:
  values:
    route:
      app:
        hostnames:
          - "demo.${SECRET_DOMAIN}"
        rules:
          - filters:
              - type: ResponseHeaderModifier
                responseHeaderModifier:
                  set:
                    - name: Reporting-Endpoints
                      value: 'csp-endpoint="https://csp-collector.${SECRET_DOMAIN}/ingest"'
                    - name: Content-Security-Policy-Report-Only
                      value: "default-src 'none'; report-to csp-endpoint; report-uri https://csp-collector.${SECRET_DOMAIN}/ingest"
""",
        }
        # Clean fixture passes with zero findings (no per-app HTTPRoute/BTP needed!)
        self.assertEqual(self.scan(shared_fixture), [])

        # Missing host in apps.json triggers missing-apps-config-host ERROR
        missing_host = dict(shared_fixture)
        missing_host["kubernetes/apps/observability/csp-collector/app/configmap.yaml"] = """---
apiVersion: v1
kind: ConfigMap
metadata:
  name: csp-collector-apps
data:
  apps.json: |
    {
      "default_app": "envoy-baseline",
      "default_policy_version": "1",
      "hosts": {}
    }
"""
        errors = {f.code for f in self.scan(missing_host) if f.severity == "ERROR"}
        self.assertIn("missing-apps-config-host", errors)

        # Diff-base version bump check for shared ConfigMap mode
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_files(root, shared_fixture)
            subprocess.check_call(["git", "init", "-q"], cwd=root)
            subprocess.check_call(["git", "config", "user.email", "test@example.com"], cwd=root)
            subprocess.check_call(["git", "config", "user.name", "Test"], cwd=root)
            subprocess.check_call(["git", "add", "."], cwd=root)
            subprocess.check_call(["git", "commit", "--no-gpg-sign", "-q", "-m", "init"], cwd=root)

            hr = root / "kubernetes/apps/default/demo/app/helmrelease.yaml"
            hr.write_text(
                hr.read_text(encoding="utf-8").replace("default-src 'none'", "default-src 'self'"),
                encoding="utf-8",
            )
            state = csp_check.scan_repo_apps(root)
            csp_check.validate_state(state)
            findings = csp_check.check_version_bumps(root, "HEAD", state)
            self.assertEqual([f.code for f in findings], ["missing-version-bump"])

            cm = root / "kubernetes/apps/observability/csp-collector/app/configmap.yaml"
            cm.write_text(
                cm.read_text(encoding="utf-8").replace('"policy_version": "1"', '"policy_version": "2"'),
                encoding="utf-8",
            )
            state2 = csp_check.scan_repo_apps(root)
            csp_check.validate_state(state2)
            self.assertEqual(csp_check.check_version_bumps(root, "HEAD", state2), [])

    def test_multi_route_helmrelease_only_requires_csp_route_host(self):
        files = {
            "kubernetes/apps/observability/csp-collector/app/configmap.yaml": """---
apiVersion: v1
kind: ConfigMap
metadata:
  name: csp-collector-apps
data:
  apps.json: |
    {
      "default_app": "envoy-baseline",
      "default_policy_version": "1",
      "hosts": {
        "rustfs.${SECRET_DOMAIN}": {
          "app": "rustfs",
          "policy_version": "1"
        }
      }
    }
""",
            "kubernetes/apps/rustfs/rustfs/app/helmrelease.yaml": """---
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: rustfs
spec:
  values:
    route:
      app:
        hostnames: ["rustfs.${SECRET_DOMAIN}"]
        rules:
          - filters:
              - type: ResponseHeaderModifier
                responseHeaderModifier:
                  set:
                    - name: Reporting-Endpoints
                      value: 'csp-endpoint="https://csp-collector.${SECRET_DOMAIN}/ingest"'
                    - name: Content-Security-Policy-Report-Only
                      value: "default-src 'none'; report-to csp-endpoint; report-uri https://csp-collector.${SECRET_DOMAIN}/ingest"
      s3:
        hostnames: ["s3.${SECRET_DOMAIN}"]
        rules:
          - backendRefs:
              - identifier: app
                port: 9000
""",
        }
        self.assertEqual(self.scan(files), [])


if __name__ == "__main__":
    unittest.main()
