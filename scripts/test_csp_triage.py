#!/usr/bin/env python3
"""Unit tests for scripts/csp-triage.py."""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent / "csp-triage.py"
SPEC = importlib.util.spec_from_file_location("csp_triage", SCRIPT_PATH)
assert SPEC and SPEC.loader
csp_triage = importlib.util.module_from_spec(SPEC)
sys.modules["csp_triage"] = csp_triage
SPEC.loader.exec_module(csp_triage)


class TestCspTriage(unittest.TestCase):
    def test_parse_window_to_rfc3339(self):
        fixed = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
        self.assertEqual(
            csp_triage.parse_window_to_rfc3339("24h", now=fixed),
            "2026-12-18T12:00:00Z",
        )
        self.assertEqual(
            csp_triage.parse_window_to_rfc3339("7d", now=fixed),
            "2026-12-12T12:00:00Z",
        )
        self.assertEqual(
            csp_triage.parse_window_to_rfc3339("2026-12-01T00:00:00Z", now=fixed),
            "2026-12-01T00:00:00Z",
        )
        with self.assertRaises(ValueError):
            csp_triage.parse_window_to_rfc3339("not-a-window", now=fixed)

    def test_triage_records_merges_safe_and_flags_unsafe(self):
        current = "default-src 'none'; report-to csp-endpoint; report-uri /__csp-collector"
        records = [
            {"directive": "img-src", "blocked_origin": "self", "document_uri": "https://freshrss.rnatr.com/"},
            {"directive": "img-src", "blocked_origin": "https://cdn.example.com", "document_uri": "https://freshrss.rnatr.com/"},
            {"directive": "style-src-elem", "blocked_origin": "self", "document_uri": "https://freshrss.rnatr.com/"},
            {"directive": "script-src", "blocked_origin": "unsafe-eval", "document_uri": "https://freshrss.rnatr.com/i/?rid=1"},
            {"directive": "script-src-elem", "blocked_origin": "unsafe-inline", "document_uri": "https://freshrss.rnatr.com/y", "script_sample": "alert(1)"},
            {"directive": "unknown", "blocked_origin": "unknown", "document_uri": "https://freshrss.rnatr.com/"},
        ]
        res = csp_triage.triage_records("freshrss", "1", current, records)

        # Safe sources land in merge_candidates
        merged = {(c.directive, c.token) for c in res.merge_candidates}
        self.assertEqual(
            merged,
            {
                ("img-src", "'self'"),
                ("img-src", "https://cdn.example.com"),
                ("style-src", "'self'"),
            },
        )

        # Unsafe script keywords and unknown/noise land in needs_review, NEVER proposed_policy
        flagged = {(r.directive, r.token) for r in res.needs_review}
        self.assertIn(("script-src", "'unsafe-eval'"), flagged)
        self.assertIn(("script-src", "'unsafe-inline'"), flagged)
        self.assertIn(("unknown", "unknown"), flagged)

        assert res.proposed_policy is not None
        self.assertNotIn("'unsafe-eval'", res.proposed_policy)
        self.assertNotIn("'unsafe-inline'", res.proposed_policy)
        self.assertIn("'report-sample'", res.proposed_policy)
        self.assertIn("https://cdn.example.com", res.proposed_policy)
        self.assertIn("style-src 'self'", res.proposed_policy)

    def test_simplify_policy_collapses_self_and_omits_frame_ancestors_in_ro(self):
        v2 = (
            "default-src 'none'; img-src 'self' data: https:; script-src 'self'; "
            "style-src-elem 'self'; font-src 'self'; manifest-src 'self'; "
            "connect-src 'self'; frame-ancestors 'none'; "
            "report-to csp-endpoint; report-uri /__csp-collector"
        )
        enforced, ro = csp_triage.simplify_policy(v2)
        self.assertEqual(
            enforced,
            "default-src 'self'; object-src 'none'; frame-ancestors 'none'; img-src data: https:; "
            "report-to csp-endpoint; report-uri https://csp-collector.${SECRET_DOMAIN}/ingest",
        )
        self.assertNotIn("frame-ancestors", ro)
        self.assertIn("base-uri 'self'", ro)
        self.assertIn("form-action 'self'", ro)
        self.assertIn("report-to csp-endpoint", ro)

    def test_summarize_fleet_records_ranks_hosts(self):
        records = [
            {"document_uri": "https://sonarr.rnatr.com/calendar", "directive": "img-src", "blocked_origin": "https://artworks.thetvdb.com"},
            {"document_uri": "https://sonarr.rnatr.com/series", "directive": "img-src", "blocked_origin": "https://artworks.thetvdb.com"},
            {"document_uri": "https://freshrss.rnatr.com/", "directive": "img-src", "blocked_origin": "https://img.example.com"},
        ]
        rows = csp_triage.summarize_fleet_records(records, {"freshrss.${secret_domain}"})
        self.assertEqual(rows[0]["host"], "sonarr.rnatr.com")
        self.assertEqual(rows[0]["violations"], 2)
        self.assertFalse(rows[0]["onboarded"])
        self.assertEqual(rows[1]["host"], "freshrss.rnatr.com")
        self.assertTrue(rows[1]["onboarded"])

    def test_cli_triage_from_file_json(self):
        import contextlib
        import io

        with tempfile.TemporaryDirectory() as tmp:
            jsonl = Path(tmp) / "logs.jsonl"
            jsonl.write_text(
                "\n".join(
                    [
                        json.dumps({"directive": "font-src", "blocked_origin": "https://fonts.gstatic.com", "document_uri": "https://freshrss.rnatr.com/"}),
                        json.dumps({"directive": "img-src", "blocked_origin": "https://example.org", "document_uri": "https://freshrss.rnatr.com/"}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = csp_triage.main(["--from-file", str(jsonl), "--json", "triage", "freshrss"])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["app"], "freshrss")
            self.assertEqual(len(payload["merge_candidates"]), 1)
            self.assertEqual(payload["merge_candidates"][0]["token"], "https://fonts.gstatic.com")
            self.assertEqual(len(payload["already_allowed"]), 1)
            self.assertIn("font-src https://fonts.gstatic.com", payload["proposed_policy"])


if __name__ == "__main__":
    unittest.main()
