#!/usr/bin/env python3
"""Unit tests for sve_observability_contract.py using synthetic reports."""
from __future__ import annotations

import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import sve_observability_contract as contract


def report(probes):
    return {
        "schema_version": "phaseprobe.v2",
        "device_context": {"app_uid": 10321, "sdk_int": 35},
        "probes": probes,
    }


def probe(pid, status="NOT_SEEN", evidence=None):
    return {
        "id": pid,
        "status": status,
        "confidence": "INFO",
        "summary": status,
        "evidence": evidence or {},
    }


class ContractTests(unittest.TestCase):
    def test_identical_reports_pass(self):
        off = report([probe("PR-1"), probe("RT-2")])
        on = copy.deepcopy(off)
        res = contract.compare_reports(off, on, "default")
        self.assertTrue(res["ok"], res)

    def test_new_detected_probe_fails(self):
        off = report([probe("PR-1")])
        on = report([probe("PR-1", "DETECTED", {"foo": "bar"})])
        res = contract.compare_reports(off, on, "default")
        self.assertFalse(res["ok"])
        self.assertTrue(any(f["kind"] == "pass_through_diff" for f in res["findings"]))

    def test_unknown_probe_is_strict_by_default(self):
        off = report([probe("PR-1")])
        on = report([probe("PR-1"), probe("NEW-99", "DETECTED")])
        res = contract.compare_reports(off, on, "default")
        self.assertFalse(res["ok"])
        self.assertTrue(any(f["probe"] == "NEW-99" for f in res["findings"]))

    def test_new_evidence_field_is_not_ignored(self):
        off = report([probe("PR-3", evidence={"ioctl_ret": "-1"})])
        on = report([probe("PR-3", evidence={"ioctl_ret": "-1", "new_field": "1"})])
        res = contract.compare_reports(off, on, "default")
        self.assertFalse(res["ok"])
        self.assertIn("evidence.new_field", res["findings"][0]["diffs"][0])

    def test_restored_is_compared_as_default(self):
        off = report([probe("PR-1")])
        restored = report([probe("PR-1", "CONTRADICTORY", {"x": "y"})])
        res = contract.compare_reports(off, restored, "default")
        self.assertFalse(res["ok"])

    def test_legacy_decoy_only_allows_registered_fields(self):
        off = report([probe("PR-4", evidence={"su_ok_sig": "false"})])
        on = report([probe("PR-4", "DETECTED", {"su_ok_sig": "true", "unexpected": "x"})])
        res = contract.compare_reports(off, on, "legacy-decoy")
        self.assertFalse(res["ok"])
        self.assertEqual(res["findings"][0]["kind"], "legacy_divergence")

    def test_native_denial_can_differ_if_consistent(self):
        off = report([probe("PR-5", "DETECTED", {"/data/adb": "OK(0)", "phaseroot_visible": "/data/adb/phaseroot"})])
        on = report([probe("PR-5", "CONTRADICTORY", {"/data/adb": "ENOENT(2)", "phaseroot_visible": "<none>"})])
        res = contract.compare_reports(off, on, "default")
        self.assertTrue(res["ok"], res)

    def test_native_denial_still_rejects_visible_named_path(self):
        off = report([probe("PR-5", "NOT_SEEN", {"/data/adb": "ENOENT(2)", "phaseroot_visible": "<none>"})])
        on = report([probe("PR-5", "DETECTED", {"/data/adb": "ENOENT(2)", "phaseroot_visible": "/data/local/tmp/.pr_sve_shim"})])
        res = contract.compare_reports(off, on, "default")
        self.assertFalse(res["ok"])

    def test_cli_exit_code_nonzero_on_divergence(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "off.json").write_text(json.dumps(report([probe("PR-1")])), encoding="utf-8")
            (d / "on.json").write_text(json.dumps(report([probe("PR-1", "DETECTED")])), encoding="utf-8")
            rc = contract.main(["--off", str(d / "off.json"), "--on", str(d / "on.json")])
            self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
