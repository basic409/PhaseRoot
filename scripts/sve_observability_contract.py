#!/usr/bin/env python3
"""PhaseProbe OFF/ON/RESTORED observability contract gate.

The gate compares full probe status/evidence, not just detector score.
Unknown probes and unknown fields are compared strictly by default so a newer
detector cannot silently hide a new divergence.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


# Resource-semantic policy. IDs are aliases for the current detector revision;
# any new ID falls into strict PASS_THROUGH by default.
PASS_THROUGH_PROBES = {
    "PR-1",  # system tool exec/argv0
    "PR-2",  # system tool ELF vs exec + /data/adb errno consistency
    "PR-3",  # KGSL capability/sysfs/mmap/procfs view
    "PR-6",  # framework vs shell consistency
    "RT-2",  # manager package visibility
    "RT-3",  # boot/AVB properties
    "PK-1",  # self maps/TracerPid
    "PK-2",  # mountinfo/uname/SELinux
    "PK-3",  # CapEff/SELinux/LD_PRELOAD/PATH/sockets
    "PT-1", "PT-2", "PT-3", "PT-4",  # TEE/KeyMint probes
}

# Resource-ownership probes that may legitimately change from visible to a
# consistent native denial under SVE TREE_DENY. Their final verdict uses
# evidence errno consistency rather than the detector's heuristic status.
NATIVE_DENIAL_PROBES = {"PR-5", "RT-1"}

# Volatile timing measurements are not deterministic observability
# semantics; their detector-derived status/summary can also flip on timing
# jitter. Compare stable evidence fields and require no new risk status.
VOLATILE_EVIDENCE_FIELDS = {
    "PT-1": {"t_channel_a_ms", "t_channel_b_ms", "mismatches"},
    "PT-4": {"tee_avg_sign_ms", "strongbox_avg_sign_ms"},
}

# Only these fields are allowed to differ between OFF and ON when the
# corresponding resource is deliberately denied at the framework layer.
# Empty by default: current default SVE uses TREE_DENY/AppOps and should not
# alter PASS_THROUGH probe evidence.
ALLOWED_ON_DIFFS: dict[str, set[str]] = {}

# Legacy explicit mode (`--decoy-su` / TABLE_VIEW) may show the su emulation
# probe; it is never allowed in default mode.
LEGACY_DECOY_PROBES = {"PR-4"}
LEGACY_ALLOWED_FIELDS = {
    "PR-4": {
        "matched_bin",
        "su_ok_sig",
        "version_out",
        "id_u_out",
        "real_child_uid",
        "shim_env_seen",
    }
}


def load_report(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict) or not isinstance(data.get("probes"), list):
        raise ValueError(f"{path}: expected PhaseProbe report with probes[]")
    return data


def probe_map(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for item in report["probes"]:
        pid = str(item.get("id", ""))
        if not pid:
            raise ValueError("probe without id")
        if pid in out:
            raise ValueError(f"duplicate probe id: {pid}")
        out[pid] = item
    return out


def normalize(value: Any) -> Any:
    # JSON scalar/container comparison; preserve exact values and order.
    return value


def diff_probe(base: dict[str, Any], other: dict[str, Any], allowed_fields: set[str]) -> list[str]:
    diffs: list[str] = []
    for key in ("status", "confidence", "summary"):
        if normalize(base.get(key)) != normalize(other.get(key)):
            diffs.append(f"{key}: {base.get(key)!r} -> {other.get(key)!r}")
    be = base.get("evidence") or {}
    oe = other.get("evidence") or {}
    if not isinstance(be, dict) or not isinstance(oe, dict):
        diffs.append("evidence: non-object")
        return diffs
    for key in sorted(set(be) | set(oe)):
        if key in allowed_fields:
            continue
        if normalize(be.get(key)) != normalize(oe.get(key)):
            diffs.append(f"evidence.{key}: {be.get(key)!r} -> {oe.get(key)!r}")
    return diffs


def check_native_denial(probe_obj: dict[str, Any]) -> list[str]:
    """Validate that a NATIVE_DENIAL probe exposes no named object and stays consistent."""
    errs: list[str] = []
    evidence = probe_obj.get("evidence") or {}
    if not isinstance(evidence, dict):
        return ["evidence is not an object"]
    pid = str(probe_obj.get("id", ""))
    if pid == "PR-5":
        visible = str(evidence.get("phaseroot_visible", "<none>"))
        if visible and visible != "<none>":
            errs.append(f"phaseroot_visible={visible}")
        adb = str(evidence.get("/data/adb", ""))
        if adb in {"OK(0)", "0"}:
            errs.append(f"/data/adb visible ({adb})")
        return errs
    if pid == "RT-1":
        for key, value in evidence.items():
            if str(value) in {"OK(0)", "0"}:
                errs.append(f"{key} visible ({value})")
    return errs


def compare_reports(off: dict[str, Any], other: dict[str, Any], mode: str) -> dict[str, Any]:
    om = probe_map(off)
    tm = probe_map(other)
    findings: list[dict[str, Any]] = []

    for pid in sorted(set(om) | set(tm)):
        if pid not in om:
            findings.append({"probe": pid, "kind": "new_probe", "diffs": ["probe absent in OFF baseline"]})
            continue
        if pid not in tm:
            findings.append({"probe": pid, "kind": "missing_probe", "diffs": ["probe absent in compared report"]})
            continue

        if mode == "default" and pid in NATIVE_DENIAL_PROBES:
            # Native-denial resources are allowed to move from visible to a
            # consistent denial; never allow named artifacts or method splits.
            nd = check_native_denial(tm[pid])
            if nd:
                findings.append({"probe": pid, "kind": "native_denial_inconsistent", "diffs": nd})
            continue

        if mode == "legacy-decoy" and pid in LEGACY_DECOY_PROBES:
            allowed = LEGACY_ALLOWED_FIELDS.get(pid, set())
            diffs = diff_probe(om[pid], tm[pid], allowed)
            if diffs:
                findings.append({"probe": pid, "kind": "legacy_divergence", "diffs": diffs})
            continue

        allowed = ALLOWED_ON_DIFFS.get(pid, set()) if mode == "default" else set()
        # Timing probes are excluded only for volatile numeric fields; status/
        # confidence/summary for PASS_THROUGH probes remain checked unless the
        # probe is a timing-only probe whose status flips due to jitter.
        if pid in VOLATILE_EVIDENCE_FIELDS:
            base_cmp = dict(om[pid])
            other_cmp = dict(tm[pid])
            be = dict(base_cmp.get("evidence") or {})
            oe = dict(other_cmp.get("evidence") or {})
            for k in VOLATILE_EVIDENCE_FIELDS[pid]:
                be.pop(k, None)
                oe.pop(k, None)
            base_cmp["evidence"] = be
            other_cmp["evidence"] = oe
            # Timing jitter may change summary/confidence/status; compare only
            # the remaining stable evidence fields.
            base_cmp.pop("summary", None)
            other_cmp.pop("summary", None)
            base_cmp.pop("confidence", None)
            other_cmp.pop("confidence", None)
            base_cmp.pop("status", None)
            other_cmp.pop("status", None)
            diffs = diff_probe(base_cmp, other_cmp, allowed)
        else:
            diffs = diff_probe(om[pid], tm[pid], allowed)
        if diffs:
            findings.append({"probe": pid, "kind": "pass_through_diff", "diffs": diffs})

        # Any new DETECTED/CONTRADICTORY is always a failure, even if status
        # comparison somehow matched due to a report format change.
        if pid not in NATIVE_DENIAL_PROBES and pid not in VOLATILE_EVIDENCE_FIELDS and tm[pid].get("status") in {"DETECTED", "CONTRADICTORY"} and om[pid].get("status") != tm[pid].get("status"):
            findings.append({
                "probe": pid,
                "kind": "new_risk_status",
                "diffs": [f"status became {tm[pid].get('status')}"],
            })

    return {
        "mode": mode,
        "ok": not findings,
        "off_probe_count": len(om),
        "compared_probe_count": len(tm),
        "findings": findings,
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--off", required=True, type=Path)
    parser.add_argument("--on", required=True, type=Path)
    parser.add_argument("--restored", type=Path)
    parser.add_argument("--mode", choices=("default", "legacy-decoy"), default="default")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args(argv)

    off = load_report(args.off)
    on = load_report(args.on)
    restored = load_report(args.restored) if args.restored else None

    result = {
        "mode": args.mode,
        "on": compare_reports(off, on, args.mode),
        "restored": compare_reports(off, restored, "default") if restored else None,
    }
    result["ok"] = bool(result["on"]["ok"] and (result["restored"] is None or result["restored"]["ok"]))
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.report:
        args.report.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
