#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Inspect or compare Android Boot Images without modifying them."""

import argparse
from contextlib import ExitStack
import hashlib
import json
import mmap
from pathlib import Path
import re
import subprocess


SCHEMA_VERSION = 1
BLOCK_SIZE = 4096
RELEASE = re.compile(rb"Linux version ([0-9]+\.[0-9]+\.[0-9]+[-+.A-Za-z0-9_]{0,120}) ")
PAYLOADS = ("kernel", "ramdisk")


def file_sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def canonical(data):
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def unique_fields(pairs):
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError(f"duplicate JSON field: {key}")
        fields[key] = value
    return fields


def read_image(engine, path, resources):
    stream = resources.enter_context(path.open("rb"))
    image = resources.enter_context(mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ))
    fingerprint = hashlib.sha256(image).hexdigest()
    parsed = subprocess.run(
        [engine, "image-map", path], capture_output=True, text=True, encoding="utf-8"
    )
    if parsed.returncode:
        raise ValueError(parsed.stderr.strip() or "image-map failed")
    layout = json.loads(parsed.stdout)
    if layout["schema_version"] != SCHEMA_VERSION:
        raise ValueError("unsupported image-map schema version")
    metadata = {
        "bytes": len(image),
        "sha256": fingerprint,
        "header_version": layout["header_version"],
        "signature_bytes": layout["signature_bytes"],
        "kernel_releases": [],
        "payloads": {},
    }
    payload_views = {}
    for name in PAYLOADS:
        part = layout[name]
        start, size = part["offset"], part["bytes"]
        end = start + size
        if not 0 <= start <= end <= len(image):
            raise ValueError(f"image-map returned an invalid {name} range")
        data = resources.enter_context(memoryview(image)[start:end])
        payload_views[name] = data
        metadata["payloads"][name] = {**part, "sha256": hashlib.sha256(data).hexdigest()}
        if name == "kernel" and part["format"] == "raw":
            metadata["kernel_releases"] = sorted({
                match[1].decode("ascii") for match in RELEASE.finditer(image, start, end)
            })
    if hashlib.sha256(image).hexdigest() != fingerprint:
        raise ValueError(f"input changed while reading: {path}")
    return image, metadata, payload_views, layout["tool_version"]


def changed_blocks(left, right):
    """Return coalesced half-open 4 KiB intervals in positional coordinates."""
    size = max(len(left), len(right))
    if len(left) == len(right) and left == right:
        return []
    intervals = []
    for start in range(0, size, BLOCK_SIZE):
        end = min(start + BLOCK_SIZE, size)
        if left[start:end] == right[start:end]:
            continue
        if intervals and intervals[-1][1] == start:
            intervals[-1][1] = end
        else:
            intervals.append([start, end])
    return intervals


def make_report(engine, image_path, other_path=None):
    with ExitStack() as resources:
        image, image_meta, payloads, version = read_image(engine, image_path, resources)
        report = {
            "schema_version": SCHEMA_VERSION,
            "image_map_sha256": file_sha256(engine),
            "image_map_version": version,
            "image": image_meta,
        }
        if other_path is not None:
            other, other_meta, other_payloads, other_version = read_image(engine, other_path, resources)
            if other_version != version:
                raise ValueError("image-map version changed between inputs")
            with memoryview(image) as left, memoryview(other) as right:
                file_ranges = changed_blocks(left, right)
            report.update({
                "compared_image": other_meta,
                "block_bytes": BLOCK_SIZE,
                "changed_file_ranges": file_ranges,
                "changed_payload_ranges": {
                    name: changed_blocks(payloads[name], other_payloads[name])
                    for name in PAYLOADS
                },
            })
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", type=Path, required=True, help="compiled patch-engine executable")
    commands = parser.add_subparsers(dest="command", required=True)
    inspect = commands.add_parser("inspect", help="report one image")
    inspect.add_argument("image", type=Path)
    compare = commands.add_parser("compare", help="report two images and block differences")
    compare.add_argument("image", type=Path)
    compare.add_argument("other", type=Path)
    verify = commands.add_parser("verify", help="recompute and compare a report")
    verify.add_argument("image", type=Path)
    verify.add_argument("report", type=Path)
    verify.add_argument("--other", type=Path, help="second input for a comparison report")
    args = parser.parse_args()

    try:
        report = make_report(args.engine.resolve(strict=True), args.image, getattr(args, "other", None))
        if args.command == "verify":
            expected = json.loads(args.report.read_bytes(), object_pairs_hook=unique_fields)
            if canonical(expected) != canonical(report):
                parser.exit(1, "Report differs from the recomputed image metadata or ranges.\n")
            print("PASS: report matches the supplied inputs")
        else:
            print(canonical(report), end="")
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
