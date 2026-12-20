#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build a minimal newc initramfs.cpio.gz containing /init and /etc/pr-secrets.bin."""

import argparse
import gzip
import os


def cpio_entry(name: str, mode: int, data: bytes = b"", rdev_maj: int = 0, rdev_min: int = 0) -> bytes:
    name_b = name.encode("utf-8") + b"\x00"
    hdr = (
        f"070701"
        f"{0:08x}"
        f"{mode:08x}"
        f"{0:08x}"
        f"{0:08x}"
        f"{1:08x}"
        f"{0:08x}"
        f"{len(data):08x}"
        f"{0:08x}"
        f"{0:08x}"
        f"{rdev_maj:08x}"
        f"{rdev_min:08x}"
        f"{len(name_b):08x}"
        f"{0:08x}"
    ).encode("ascii")
    out = bytearray(hdr + name_b)
    while len(out) % 4 != 0:
        out.append(0)
    out.extend(data)
    while len(out) % 4 != 0:
        out.append(0)
    return bytes(out)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--init", required=True)
    ap.add_argument("--secrets", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--prctl", default=None, help="optional prctl binary to place at /bin/prctl")
    args = ap.parse_args()

    init_data = open(args.init, "rb").read()
    sec_data = open(args.secrets, "rb").read()
    prctl_data = open(args.prctl, "rb").read() if args.prctl else None

    buf = bytearray()
    buf.extend(cpio_entry("dev", 0o040755))
    buf.extend(cpio_entry("dev/console", 0o020600, rdev_maj=5, rdev_min=1))
    buf.extend(cpio_entry("etc", 0o040755))
    buf.extend(cpio_entry("etc/pr-secrets.bin", 0o100644, sec_data))
    # Recovery A/B probe target: /data/local/tmp/.pr_su present at 0600 so the first /data open can
    # trigger the one-shot in-kernel mode repair (recovery images only). Harmless on other images.
    buf.extend(cpio_entry("data", 0o040755))
    buf.extend(cpio_entry("data/local", 0o040755))
    buf.extend(cpio_entry("data/local/tmp", 0o040755))
    buf.extend(cpio_entry("data/local/tmp/.pr_su", 0o100600, b"recovery-probe"))
    if prctl_data is not None:
        buf.extend(cpio_entry("bin", 0o040755))
        buf.extend(cpio_entry("bin/prctl", 0o100755, prctl_data))
    buf.extend(cpio_entry("init", 0o100755, init_data))
    buf.extend(cpio_entry("TRAILER!!!", 0))

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with gzip.open(args.out, "wb") as gz:
        gz.write(buf)
    print(f"wrote {args.out} ({os.path.getsize(args.out)} B)")


if __name__ == "__main__":
    main()
