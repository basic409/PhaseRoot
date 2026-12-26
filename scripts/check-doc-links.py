#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Documentation check: relative links resolve and in-document section references exist.

After publication, the relative links and section cross-references in README/DESIGN/USAGE are the first thing a moved section breaks.
Local checks only; no network requests.
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORE = [
    "README.md",
    "README_EN.md",
    "docs/ARCHITECTURE.md",
    "docs/KEY_ARCHITECTURE.md",
    "docs/MODULE_INTERFACE.md",
    "docs/SVE.md",
    "docs/USAGE.md",
]

LINK = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
HEADING = re.compile(r"^#{2,4}\s+(\d+(?:\.\d+)?)", re.M)
REF = re.compile(r"§(\d+(?:\.\d+)?)")
FOREIGN = re.compile(
    r"(ARCHITECTURE|KEY_ARCHITECTURE|MODULE_INTERFACE|SVE|DESIGN|USAGE|SECURITY|README)[^\[\]\n]*$"
)


def check_links(rel: str) -> list:
    path = os.path.join(ROOT, rel)
    text = open(path, encoding="utf-8").read()
    bad = []
    for m in LINK.finditer(text):
        target = m.group(1).strip()
        # Scheme links (http/https/mailto) and absolute local paths (file:///C:/...) are not
        # repo-relative: the latter only resolve on the machine that wrote them, so validating
        # them here would fail on every other checkout.
        if target.startswith(("http://", "https://", "mailto:", "file:", "#")):
            continue
        local = target.split("#")[0]
        if not local:
            continue
        resolved = os.path.normpath(os.path.join(os.path.dirname(path), local))
        if not os.path.exists(resolved):
            bad.append((rel, target, resolved))
    return bad


def check_refs(rel: str) -> list:
    text = open(os.path.join(ROOT, rel), encoding="utf-8").read()
    heads = set(m.group(1) for m in HEADING.finditer(text))
    bad = []
    for m in REF.finditer(text):
        ref = m.group(1)
        line_start = text.rfind(os.linesep, 0, m.start()) + 1
        if FOREIGN.search(text[line_start:m.start()]):
            continue  # reference to another document
        if ref in heads or ("." in ref and ref.split(".")[0] in heads):
            continue
        bad.append((rel, ref))
    return bad


def main() -> int:
    docs = list(CORE)
    broken_links = []
    for rel in docs:
        broken_links += check_links(rel)
    dangling = []
    for rel in CORE:
        dangling += check_refs(rel)
    for rel, target, resolved in broken_links:
        print(f"BROKEN LINK {rel}: {target} -> {resolved}", file=sys.stderr)
    for rel, ref in dangling:
        print(f"DANGLING REF {rel}: §{ref}", file=sys.stderr)
    print(f"docs={len(docs)} broken_links={len(broken_links)} dangling_refs={len(dangling)}")
    return 1 if (broken_links or dangling) else 0


if __name__ == "__main__":
    sys.exit(main())