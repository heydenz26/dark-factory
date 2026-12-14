#!/usr/bin/env python3
"""Mechanical generic-mandate checker.

Flags task-specific detail that would disqualify a mandate:
endpoint paths, HTTP status codes, snake_case field names in backticks,
URLs, superlatives, and missing required sections.
Usage: python3 check_mandate.py mandates/planner.md mandates/builder.md mandates/checker.md
Exit 0 = clean, 1 = findings.
"""
import re
import sys
from pathlib import Path

REQUIRED = ["## Owns", "## Picks up work", "## Passes work on", "## Says no when"]
PATTERNS = [
    ("endpoint path", re.compile(r"/[a-z][a-z0-9_-]*(/[a-z0-9_{}-]+)+")),
    ("http status code", re.compile(r"\bHTTP\s*[1-5]\d\d\b|\bstatus code\s*[1-5]\d\d\b", re.I)),
    ("field name in backticks", re.compile(r"`[a-z]+(_[a-z0-9]+)+`")),
    ("url", re.compile(r"https?://\S+")),
    ("superlative", re.compile(
        r"\b(best|fastest|slowest|biggest|smallest|largest|greatest|worst|"
        r"cheapest|richest|smartest|strongest|weakest|highest|lowest)\b", re.I)),
]

def check(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    findings = []
    for section in REQUIRED:
        if section not in text:
            findings.append(f"{path}: missing section {section!r}")
    for lineno, line in enumerate(text.splitlines(), 1):
        for label, pat in PATTERNS:
            m = pat.search(line)
            if m:
                findings.append(f"{path}:{lineno}: {label}: {m.group(0)!r}")
    return findings

def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    all_findings: list[str] = []
    for name in argv:
        all_findings.extend(check(Path(name)))
    for f in all_findings:
        print(f)
    print(f"checked {len(argv)} files, {len(all_findings)} findings")
    return 1 if all_findings else 0

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
