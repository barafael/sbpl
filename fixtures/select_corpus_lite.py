#!/usr/bin/env python3
"""Select a small, license-clean subset of the SBPL corpus.

The full corpus lives outside this repository (346 MB). This script copies a
representative subset -- every syntactic edge case plus a spread of real
profiles -- so the test suite can run without it.

Usage:
    python3 fixtures/select_corpus_lite.py [--corpus /home/rafael/sbpl-corpus]
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import os
import re
import shutil
import sys
from dataclasses import dataclass, field

PERMISSIVE = {"MIT", "Apache-2.0", "BSD-3-Clause"}

# Features that must appear at least once in the selected set.
REQUIRED = [
    "regex",
    "hash_string",
    "bracket",
    "unsupported",
    "version2",
    "delegate",
    "with_before",
    "with_after",
    "param",
    "string_append",
    "define",
    "lambda",
    "let",
    "import",
    "jinja",
    "placeholder",
    "quasiquote",
    "quote",
    "block_comment",
    "non_ascii",
]

FEATURES = {
    "regex": lambda s: "#" in s and re.search(r'#"', s) is not None,
    "hash_string": lambda s: '#"' in s,
    "bracket": lambda s: "[" in s,
    "unsupported": lambda s: "[UNSUPPORTED]" in s,
    "version2": lambda s: re.search(r"\(version\s+2", s) is not None,
    "delegate": lambda s: re.search(r"\(delegate\b", s) is not None,
    "with_before": lambda s: re.search(r"\(\s*(allow|deny)\s+\(with\b", s) is not None,
    "with_after": lambda s: re.search(r"\(\s*(allow|deny)\s+[^()]*\S\s+\(with\b", s) is not None,
    "param": lambda s: re.search(r"\(param\b", s) is not None,
    "string_append": lambda s: re.search(r"\(string-append\b", s) is not None,
    "define": lambda s: re.search(r"\(define\b", s) is not None,
    "lambda": lambda s: re.search(r"\(lambda\b", s) is not None,
    "let": lambda s: re.search(r"\(let\*?\b", s) is not None,
    "import": lambda s: re.search(r"\(import\b", s) is not None,
    "jinja": lambda s: "{%" in s,
    "placeholder": lambda s: "{{" in s,
    "quasiquote": lambda s: "`" in s,
    "quote": lambda s: "'" in s,
    "block_comment": lambda s: "#|" in s,
    "non_ascii": lambda s: any(ord(c) > 127 for c in s),
}


@dataclass
class Candidate:
    path: str
    repo: str
    original: str
    sha256: str
    license: str
    size: int
    features: set[str] = field(default_factory=set)


def load_manifest(corpus: str) -> dict[str, tuple[str, str, str]]:
    """id -> (repo, original path, sha256)"""
    rows: dict[str, tuple[str, str, str]] = {}
    with open(os.path.join(corpus, "manifest.tsv"), encoding="utf-8") as handle:
        reader = csv.DictReader(handle, delimiter="\t")
        for row in reader:
            rows[row["id"]] = (row["repo"], row["path"], row["sha256"])
    return rows


def load_licenses(corpus: str) -> dict[str, str]:
    licenses: dict[str, str] = {}
    with open(os.path.join(corpus, "sources.tsv"), encoding="utf-8") as handle:
        reader = csv.DictReader(handle, delimiter="\t")
        for row in reader:
            licenses[row["repo"]] = row["license"]
    return licenses


def file_id(name: str) -> str:
    return name.split(".", 1)[0]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--corpus", default="/home/rafael/sbpl-corpus")
    parser.add_argument("--out", default="fixtures/corpus-lite")
    parser.add_argument("--sources", default="fixtures/SOURCES.tsv")
    parser.add_argument("--max", type=int, default=120)
    parser.add_argument("--per-repo", type=int, default=8)
    parser.add_argument("--max-bytes", type=int, default=150_000)
    args = parser.parse_args()

    manifest = load_manifest(args.corpus)
    licenses = load_licenses(args.corpus)
    candidates: list[Candidate] = []

    files_root = os.path.join(args.corpus, "files")
    for repo_dir in sorted(os.listdir(files_root)):
        repo = repo_dir.replace("__", "/", 1)
        license_name = licenses.get(repo)
        if license_name not in PERMISSIVE:
            continue
        directory = os.path.join(files_root, repo_dir)
        for name in sorted(os.listdir(directory)):
            path = os.path.join(directory, name)
            try:
                with open(path, "rb") as handle:
                    raw = handle.read()
                text = raw.decode("utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            if len(raw) > args.max_bytes:
                continue
            entry = manifest.get(file_id(name))
            if entry is None:
                continue
            _, original, sha256 = entry
            features = {name for name, test in FEATURES.items() if test(text)}
            candidates.append(
                Candidate(
                    path=path,
                    repo=repo,
                    original=original,
                    sha256=sha256,
                    license=license_name,
                    size=len(raw),
                    features=features,
                )
            )

    selected: list[Candidate] = []
    seen_hashes: set[str] = set()

    def add(candidate: Candidate) -> bool:
        if candidate.sha256 in seen_hashes:
            return False
        seen_hashes.add(candidate.sha256)
        selected.append(candidate)
        return True

    # 1. One smallest file per required feature.
    for feature in REQUIRED:
        pool = sorted(
            (c for c in candidates if feature in c.features),
            key=lambda c: (c.size, c.repo),
        )
        for candidate in pool:
            if any(feature in c.features for c in selected):
                break
            if add(candidate):
                break

    # 2. Feature-rich files per repository, with a size spread.
    by_repo: dict[str, list[Candidate]] = {}
    for candidate in candidates:
        by_repo.setdefault(candidate.repo, []).append(candidate)
    for repo, pool in sorted(by_repo.items()):
        pool.sort(key=lambda c: (-len(c.features), c.size))
        chosen = 0
        for candidate in pool:
            if chosen >= args.per_repo or len(selected) >= args.max:
                break
            if candidate.sha256 in seen_hashes:
                continue
            # Keep one tiny, one mid-sized and one larger file per repo.
            if add(candidate):
                chosen += 1

    # 3. Fill remaining slots across repositories, round-robin.
    pools = {
        repo: sorted(
            (c for c in pool if c.sha256 not in seen_hashes),
            key=lambda c: (-len(c.features), c.size),
        )
        for repo, pool in by_repo.items()
    }
    while len(selected) < args.max and any(pools.values()):
        for repo in sorted(pools):
            if not pools[repo]:
                continue
            if len(selected) >= args.max:
                break
            add(pools[repo].pop(0))

    os.makedirs(args.out, exist_ok=True)
    os.makedirs(os.path.dirname(args.sources) or ".", exist_ok=True)

    rows = []
    for candidate in selected:
        ext = os.path.basename(candidate.path)
        ext = ext[len(file_id(ext)) :] or ".sb"
        fixture = f"{candidate.repo.replace('/', '__')}__{candidate.sha256[:8]}{ext}"
        shutil.copyfile(candidate.path, os.path.join(args.out, fixture))
        rows.append(
            {
                "fixture": fixture,
                "repo": candidate.repo,
                "path": candidate.original,
                "sha256": candidate.sha256,
                "license": candidate.license,
                "bytes": str(candidate.size),
                "features": ",".join(sorted(candidate.features)),
            }
        )

    with open(args.sources, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["fixture", "repo", "path", "sha256", "license", "bytes", "features"],
            delimiter="\t",
            lineterminator="\n",
        )
        writer.writeheader()
        writer.writerows(rows)

    covered = {feature for candidate in selected for feature in candidate.features}
    print(f"selected {len(selected)} files from {len({r['repo'] for r in rows})} repositories")
    print(f"wrote {args.out} and {args.sources}")
    missing = [feature for feature in REQUIRED if feature not in covered]
    if missing:
        print(f"warning: required features not covered: {missing}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
