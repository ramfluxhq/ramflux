#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Sylvode LLC
"""Reject internal work-item identifiers added since a base ref.

The check reads lines added between the merge base with --base (default
origin/next) and HEAD. It looks at tracked Rust, Markdown, TOML, YAML,
JSON, shell and Python files outside vendor/. A hit prints file:line: id and the process
exits 1. Usage and git failures exit 2. Silence and exit 0 means the
added lines are clean.

Exemptions live in scripts/card-id-allowlist.txt. Each entry is one
uppercase token, or a token prefix ending in *, plus a reason.
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALLOWLIST_PATH = ROOT / "scripts" / "card-id-allowlist.txt"
TEXT_SUFFIXES = {".rs", ".md", ".toml", ".yaml", ".yml", ".json", ".sh", ".bash", ".py"}
# Vendored third-party sources keep their upstream text, including upstream identifiers.
VENDORED_PREFIX = "vendor/"

TOKEN = re.compile(r"(?<![A-Za-z0-9])[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+(?![A-Za-z0-9])")
BOARD = re.compile(r"(?:RFCORE|RFGUI|PRX|SV)-\d+")
UNIT = re.compile(r"^(?:[A-Z]\d{1,3}){1,3}[A-Z]{0,2}$")
ENTRY = re.compile(r"^[A-Z0-9][A-Z0-9.-]*\*?$")
HUNK = re.compile(r"\+(\d+)")


def fail(message):
    print(f"card-id guard: {message}", file=sys.stderr)
    raise SystemExit(2)


def git_output(args):
    result = subprocess.run(
        ["git", *args],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        fail(f"git {' '.join(args)} failed: {detail}")
    return result.stdout


def load_allowlist(path):
    if not path.is_file():
        fail(f"missing allowlist {path}")
    exact = {}
    prefixes = {}
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2 or not parts[1].strip():
            fail(f"{path}:{number}: entry needs a token and a reason")
        token, reason = parts[0], parts[1].strip()
        if not ENTRY.fullmatch(token):
            fail(f"{path}:{number}: token must be uppercase letters, digits, dots and hyphens")
        if token.endswith("*"):
            prefix = token[:-1]
            if not prefix or prefix in prefixes or prefix in exact:
                fail(f"{path}:{number}: duplicate or empty prefix {token}")
            prefixes[prefix] = reason
        else:
            if token in exact or token in prefixes:
                fail(f"{path}:{number}: duplicate token {token}")
            exact[token] = reason
    return exact, prefixes


def allowed(token, exact, prefixes):
    if token in exact:
        return True
    return any(token.startswith(prefix) for prefix in prefixes)


def numbered(parts):
    """True for a shouted work-item whose tail is two digits.

    Requires either two uppercase words, a one-letter segment beside a
    word, or one word plus two-digit part numbers. A single word and a
    two-digit tail (an encoding name or a size) is not enough.
    """
    if len(parts) < 3 or not re.fullmatch(r"\d{2}[A-Z]?", parts[-1]):
        return False
    letter_segs = 0
    long_words = 0
    digit_segs = []
    for part in parts[:-1]:
        if re.fullmatch(r"[A-Z]+", part):
            letter_segs += 1
            if len(part) >= 2:
                long_words += 1
        elif re.fullmatch(r"\d+", part):
            digit_segs.append(part)
        else:
            return False
    if long_words >= 2:
        return True
    if long_words >= 1 and letter_segs >= 2:
        return True
    return long_words >= 1 and len(digit_segs) >= 1 and all(len(seg) == 2 for seg in digit_segs)


def unit_code(parts):
    """True when a short letter-plus-digits code sits beside an uppercase word."""
    if len(parts) < 2:
        return False
    if any(len(part) >= 8 and re.search(r"[A-Z]", part) and re.search(r"\d", part) for part in parts):
        return False
    has_unit = any(UNIT.fullmatch(part) for part in parts)
    has_word = any(re.fullmatch(r"[A-Z]{2,}", part) for part in parts)
    return has_unit and has_word


def work_item(token):
    parts = token.split("-")
    if numbered(parts) or unit_code(parts):
        return True
    return re.fullmatch(r"[A-Z]-[A-Z]{2,}", token) is not None


def ids_in_token(token, exact, prefixes):
    if allowed(token, exact, prefixes):
        return []
    found = []
    for match in BOARD.finditer(token):
        board_id = match.group(0)
        if not allowed(board_id, exact, prefixes):
            found.append(board_id)
    if work_item(token) and token not in found:
        found.append(token)
    return found


def text_path(path):
    return Path(path).suffix in TEXT_SUFFIXES


def added_lines(diff_text):
    path = None
    new_line = 0
    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            path = None
            continue
        if line.startswith("+++ "):
            spec = line[4:]
            if spec.startswith('"') and spec.endswith('"'):
                spec = spec[1:-1]
            if spec == "/dev/null":
                path = None
            elif spec.startswith("b/"):
                path = spec[2:]
            else:
                path = spec
            continue
        if line.startswith("@@"):
            match = HUNK.search(line)
            new_line = int(match.group(1)) if match else 0
            continue
        if path is None or not text_path(path):
            continue
        if line.startswith("+"):
            yield path, new_line, line[1:]
            new_line += 1
        elif line.startswith("-") or line.startswith("\\"):
            continue
        else:
            new_line += 1


def scan(base):
    exact, prefixes = load_allowlist(ALLOWLIST_PATH)
    merge_base = git_output(["merge-base", base, "HEAD"]).strip()
    if not merge_base:
        fail(f"empty merge base for {base}")
    diff_text = git_output(
        ["-c", "core.quotepath=false", "diff", "-U0", "--no-color", merge_base, "HEAD"]
    )
    hits = []
    for path, line_no, text in added_lines(diff_text):
        if path.startswith(VENDORED_PREFIX):
            continue
        seen = set()
        for match in TOKEN.finditer(text):
            for found in ids_in_token(match.group(0), exact, prefixes):
                if found in seen:
                    continue
                seen.add(found)
                hits.append(f"{path}:{line_no}: {found}")
    return hits


def parse_args(argv):
    parser = argparse.ArgumentParser(description="Reject internal work-item ids added since a base ref.")
    parser.add_argument("--base", default="origin/next", help="base ref (default: origin/next)")
    return parser.parse_args(argv)


def main(argv):
    args = parse_args(argv)
    if not args.base.strip():
        fail("empty --base")
    hits = scan(args.base)
    if hits:
        print("\n".join(hits))
        return 1
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except BrokenPipeError:
        raise SystemExit(2)
