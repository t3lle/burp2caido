#!/usr/bin/env python3
"""
burp_scope_extract.py

Read a Burp project JSON config (positional arg), extract include/exclude hosts,
convert Burp host regex-like patterns into human-friendly wildcard patterns,
print the result to stdout and optionally write to a file with -o/--output.

Usage:
    python3 burp_scope_extract.py burp_config.json
    python3 burp_scope_extract.py burp_config.json -o scope.txt
"""
import argparse
import json
import re
from pathlib import Path
from typing import List

def burp_host_to_wildcard(host_pattern: str) -> str:
    """
    Convert a Burp host pattern to a simpler wildcard-style pattern.

    Rules applied (best-effort):
    - Strip ^ and $ anchors.
    - Interpret escaped dot (\.) as literal '.' separator.
    - Convert '.*' sequences to '*' (match any sequence).
    - Keep character classes intact: [abc], [a-z], [^abc].
    - Do NOT convert literal '.' into '?' — dot is a domain-level separator.
    - Do not try to fully parse arbitrary regex; handle common Burp host forms.
    """
    p = host_pattern

    # Remove anchors only at edges
    if p.startswith("^"):
        p = p[1:]
    if p.endswith("$"):
        p = p[:-1]

    # Replace escaped dot with literal dot
    # (Burp often stores host as regex with '\.' to mean literal dot)
    p = p.replace(r"\.", ".")

    # Convert '.*' (zero-or-more of any char) to '*' (wildcard)
    # Do this repeatedly in case of overlapping patterns
    p = re.sub(r"\.\*", "*", p)

    # Ensure we don't accidentally transform domain separators.
    # Keep character classes intact. For safety, we won't change plain '.'
    # to '?' or anything else.

    # Optional: collapse multiple consecutive '*' into a single '*'
    p = re.sub(r"\*{2,}", "*", p)

    # Trim accidental leading/trailing whitespace
    p = p.strip()

    # If after conversion it's empty, use '*' (match anything)
    if p == "":
        return "*"

    return p


def extract_hosts(entries: List[dict]) -> List[str]:
    hosts = []
    for e in entries:
        # Some Burp export entries include "enabled": true/false
        if not e.get("enabled", True):
            continue
        host = e.get("host")
        if not host:
            continue
        # Convert and append
        hosts.append(burp_host_to_wildcard(host))
    # Deduplicate and sort for stable output
    unique = sorted(dict.fromkeys(hosts))
    return unique


def make_output_text(in_scope: List[str], out_scope: List[str]) -> str:
    lines = []
    lines.append("In Scope:")
    if in_scope:
        lines.extend(in_scope)
    else:
        lines.append("(none)")

    lines.append("")  # blank line
    lines.append("Out of Scope:")
    if out_scope:
        lines.extend(out_scope)
    else:
        lines.append("(none)")

    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(
        description="Extract In Scope / Out of Scope hosts from a Burp JSON config."
    )
    parser.add_argument("config_file", help="Burp project JSON file (exported)")
    parser.add_argument("-o", "--output", help="Optional output TXT file (if omitted, no file is created)")
    args = parser.parse_args()

    path = Path(args.config_file)
    if not path.exists():
        raise SystemExit(f"Error: file not found: {path}")

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as ex:
        raise SystemExit(f"Error: could not parse JSON: {ex}")

    # Navigate to scope.include / scope.exclude safely
    scope = data.get("target", {}).get("scope", {})
    include = scope.get("include", [])
    exclude = scope.get("exclude", [])

    in_scope = extract_hosts(include)
    out_scope = extract_hosts(exclude)

    output = make_output_text(in_scope, out_scope)

    # Print to stdout
    print(output)

    # Optionally write file
    if args.output:
        out_path = Path(args.output)
        out_path.write_text(output, encoding="utf-8")
        print(f"[+] Wrote output to {out_path}")


if __name__ == "__main__":
    main()
