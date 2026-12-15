"""Command-line interface for the Password Strength Analyzer."""
from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path

from .analyzer import analyze, load_wordlist
from .hibp import HIBPError, check_pwned


def mask(password: str) -> str:
    """Never print a full password: keep the first character only."""
    return password[0] + "*" * (len(password) - 1) if password else ""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="password_analyzer",
        description="Analyze password strength: length, complexity, patterns, "
                    "entropy, crack time, and (optionally) known breaches.",
    )
    parser.add_argument("-f", "--file", type=Path,
                        help="Check every password in a text file (one per line).")
    parser.add_argument("-b", "--check-breach", action="store_true",
                        help="Also check Have I Been Pwned (k-anonymity, needs internet).")
    parser.add_argument("-w", "--wordlist", type=Path,
                        help="Custom common-password wordlist (one per line).")
    parser.add_argument("--json", action="store_true",
                        help="Output results as JSON (passwords are masked).")
    return parser


def analyze_one(password: str, wordlist, check_breach: bool) -> dict:
    result = analyze(password, wordlist).to_dict()
    result["password"] = mask(password)
    if check_breach:
        try:
            result["breach_count"] = check_pwned(password)
        except HIBPError as exc:
            result["breach_count"] = None
            result["breach_error"] = str(exc)
    return result


def print_result(result: dict) -> None:
    filled = result["score"] // 5
    bar = "#" * filled + "-" * (20 - filled)
    print(f"\n{result['password']}")
    print(f"  [{bar}] {result['score']}/100 -> {result['rating']}")
    print(f"  Entropy: {result['entropy_bits']} bits | "
          f"Estimated crack time: {result['crack_time']}")
    if "breach_count" in result:
        count = result["breach_count"]
        if count is None:
            print(f"  Breach check: unavailable ({result['breach_error']})")
        elif count:
            print(f"  Breach check: FOUND in {count:,} known breaches. Do not use it!")
        else:
            print("  Breach check: not found in known breaches.")
    for tip in result["feedback"]:
        print(f"  - {tip}")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    wordlist = load_wordlist(str(args.wordlist) if args.wordlist else None)
    if not wordlist:
        print("Warning: common-password wordlist is empty or missing.", file=sys.stderr)

    results: list[dict] = []

    if args.file:
        try:
            lines = args.file.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError as exc:
            print(f"Error: cannot read {args.file}: {exc}", file=sys.stderr)
            return 1
        passwords = [line for line in lines if line.strip()]
        results = [analyze_one(pw, wordlist, args.check_breach) for pw in passwords]
    else:
        # Interactive mode: input is hidden and never stored in shell history.
        if not args.json:
            print("=== Password Strength Analyzer ===")
            print("(Input is hidden. Press Enter on an empty line to quit.)")
        while True:
            password = getpass.getpass("\nEnter a password to test: ")
            if not password:
                break
            result = analyze_one(password, wordlist, args.check_breach)
            results.append(result)
            if not args.json:
                print_result(result)

    if args.json:
        print(json.dumps(results, indent=2))
    elif args.file:
        for result in results:
            print_result(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
