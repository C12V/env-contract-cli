from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .code_scan import find_undeclared_vars, scan_directory
from .dotenv_parser import parse_dotenv_file
from .validator import detect_drift, generate_example, load_schema, validate_env


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="env-contract",
        description="Validate .env files against a JSON schema, detect drift, and scan source code.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="Validate .env against schema and optional drift/code scan.")
    check.add_argument("--env", type=Path, required=True, help="Path to .env file.")
    check.add_argument("--schema", type=Path, required=True, help="Path to env.schema.json.")
    check.add_argument("--example", type=Path, default=None, help="Path to .env.example for drift check.")
    check.add_argument("--scan-dir", type=Path, default=None, help="Scan directory for undeclared env vars.")
    check.add_argument("--format", choices=("text", "json"), default="text")

    gen = sub.add_parser("generate-example", help="Generate a sanitized .env.example from schema.")
    gen.add_argument("--schema", type=Path, required=True, help="Path to env.schema.json.")
    gen.add_argument("--output", type=Path, default=None, help="Output file path.")

    scan = sub.add_parser("scan", help="Scan source files for env vars missing from schema.")
    scan.add_argument("--dir", type=Path, required=True, help="Directory to scan.")
    scan.add_argument("--schema", type=Path, required=True, help="Path to env.schema.json.")
    scan.add_argument("--format", choices=("text", "json"), default="text")

    return parser


def _cmd_check(args: argparse.Namespace) -> int:
    env_vars = parse_dotenv_file(args.env)
    schema = load_schema(args.schema)
    issues = validate_env(env_vars, schema)
    drift = None
    undeclared = []

    if args.example is not None:
        example_vars = parse_dotenv_file(args.example)
        drift = detect_drift(env_vars, example_vars)

    if args.scan_dir is not None:
        usages = scan_directory(args.scan_dir)
        undeclared = find_undeclared_vars(usages, set(schema.keys()))

    failed = bool(issues or (drift and drift.has_drift) or undeclared)

    if args.format == "json":
        payload = {
            "ok": not failed,
            "issues": [i.to_dict() for i in issues],
            "drift": drift.to_dict() if drift is not None else None,
            "undeclared": [u.to_dict() for u in undeclared],
        }
        print(json.dumps(payload, indent=2))
    else:
        if not failed:
            print("OK: .env satisfies contract.")
        for issue in issues:
            print(f"[{issue.rule}] {issue.message}")
        if drift and drift.missing_in_env:
            print(f"[drift] Missing in .env: {', '.join(drift.missing_in_env)}")
        if drift and drift.extra_in_env:
            print(f"[drift] Extra in .env: {', '.join(drift.extra_in_env)}")
        for usage in undeclared:
            print(f"[undeclared] {usage.name} at {usage.file}:{usage.line}")

    return 1 if failed else 0


def _cmd_generate(args: argparse.Namespace) -> int:
    schema = load_schema(args.schema)
    content = generate_example(schema)
    if args.output is not None:
        args.output.write_text(content, encoding="utf-8")
    else:
        sys.stdout.write(content)
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    schema = load_schema(args.schema)
    usages = scan_directory(args.dir)
    undeclared = find_undeclared_vars(usages, set(schema.keys()))

    if args.format == "json":
        print(json.dumps({"undeclared": [u.to_dict() for u in undeclared]}, indent=2))
    else:
        if not undeclared:
            print("OK: all referenced env vars are declared in schema.")
        for usage in undeclared:
            print(f"[undeclared] {usage.name} at {usage.file}:{usage.line}")

    return 1 if undeclared else 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "check":
            return _cmd_check(args)
        if args.command == "generate-example":
            return _cmd_generate(args)
        if args.command == "scan":
            return _cmd_scan(args)
    except (FileNotFoundError, ValueError, SyntaxError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
