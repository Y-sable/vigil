from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import subprocess

from .config import load_config
from .scanner import Finding, scan_directory


def _git_changed_files(root: Path, base: str) -> list[Path]:
    proc = subprocess.run(
        ["git", "-C", str(root), "diff", "--name-only", "--diff-filter=ACMR", base],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"git diff failed against {base}")
    return [root / line.strip() for line in proc.stdout.splitlines() if line.strip()]


def _format_table(findings: list[Finding]) -> str:
    if not findings:
        return "PASS: 0 findings."
    lines = [
        "| Severity | Rule | Location | Message |",
        "| :---: | :--- | :--- | :--- |",
    ]
    for f in findings:
        lines.append(f"| **{f.severity}** | `{f.rule}` | `{f.path}:{f.line}` | {f.message} |")
    return "\n".join(lines)


def _format_sarif(findings: list[Finding]) -> dict:
    """Format findings as SARIF 2.1.0 for GitHub Code Scanning."""
    level_map = {"HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "vigil",
                        "informationUri": "https://github.com/Y-sable/vigil",
                    }
                },
                "results": [
                    {
                        "ruleId": f.rule,
                        "level": level_map.get(f.severity, "warning"),
                        "message": {"text": f.message},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f.path.replace("\\", "/")},
                                    "region": {"startLine": f.line},
                                }
                            }
                        ],
                    }
                    for f in findings
                ],
            }
        ],
    }


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="vigil", description="Local AST, test-quality, and secret-leak auditor.")
    sub = p.add_subparsers(dest="command", required=True)

    for name in ("scan", "diff"):
        sp = sub.add_parser(name, help="Scan a directory" if name == "scan" else "Scan git changed files")
        sp.add_argument("path", nargs="?", default=".", help="Repository path (default: .)")
        if name == "diff":
            sp.add_argument("--base", default="HEAD~1", help="Git ref to diff against (default: HEAD~1)")
        sp.add_argument("--format", choices=["table", "json", "sarif"], default="table")
        sp.add_argument("--max-complexity", type=int, default=None, help="Max cyclomatic complexity before warning (default: the config file's value, or 15)")
        sp.add_argument("--strict", action="store_true", help="Exit 1 if any HIGH severity finding is detected")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    root = Path(args.path).resolve()

    files = _git_changed_files(root, args.base) if args.command == "diff" else None
    config = load_config(root)
    max_complexity = args.max_complexity if args.max_complexity is not None else config.max_complexity
    findings = scan_directory(root, files=files, max_complexity=max_complexity or 15)
    findings = [f for f in findings if not config.skips(f.path, f.rule)]

    if args.format == "json":
        print(json.dumps([asdict(f) for f in findings], indent=2))
    elif args.format == "sarif":
        print(json.dumps(_format_sarif(findings), indent=2))
    else:
        print(_format_table(findings))

    if args.strict and any(f.severity == "HIGH" for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
