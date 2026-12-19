"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from typing import List, Optional

from . import __version__
from .diagnose import Verdict, diagnose
from .parser import Session, parse

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_UNKNOWN = 2
EXIT_USAGE = 3


class Parser(argparse.ArgumentParser):
    """Usage errors exit 3, not argparse's default 2, so each code means one thing."""

    def error(self, message):
        self.print_usage(sys.stderr)
        print(f"{self.prog}: {message}", file=sys.stderr)
        raise SystemExit(EXIT_USAGE)


def render(s: Session, v: Verdict, host: Optional[str]) -> str:
    out: List[str] = []
    out.append(f"sshwhy {__version__}")
    bits = []
    host = host or (s.target[0] if s.target else None)
    if host:
        bits.append(host)
    if s.client_version:
        bits.append(f"client {s.client_version}")
    if s.server_version:
        bits.append(f"server {s.server_version}")
    if bits:
        out.append("  " + "  ".join(bits))
    out.append("")
    out.append("CAUSE")
    out.append("  " + v.cause)
    if v.fix:
        out.append("")
        out.append("FIX")
        for i, step in enumerate(v.fix, start=1):
            parts = step.split("\n")
            out.append(f"  {i}. {parts[0]}")
            for extra in parts[1:]:
                out.append(f"     {extra}")
    if v.evidence:
        out.append("")
        out.append("FROM YOUR OUTPUT")
        for line in v.evidence:
            out.append(f"  {line.no:>5}  {line.text.strip()}")
    applied = [a for a in s.applied if a[2] != 0][:6]
    if applied:
        out.append("")
        out.append("CONFIG THAT APPLIED")
        for no, path, lineno, pattern in applied:
            out.append(f"  {path} line {lineno}: {pattern}")
    if v.confidence != "high":
        out.append("")
        out.append(f"Confidence: {v.confidence}")
    return "\n".join(out)


def as_json(s: Session, v: Verdict, host: Optional[str]) -> dict:
    return {
        "tool": "sshwhy",
        "version": __version__,
        "host": host,
        "client": s.client_version,
        "server": s.server_version,
        "code": v.code,
        "confidence": v.confidence,
        "cause": v.cause,
        "fix": v.fix,
        "evidence": [{"line": e.no, "text": e.text.strip()} for e in v.evidence],
        "config": [
            {"file": path, "line": lineno, "pattern": pattern}
            for _, path, lineno, pattern in s.applied
            if lineno != 0
        ],
        "success": s.success is not None,
    }


def read_log(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read()


def run_ssh(target: str, port: Optional[int], identity: Optional[str],
            extra: List[str], timeout: int) -> str:
    cmd = ["ssh", "-vvv", "-o", "BatchMode=yes"]
    if port:
        cmd += ["-p", str(port)]
    if identity:
        cmd += ["-i", identity]
    cmd += extra
    cmd += [target]
    try:
        proc = subprocess.run(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=timeout, text=True, errors="replace",
        )
    except FileNotFoundError:
        print("sshwhy: the ssh client is not installed or not on PATH", file=sys.stderr)
        raise SystemExit(EXIT_USAGE)
    except subprocess.TimeoutExpired as exc:
        text = (exc.stderr or "") if isinstance(exc.stderr, str) else ""
        return text
    return proc.stderr


def main(argv: Optional[List[str]] = None) -> int:
    p = Parser(
        prog="sshwhy",
        description="Explain why an SSH login failed, in one cause and one fix.",
        epilog="Examples:\n"
               "  sshwhy deploy@example.com\n"
               "  ssh -vvv deploy@example.com 2>&1 | sshwhy --log -\n"
               "  sshwhy --log saved-output.txt --json",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("target", nargs="?", help="[user@]host to connect to")
    p.add_argument("--log", metavar="FILE", help="read saved ssh -vvv output instead of connecting (use - for stdin)")
    p.add_argument("-p", "--port", type=int, help="port to connect to")
    p.add_argument("-i", "--identity", help="identity file to offer")
    p.add_argument("-o", "--option", action="append", default=[], metavar="KEY=VALUE", help="extra ssh -o option (repeatable)")
    p.add_argument("--timeout", type=int, default=30, help="seconds to wait for ssh (default 30)")
    p.add_argument("--json", action="store_true", help="machine readable output")
    p.add_argument("--version", action="version", version=f"sshwhy {__version__}")
    args = p.parse_args(argv)

    if not args.log and not args.target:
        p.error("give a target host, or --log FILE to read saved output")

    if args.log:
        text = read_log(args.log)
        host = args.target
    else:
        text = run_ssh(args.target, args.port, args.identity, args.option, args.timeout)
        host = args.target

    if not text.strip():
        print("sshwhy: no ssh output to analyse", file=sys.stderr)
        return EXIT_USAGE

    session = parse(text)
    verdict = diagnose(session)

    if args.json:
        print(json.dumps(as_json(session, verdict, host), indent=2, ensure_ascii=False))
    else:
        print(render(session, verdict, host))

    if verdict.code == "success":
        return EXIT_OK
    if verdict.code == "unknown":
        return EXIT_UNKNOWN
    return EXIT_FAILED


if __name__ == "__main__":
    raise SystemExit(main())
