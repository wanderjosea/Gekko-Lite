#!/usr/bin/env python3
"""Test-only server entry point. No server-side option selects the double."""
import argparse
import json
import os
from pathlib import Path
import sys

LAUNCHER = Path(__file__).resolve()
TOOLS = LAUNCHER.parents[1] / ".claude/tools"
sys.dont_write_bytecode = True
sys.path.insert(0, str(TOOLS))
from findings_pdf_double import PdfTestDouble


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--double-dir", type=Path, required=True)
    parser.add_argument("--tools", type=Path, default=TOOLS)
    parser.add_argument("--responses", type=Path)
    parser.add_argument("--reload", action="store_true")
    parser.add_argument("command", choices=("serve", "ensure"))
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.tools))
    import findings_web

    script = str(args.tools / "findings_web.py")
    targets = ["--root", str(args.root.resolve()), "--port", str(args.port)]
    successor = None
    if args.reload or args.command == "ensure":
        mode = "reload" if args.reload else "ensure"
        expected = [sys.executable, script, "serve", *targets]
        routed = [sys.executable, "-I", str(LAUNCHER), "--double-dir", str(args.double_dir),
                  "--tools", str(args.tools), "serve", *targets]
        successor = mode, expected, routed
    double = PdfTestDouble(args.double_dir, successor=successor)
    if args.responses:
        double.schedule(*json.loads(args.responses.read_text()))
    os.environ["XDG_RUNTIME_DIR"] = str(double.runtime_root)
    sys.argv = [script, args.command, *targets]
    with double:
        double.assert_clean()
        findings_web.main()


if __name__ == "__main__":
    main()
