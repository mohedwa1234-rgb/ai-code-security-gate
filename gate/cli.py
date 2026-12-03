"""CLI: python -m gate.cli scan <path> [--format json|sarif|markdown] [--policy policy.yaml]"""
from __future__ import annotations
import argparse, sys
from .engine import scan
from . import report

def main(argv=None):
    p = argparse.ArgumentParser(prog="ai-code-security-gate", description="بوابة أمان الكود المولّد بالذكاء الاصطناعي")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="افحص مساراً")
    s.add_argument("path", help="ملف أو مجلد للفحص")
    s.add_argument("--policy", default=None, help="ملف policy.yaml")
    s.add_argument("--format", choices=["json", "sarif", "markdown", "text"], default="text")
    s.add_argument("--output", default=None, help="ملف الإخراج")
    s.add_argument("--no-external", action="store_true", help="استخدم الكاشفات المدمجة فقط")
    args = p.parse_args(argv)
    if args.cmd == "scan":
        result = scan(args.path, policy_path=args.policy, use_external=not args.no_external)
        verdict = result["decision"]["verdict"]
        if args.format == "json":
            out = report.to_json(result)
        elif args.format == "sarif":
            import json as _j
            out = _j.dumps(report.to_sarif(result), ensure_ascii=False, indent=2)
        elif args.format == "markdown":
            out = report.to_markdown(result)
        else:
            out = report.to_markdown(result)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(out)
            print(f"كُتب التقرير في {args.output}")
        else:
            print(out)
        print(f"\nالحكم: {verdict}  |  Critical={result['decision']['counts']['critical']} High={result['decision']['counts']['high']} Medium={result['decision']['counts']['medium']} Secrets={result['decision']['secrets']}")
        # Exit code: 0 PASS, 1 FAIL, 2 WARN — ليفهمه GitHub Action والـ Hook
        sys.exit(0 if verdict == "PASS" else 1 if verdict == "FAIL" else 2)

if __name__ == "__main__":
    main()
