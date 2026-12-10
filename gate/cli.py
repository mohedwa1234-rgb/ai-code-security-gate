"""CLI: python -m gate.cli scan <path> [--format json|sarif|markdown] [--policy policy.yaml]
     python -m gate.cli key create --name NAME | key balance --key sk-gate-... | key list"""
from __future__ import annotations
import argparse, sys
from .engine import scan
from . import billing, report

def main(argv=None):
    p = argparse.ArgumentParser(prog="ai-code-security-gate", description="بوابة أمان الكود المولّد بالذكاء الاصطناعي")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="افحص مساراً")
    s.add_argument("path", help="ملف أو مجلد للفحص")
    s.add_argument("--policy", default=None, help="ملف policy.yaml")
    s.add_argument("--format", choices=["json", "sarif", "markdown", "text"], default="text")
    s.add_argument("--output", default=None, help="ملف الإخراج")
    s.add_argument("--no-external", action="store_true", help="استخدم الكاشفات المدمجة فقط")
    k = sub.add_parser("key", help="إدارة مفاتيح API للدفع لكل استدعاء")
    ksub = k.add_subparsers(dest="key_cmd", required=True)
    kc = ksub.add_parser("create", help="أنشئ مفتاحاً جديداً (يظهر مرة واحدة)")
    kc.add_argument("--name", required=True, help="اسم العميل")
    kb = ksub.add_parser("balance", help="اعرض رصيد مفتاح")
    kb.add_argument("--key", required=True, help="مفتاح API الكامل")
    ksub.add_parser("list", help="اعرض المفاتيح والأرصدة (بدون القيم السرية)")
    args = p.parse_args(argv)
    if args.cmd == "key":
        if args.key_cmd == "create":
            key, key_id = billing.create_key(args.name)
            print(f"المفتاح (احفظه الآن — لن يظهر مرة أخرى):\n{key}")
            print(f"key_id={key_id}  السعر: {billing.PRICE_PER_SCAN_CENTS} سنت/فحص، "
                  f"أول {billing.new_key_free_scans()} فحصاً مجاناً")
            return
        if args.key_cmd == "balance":
            row = billing.verify_key(args.key)
            if row is None:
                print("مفتاح غير صحيح")
                sys.exit(1)
            info = billing.balance_info(row)
            print(f"الرصيد: ${info['balance_usd']:.2f} ({info['balance_cents']} سنت)  |  "
                  f"فحوص مجانية متبقية: {info['free_scans_left']}  |  "
                  f"السعر: {info['price_cents']} سنت/فحص")
            return
        if args.key_cmd == "list":
            for r in billing.list_keys():
                total = r.get("free_scans_total", billing.FREE_SCANS_PER_KEY)
                print(f"#{r['id']} {r['name']} — رصيد ${r['balance_cents'] / 100:.2f}، "
                      f"مجاني مستعمل: {r['free_scans_used']}/{total} — {r['created_at']}")
            return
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
