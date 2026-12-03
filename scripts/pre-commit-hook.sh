#!/bin/bash
# Pre-commit Hook — نقطة الاعتراض 1: قبل الـ Commit محلياً
# التثبيت: bash scripts/install-hook.sh
# يمنع الحفظ إذا وجد سر مكشوف أو ثغرة حرجة.
set -e
echo "🛡️  AI Code Security Gate — فحص قبل الـ Commit..."
python3 -m gate.cli scan . --format text
EXIT=$?
if [ $EXIT -eq 1 ]; then
  echo ""
  echo "🚫 محظور: الكود فيه مشكلة حرجة أو سر مكشوف. أصلحها قبل الـ Commit."
  echo "للتجاوز المؤقت (غير مستحسن): git commit --no-verify"
  exit 1
elif [ $EXIT -eq 2 ]; then
  echo "⚠️  تحذير: فيه مشاكل عالية، لكن الـ Commit مسموح."
fi
exit 0
