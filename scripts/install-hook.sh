#!/bin/bash
# ثبّت الـ Hook في .git/hooks/pre-commit
set -e
cp scripts/pre-commit-hook.sh .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
echo "✅ تم تثبيت AI Code Security Gate كـ pre-commit hook."
