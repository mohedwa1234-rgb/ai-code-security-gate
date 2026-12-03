"""Policy Gate — طبقة القرار.
العميل يحدّد سياسته في policy.yaml، والبوابة تحكم: PASS / WARN / FAIL.
القاعدة الافتراضية (صارمة، كما في المخطط):
- أي سر مكشوف -> FAIL
- أي Critical -> FAIL
- أي High -> WARN (يمر مع تحذير)
- Medium وما دون -> PASS
"""
from __future__ import annotations
import os
try:
    import yaml
except ImportError:
    yaml = None

DEFAULT_POLICY = {
    "block_on_secrets": True,
    "block_on_critical": True,
    "block_on_high": False,
    "warn_on_high": True,
    "max_critical": 0,
    "max_high": 999,
}

def load_policy(path: str | None = None):
    policy = dict(DEFAULT_POLICY)
    candidates = []
    if path:
        candidates.append(path)
    candidates.append(os.path.join(os.getcwd(), "policy.yaml"))
    candidates.append(os.path.join(os.path.dirname(__file__), "..", "policy.yaml"))
    for cand in candidates:
        if cand and os.path.isfile(cand) and yaml:
            try:
                with open(cand, encoding="utf-8") as f:
                    data = yaml.safe_load(f) or {}
                # support both flat and nested: policy: {...}
                if "policy" in data and isinstance(data["policy"], dict):
                    data = data["policy"]
                policy.update({k: v for k, v in data.items() if k in DEFAULT_POLICY})
                policy["_source"] = cand
                break
            except Exception:
                continue
    return policy

def decide(findings, policy=None):
    policy = policy or DEFAULT_POLICY
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    secrets = 0
    for f in findings:
        sev = f.get("severity", "low").lower()
        if sev in counts:
            counts[sev] += 1
        if str(f.get("rule_id", "")).startswith("SECRET_"):
            secrets += 1

    reasons = []
    verdict = "PASS"
    if policy.get("block_on_secrets") and secrets > 0:
        verdict = "FAIL"
        reasons.append(f"وجد {secrets} سر مكشوف")
    if policy.get("block_on_critical") and counts["critical"] > int(policy.get("max_critical", 0)):
        verdict = "FAIL"
        reasons.append(f"وجد {counts['critical']} مشكلة حرجة (Critical)")
    if verdict == "PASS" and policy.get("block_on_high") and counts["high"] > int(policy.get("max_high", 0)):
        verdict = "FAIL"
        reasons.append(f"وجد {counts['high']} مشكلة عالية (High)")
    if verdict == "PASS" and policy.get("warn_on_high") and counts["high"] > 0:
        verdict = "WARN"
        reasons.append(f"وجد {counts['high']} مشكلة عالية (High) — يمر مع تحذير")
    if verdict == "PASS" and counts["medium"] > 0:
        reasons.append(f"وجد {counts['medium']} مشكلة متوسطة (Medium)")
    return {"verdict": verdict, "counts": counts, "secrets": secrets, "reasons": reasons}
