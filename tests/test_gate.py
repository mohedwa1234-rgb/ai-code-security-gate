"""اختبارات MVP: مخترق -> FAIL، نظيف -> PASS."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from gate.engine import scan

BASE = os.path.join(os.path.dirname(__file__), "..")

def test_vulnerable_is_blocked():
    r = scan(os.path.join(BASE, "examples/vulnerable"), use_external=False)
    assert r["decision"]["verdict"] == "FAIL", r["decision"]
    assert r["decision"]["secrets"] >= 1
    assert r["decision"]["counts"]["critical"] >= 1

def test_clean_passes():
    r = scan(os.path.join(BASE, "examples/clean"), use_external=False)
    assert r["decision"]["verdict"] == "PASS", r["decision"]

def test_secret_alone_blocks():
    from gate.policy import decide
    d = decide([{"rule_id": "SECRET_GENERIC_API_KEY", "severity": "critical"}])
    assert d["verdict"] == "FAIL"
