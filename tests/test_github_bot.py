"""Tests for the GitHub Auto-Bot — بوت PR التلقائي (فحص + تعليق + PR إصلاح)."""
import base64
import json

import pytest
from fastapi.testclient import TestClient

from gate import billing, github_bot

BAD_PY = "import os\nos.system(user_input)\n"
CLEAN_PY = "def greet(name):\n    return f\"hello {name}\"\n"


@pytest.fixture(autouse=True)
def _tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("BILLING_DB", str(tmp_path / "billing.db"))
    monkeypatch.setenv("PROVENANCE_DB", str(tmp_path / "provenance.db"))
    monkeypatch.setenv("RECEIVING_WALLET",
                       "0x1111111111111111111111111111111111111111")
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key")
    monkeypatch.setenv("GITHUB_BOT_TOKEN", "ghp-fake-token")
    yield


@pytest.fixture()
def client():
    from gate.api import app
    with TestClient(app) as c:
        yield c


def _make_key(balance=0):
    key, key_id = billing.create_key("bot")
    if balance:
        billing.credit(key_id, balance)
    return key


class FakeGitHub:
    """محاكاة GitHub API — تسجّل كل مكالمة وترد ببيانات ثابتة."""

    def __init__(self, files=None):
        self.calls = []
        self.files = files or {}  # {path: content}

    def __call__(self, method, path, token, json_body=None):
        assert token == "ghp-fake-token"
        self.calls.append((method, path, json_body))
        if method == "GET" and "/pulls/" in path and "/files" in path:
            return [{"filename": p, "status": "added"}
                    for p in self.files]
        if method == "GET" and "/contents/" in path:
            import urllib.parse
            name = path.split("/contents/")[1].split("?")[0]
            name = urllib.parse.unquote(name)
            content = self.files.get(name)
            if content is None:
                return None
            return {"encoding": "base64",
                    "content": base64.b64encode(
                        content.encode()).decode(),
                    "sha": "file-sha-" + name}
        if method == "GET" and "/pulls/" in path:
            return {"head": {"sha": "deadbeef12345678"},
                    "base": {"ref": "main"}}
        if method == "POST" and path.endswith("/comments"):
            return {"id": 99,
                    "html_url": "https://github.com/owner/repo/issues/1#issuecomment-99"}
        if method == "POST" and path.endswith("/git/refs"):
            return {"ref": json_body["ref"]}
        if method == "PUT" and "/contents/" in path:
            return {"content": {"sha": "new-sha"}}
        if method == "POST" and path.endswith("/pulls"):
            return {"number": 2,
                    "html_url": "https://github.com/owner/repo/pull/2"}
        raise AssertionError(f"unexpected call {method} {path}")

    def posted_comments(self):
        return [c for c in self.calls
                if c[0] == "POST" and c[1].endswith("/comments")]

    def opened_prs(self):
        return [c for c in self.calls
                if c[0] == "POST" and c[1].endswith("/pulls")]


# ---- endpoint: dry-run ----

def test_dry_run_clean_no_github_calls(client, monkeypatch):
    fake = FakeGitHub()
    monkeypatch.setattr("gate.github_bot._gh", fake)
    r = client.post("/webhook/github/bot",
                    json={"repository": "owner/repo", "pull_number": 1,
                          "dry_run": True,
                          "files": [{"path": "app.py", "content": CLEAN_PY}]})
    assert r.status_code == 200
    b = r.json()
    assert b["dry_run"] is True
    assert b["verdict"] == "PASS"
    assert b["would_post_comment"] is True
    assert b["would_open_fix_pr"] is False
    assert "PASS" in b["comment_markdown"]
    assert fake.calls == []


def test_dry_run_bad_file_would_fix(client, monkeypatch):
    fake = FakeGitHub()
    monkeypatch.setattr("gate.github_bot._gh", fake)
    r = client.post("/webhook/github/bot",
                    json={"repository": "owner/repo", "pull_number": 1,
                          "dry_run": True,
                          "files": [{"path": "bad.py", "content": BAD_PY}]})
    b = r.json()
    assert b["verdict"] == "FAIL"
    assert b["should_block"] is True
    assert b["would_open_fix_pr"] is True  # GEMINI مضبوط في الـ fixture
    assert fake.calls == []


def test_dry_run_bad_file_without_fixer(client, monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY")
    fake = FakeGitHub()
    monkeypatch.setattr("gate.github_bot._gh", fake)
    r = client.post("/webhook/github/bot",
                    json={"repository": "owner/repo", "pull_number": 1,
                          "dry_run": True,
                          "files": [{"path": "bad.py", "content": BAD_PY}]})
    assert r.json()["would_open_fix_pr"] is False


# ---- endpoint: real mode ----

def test_real_mode_no_token_503(client, monkeypatch):
    monkeypatch.delenv("GITHUB_BOT_TOKEN")
    r = client.post("/webhook/github/bot",
                    json={"repository": "owner/repo", "pull_number": 1})
    assert r.status_code == 503
    assert "GITHUB_BOT_TOKEN" in r.json()["detail"]


def test_real_mode_invalid_repo_400(client, monkeypatch):
    fake = FakeGitHub()
    monkeypatch.setattr("gate.github_bot._gh", fake)
    r = client.post("/webhook/github/bot",
                    json={"repository": "not a repo!", "pull_number": 1})
    assert r.status_code == 400


def test_real_mode_ignored_action(client, monkeypatch):
    fake = FakeGitHub()
    monkeypatch.setattr("gate.github_bot._gh", fake)
    r = client.post("/webhook/github/bot",
                    json={"repository": "owner/repo", "pull_number": 1,
                          "action": "closed"})
    assert r.status_code == 200
    assert r.json()["action_ignored"] == "closed"
    assert fake.calls == []


def test_real_mode_clean_pr_comments_only(client, monkeypatch):
    fake = FakeGitHub({"app.py": CLEAN_PY})
    monkeypatch.setattr("gate.github_bot._gh", fake)
    r = client.post("/webhook/github/bot",
                    json={"repository": "owner/repo", "pull_number": 1,
                          "action": "opened"})
    assert r.status_code == 200
    b = r.json()
    assert b["verdict"] == "PASS"
    assert b["files_scanned"] == 1
    assert len(fake.posted_comments()) == 1
    assert fake.opened_prs() == []
    assert "PASS" in b["comment_markdown"]


def test_real_mode_bad_pr_no_key_comments_only(client, monkeypatch):
    fake = FakeGitHub({"bad.py": BAD_PY})
    monkeypatch.setattr("gate.github_bot._gh", fake)
    r = client.post("/webhook/github/bot",
                    json={"repository": "owner/repo", "pull_number": 1})
    b = r.json()
    assert b["verdict"] == "FAIL"
    assert b["fixed_count"] == 0
    assert b["fix_pr"] is None
    assert len(fake.posted_comments()) == 1
    assert "no gate API key" in b["comment_markdown"]
    assert fake.opened_prs() == []


def test_real_mode_bad_pr_with_key_opens_fix_pr(client, monkeypatch):
    monkeypatch.setattr("gate.fixer.fix_code",
                        lambda path, content, findings: CLEAN_PY)
    fake = FakeGitHub({"bad.py": BAD_PY})
    monkeypatch.setattr("gate.github_bot._gh", fake)
    key = _make_key(balance=100)
    r = client.post("/webhook/github/bot",
                    json={"repository": "owner/repo", "pull_number": 1},
                    headers={"X-API-Key": key})
    assert r.status_code == 200
    b = r.json()
    assert b["verdict"] == "FAIL"
    assert b["fixed_count"] == 1
    assert b["fix_pr"]["pr_number"] == 2
    assert b["fix_pr"]["pr_url"] == "https://github.com/owner/repo/pull/2"
    assert b["fix_pr"]["branch"].startswith("gate-fix/pr-1-")
    assert len(fake.opened_prs()) == 1
    assert "تم فتح PR إصلاح" in b["comment_markdown"]
    # خُصم 25 سنت عن الدورة المكتملة
    row = billing.verify_key(key)
    assert row["balance_cents"] == 75


def test_real_mode_invalid_key_401(client, monkeypatch):
    fake = FakeGitHub({"app.py": CLEAN_PY})
    monkeypatch.setattr("gate.github_bot._gh", fake)
    r = client.post("/webhook/github/bot",
                    json={"repository": "owner/repo", "pull_number": 1},
                    headers={"X-API-Key": "sk-gate-bogus"})
    assert r.status_code == 401


def test_real_mode_github_event_shape(client, monkeypatch):
    fake = FakeGitHub({"app.py": CLEAN_PY})
    monkeypatch.setattr("gate.github_bot._gh", fake)
    r = client.post("/webhook/github/bot",
                    json={"action": "opened",
                          "repository": {"full_name": "owner/repo"},
                          "pull_request": {"number": 7,
                                           "head": {"sha": "cafe1234"},
                                           "base": {"ref": "main"}}})
    assert r.status_code == 200
    assert r.json()["pull_number"] == 7
    assert r.json()["verdict"] == "PASS"


# ---- unit: create_fix_pr ----

def test_create_fix_pr_calls(monkeypatch):
    fake = FakeGitHub({"bad.py": BAD_PY})
    monkeypatch.setattr("gate.github_bot._gh", fake)
    out = github_bot.create_fix_pr(
        "owner/repo", "main", "deadbeef12345678", 1,
        [{"path": "bad.py", "content": CLEAN_PY}], "ghp-fake-token")
    assert out["pr_number"] == 2
    assert out["branch"] == "gate-fix/pr-1-deadbee"
    methods = [(m, p) for m, p, _ in fake.calls]
    assert ("POST", "/repos/owner/repo/git/refs") in methods
    assert ("PUT", "/repos/owner/repo/contents/bad.py") in methods
    assert ("POST", "/repos/owner/repo/pulls") in methods
