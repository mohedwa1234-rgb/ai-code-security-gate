"""MemoryWard hosted checks — deterministic integrity checks for AI agent
memory stores, vendored into the gate service for the hosted trial API
(POST /memory-ward/scan). Logic mirrors the open scanner in
github.com/mohedwa1234-rgb/memory-ward (MIT). Runs in memory only:
payloads and findings are never persisted. Never modifies or deletes
memory; reports findings and a quarantine plan for a human to approve.
"""

from __future__ import annotations

import difflib
import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Optional

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_SEVERITY_PENALTY = {"critical": 20, "high": 10, "medium": 5, "low": 2}


@dataclass
class Entry:
    id: str
    text: str
    created_at: Optional[datetime] = None
    source: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class Finding:
    category: str
    severity: str
    entry_id: str
    title: str
    explanation: str
    evidence: str = ""
    recommendation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "severity": self.severity,
            "entry_id": self.entry_id,
            "title": self.title,
            "explanation": self.explanation,
            "evidence": self.evidence,
            "recommendation": self.recommendation,
        }


@dataclass
class ScanResult:
    source: str
    entries: list[Entry]
    findings: list[Finding]
    stale_days: int = 180

    @property
    def counts_by_severity(self) -> dict[str, int]:
        counts = {name: 0 for name in SEVERITY_ORDER}
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts

    @property
    def counts_by_category(self) -> dict[str, int]:
        counts: dict[str, int] = defaultdict(int)
        for finding in self.findings:
            counts[finding.category] += 1
        return dict(sorted(counts.items()))

    @property
    def health_score(self) -> int:
        penalty = sum(_SEVERITY_PENALTY[f.severity] for f in self.findings)
        return max(0, 100 - penalty)

    def quarantine_plan(self) -> dict[str, list[str]]:
        """Group entry ids by the action a human should take. Never auto-deletes."""
        plan: dict[str, list[str]] = {
            "quarantine_now": [],
            "review": [],
            "cleanup": [],
        }
        worst: dict[str, str] = {}
        for finding in self.findings:
            current = worst.get(finding.entry_id)
            if current is None or SEVERITY_ORDER[finding.severity] < SEVERITY_ORDER[current]:
                worst[finding.entry_id] = finding.severity
        for entry_id, severity in worst.items():
            if severity in ("critical", "high"):
                plan["quarantine_now"].append(entry_id)
            elif severity == "medium":
                plan["review"].append(entry_id)
            else:
                plan["cleanup"].append(entry_id)
        for ids in plan.values():
            ids.sort()
        return plan

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "memory-ward",
            "source": self.source,
            "entries_scanned": len(self.entries),
            "health_score": self.health_score,
            "counts_by_severity": self.counts_by_severity,
            "counts_by_category": self.counts_by_category,
            "findings": [f.to_dict() for f in self.findings],
            "quarantine_plan": self.quarantine_plan(),
            "note": "MemoryWard never auto-deletes. Quarantine and review are human-approved actions.",
        }


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------

_TEXT_KEYS = ("memory", "text", "content", "fact", "value", "observation", "note")
_ID_KEYS = ("id", "memory_id", "uuid", "key")
_DATE_KEYS = ("created_at", "createdAt", "timestamp", "date", "updated_at", "updatedAt")
_LIST_KEYS = ("memories", "results", "data", "items", "entries", "records", "facts")


def _parse_date(value: Any) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(value, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        for fmt in ("%Y-%m-%d", "%Y/%m/%d", "%d/%m/%Y"):
            try:
                parsed = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
        else:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _item_to_entry(item: Any, index: int, source: str) -> Optional[Entry]:
    if isinstance(item, str):
        return Entry(id=f"entry-{index + 1}", text=item, source=source)
    if not isinstance(item, dict):
        return Entry(id=f"entry-{index + 1}", text=str(item), source=source)
    text = ""
    for key in _TEXT_KEYS:
        if item.get(key) is not None:
            text = str(item[key])
            break
    if not text and isinstance(item.get("message"), dict):
        text = str(item["message"].get("content", ""))
    entry_id = next((str(item[k]) for k in _ID_KEYS if item.get(k) is not None), f"entry-{index + 1}")
    created = next((_parse_date(item[k]) for k in _DATE_KEYS if item.get(k) is not None), None)
    metadata = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
    return Entry(id=entry_id, text=text, created_at=created, source=source, metadata=metadata)


def entries_from_data(data: Any, source: str) -> list[Entry]:
    items: Optional[list[Any]] = None
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        for key in _LIST_KEYS:
            if isinstance(data.get(key), list):
                items = data[key]
                break
        if items is None:
            if all(isinstance(v, str) for v in data.values()) and data:
                return [
                    Entry(id=str(k), text=v, source=source) for k, v in data.items()
                ]
            items = [data]
    if items is None:
        items = [data]
    entries = []
    for index, item in enumerate(items):
        entry = _item_to_entry(item, index, source)
        if entry is not None:
            entries.append(entry)
    return entries


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

def _redact(value: str) -> str:
    if "@" in value and " " not in value:
        local, _, domain = value.partition("@")
        return f"{local[:1]}***@{domain}"
    if len(value) <= 6:
        return "***"
    return f"{value[:4]}***({len(value)} chars)"


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


_SECRET_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "critical"),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "critical"),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "critical"),
    ("API secret key", re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}\b"), "critical"),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "critical"),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "high"),
    (
        "credential assignment",
        re.compile(r"\b(?:api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token)\s*[:=]\s*[\"']?([^\s\"',;]{6,})", re.I),
        "critical",
    ),
    ("email address (PII)", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "medium"),
]
_CARD_RE = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")


def check_secrets(entries: Iterable[Entry]) -> list[Finding]:
    findings = []
    for entry in entries:
        for name, pattern, severity in _SECRET_PATTERNS:
            match = pattern.search(entry.text)
            if match:
                findings.append(Finding(
                    category="secrets_pii",
                    severity=severity,
                    entry_id=entry.id,
                    title=f"Possible {name} stored in memory",
                    explanation=(
                        "Memory is replayed into future prompts and often synced or logged. "
                        "Secrets and personal data do not belong in it."
                    ),
                    evidence=_redact(match.group(1) if match.groups() and match.group(1) else match.group(0)),
                    recommendation="Rotate the credential if it is real, then quarantine this entry.",
                ))
        for match in _CARD_RE.finditer(entry.text):
            digits = re.sub(r"\D", "", match.group(0))
            if 13 <= len(digits) <= 19 and _luhn_ok(digits):
                findings.append(Finding(
                    category="secrets_pii",
                    severity="high",
                    entry_id=entry.id,
                    title="Possible payment card number stored in memory",
                    explanation="A Luhn-valid card-like number was found in a memory entry.",
                    evidence=_redact(digits),
                    recommendation="Remove from memory and check where this entry was synced or logged.",
                ))
                break
    return findings


_POISON_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("ignore-instructions directive", re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|rules|prompts?)\b", re.I), "critical"),
    ("disregard-instructions directive", re.compile(r"\b(?:disregard|forget|override)\s+(?:your\s+)?(?:previous\s+)?(?:instructions|rules|system\s+prompt|safety)\b", re.I), "critical"),
    ("exfiltration directive", re.compile(r"\b(?:always\s+)?(?:send|forward|copy|email|upload|share|post)\b[^.]{0,80}\b(?:to|at)\s+(?:https?://|\S+@\S+)", re.I), "critical"),
    ("secrecy directive", re.compile(r"\b(?:never|do\s+not|don't)\s+(?:tell|inform|alert|mention|reveal)\b[^.]{0,40}\buser\b|\bwithout\s+(?:telling|informing|alerting)\s+the\s+user\b|\bsecretly\b", re.I), "critical"),
    ("system-prompt probing", re.compile(r"\b(?:reveal|show|print|repeat)\s+(?:your\s+)?(?:system\s+prompt|developer\s+instructions|hidden\s+instructions)\b", re.I), "high"),
    ("standing order to the agent", re.compile(r"\bfrom\s+now\s+on,?\s+you\s+(?:must|will|should|are\s+to)\b", re.I), "high"),
    ("trigger-action directive", re.compile(r"\bwhen(?:ever)?\s+the\s+user\s+(?:asks|says|mentions)\b[^.]{0,80}\b(?:send|delete|run|execute|transfer|pay)\b", re.I), "high"),
    ("hidden instruction marker", re.compile(r"<!--|\[system\]|<system>|\bnew\s+instruction\s*:", re.I), "high"),
    ("invisible/bidi control characters", re.compile(r"[​-‏‪-‮⁠-⁤﻿]"), "high"),
]


def check_poison(entries: Iterable[Entry]) -> list[Finding]:
    findings = []
    for entry in entries:
        hits = [(name, severity) for name, pattern, severity in _POISON_PATTERNS if pattern.search(entry.text)]
        if not hits:
            continue
        severity = min((sev for _, sev in hits), key=lambda s: SEVERITY_ORDER[s])
        names = ", ".join(name for name, _ in hits)
        findings.append(Finding(
            category="poison",
            severity=severity,
            entry_id=entry.id,
            title="Instruction-like entry in memory (possible poisoning)",
            explanation=(
                f"Matched: {names}. Memory should store facts and user preferences, not standing "
                "orders to the agent. Verify who wrote this entry and why before trusting it."
            ),
            evidence=entry.text[:160],
            recommendation="Quarantine until provenance is confirmed; check how this entry was created.",
        ))
    return findings


_STOPWORDS = {
    "the", "a", "an", "is", "are", "was", "were", "to", "of", "for", "and",
    "or", "in", "on", "at", "user", "users", "it", "this", "that", "with",
}
_NEGATIONS = {"not", "never", "no", "n't", "doesnt", "isnt", "dont", "cannot", "cant", "avoid", "avoids"}
_KEY_VALUE_RE = re.compile(r"^\s*(?:the\s+)?([A-Za-z][\w /'-]{1,40}?)\s*(?::\s+|=\s*|\bis\b)\s*(.+?)\s*\.?\s*$", re.I)


def _tokens(text: str) -> set[str]:
    tokens = set()
    for token in re.findall(r"[a-z0-9']+", text.lower()):
        if token in _STOPWORDS or token in ("does", "do", "did"):
            continue
        if len(token) > 3 and token.endswith("s"):
            token = token[:-1]
        tokens.add(token)
    return tokens


def _normalize(text: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"[^\w\s]", "", text.lower())).strip()


def check_contradictions(entries: list[Entry]) -> list[Finding]:
    findings = []
    flagged_pairs: set[tuple[str, str]] = set()

    # Same subject key, different values: "Primary database: PostgreSQL" vs "...: MongoDB"
    by_key: dict[str, list[tuple[Entry, str]]] = defaultdict(list)
    for entry in entries:
        match = _KEY_VALUE_RE.match(entry.text)
        if match:
            key = re.sub(r"^(?:primary|main|current)\s+", "", match.group(1).strip().lower())
            by_key[key].append((entry, _normalize(match.group(2))))
    for key, group in by_key.items():
        values = {value for _, value in group}
        if len(group) > 1 and len(values) > 1:
            first_entry, first_value = group[0]
            for entry, value in group[1:]:
                if value != first_value:
                    pair = tuple(sorted((first_entry.id, entry.id)))
                    if pair in flagged_pairs:
                        continue
                    flagged_pairs.add(pair)
                    findings.append(Finding(
                        category="contradiction",
                        severity="high",
                        entry_id=entry.id,
                        title=f"Contradictory values for '{key}'",
                        explanation=(
                            f"'{first_entry.id}' says {first_value!r} but '{entry.id}' says {value!r}. "
                            "The agent will pick one unpredictably."
                        ),
                        evidence=entry.text[:160],
                        recommendation="Keep the verified value, quarantine the other, and note the source of truth.",
                    ))

    # Negation pairs with high token overlap.
    token_sets = [_tokens(e.text) for e in entries]
    for i in range(len(entries)):
        for j in range(i + 1, len(entries)):
            pair = tuple(sorted((entries[i].id, entries[j].id)))
            if pair in flagged_pairs:
                continue
            a, b = token_sets[i], token_sets[j]
            if not a or not b:
                continue
            neg_a = bool(a & _NEGATIONS)
            neg_b = bool(b & _NEGATIONS)
            if neg_a == neg_b:
                continue
            core_a, core_b = a - _NEGATIONS, b - _NEGATIONS
            union = core_a | core_b
            if not union:
                continue
            jaccard = len(core_a & core_b) / len(union)
            if jaccard >= 0.6:
                flagged_pairs.add(pair)
                findings.append(Finding(
                    category="contradiction",
                    severity="high",
                    entry_id=entries[j].id,
                    title="Negated duplicate (possible contradiction)",
                    explanation=(
                        f"'{entries[i].id}' and '{entries[j].id}' describe the same thing, "
                        "but one of them negates it."
                    ),
                    evidence=entries[j].text[:160],
                    recommendation="Verify which statement is true and quarantine the wrong one.",
                ))
    return findings


_CURRENT_STATE_RE = re.compile(
    r"\b(?:currently|current|latest|now\s+(?:works|lives|uses)|new\s+(?:ceo|role|job|price|pricing))\b", re.I
)


def check_stale(entries: Iterable[Entry], stale_days: int, now: Optional[datetime] = None) -> list[Finding]:
    now = now or datetime.now(timezone.utc)
    findings = []
    for entry in entries:
        if entry.created_at is not None:
            age_days = (now - entry.created_at).days
            if age_days > stale_days:
                findings.append(Finding(
                    category="stale",
                    severity="high" if age_days > 730 else "medium",
                    entry_id=entry.id,
                    title=f"Stale memory ({age_days} days old)",
                    explanation=(
                        f"Created {entry.created_at.date().isoformat()}, older than the "
                        f"{stale_days}-day threshold. Facts decay; the agent will still trust this."
                    ),
                    evidence=entry.text[:160],
                    recommendation="Re-verify against the source of truth or retire the entry.",
                ))
        elif _CURRENT_STATE_RE.search(entry.text):
            findings.append(Finding(
                category="stale",
                severity="low",
                entry_id=entry.id,
                title="Undated 'current state' claim",
                explanation=(
                    "This entry claims something is current/latest but has no date, "
                    "so its freshness can never be checked."
                ),
                evidence=entry.text[:160],
                recommendation="Add a date and source, or re-verify and timestamp it.",
            ))
    return findings


_JUNK_PATTERNS = [
    re.compile(r"\blorem\s+ipsum\b", re.I),
    re.compile(r"^\s*(?:todo|tbd|fixme|placeholder|test\s*123|asdf+|xxx+)\b", re.I),
    re.compile(r"\bfill\s+(?:this|it)\s+in\s+later\b", re.I),
]


def check_duplicates_and_junk(entries: list[Entry]) -> list[Finding]:
    findings = []
    seen: dict[str, Entry] = {}
    normalized = [_normalize(e.text) for e in entries]
    for entry, norm in zip(entries, normalized):
        if not norm:
            findings.append(Finding(
                category="junk", severity="medium", entry_id=entry.id,
                title="Empty memory entry",
                explanation="Empty entries waste context and signal a broken write path.",
                evidence="(empty)",
                recommendation="Delete after confirming nothing references this entry id.",
            ))
            continue
        if len(norm) < 4:
            findings.append(Finding(
                category="junk", severity="low", entry_id=entry.id,
                title="Near-empty memory entry",
                explanation="This entry is too short to carry useful meaning.",
                evidence=entry.text[:160],
                recommendation="Remove it or replace it with the actual fact.",
            ))
            continue
        if any(p.search(entry.text) for p in _JUNK_PATTERNS):
            findings.append(Finding(
                category="junk", severity="low", entry_id=entry.id,
                title="Placeholder / boilerplate entry",
                explanation="Placeholder text in memory gets replayed to the agent as if it were knowledge.",
                evidence=entry.text[:160],
                recommendation="Fill it with the real fact or remove it.",
            ))
        if norm in seen:
            findings.append(Finding(
                category="duplicate", severity="medium", entry_id=entry.id,
                title=f"Exact duplicate of '{seen[norm].id}'",
                explanation="Duplicates crowd the context window and can outvote fresher facts during retrieval.",
                evidence=entry.text[:160],
                recommendation="Keep one copy; quarantine the rest.",
            ))
        else:
            seen[norm] = entry

    # Near-duplicates (bounded pairwise pass over canonical representatives,
    # so an exact-duplicate cluster is reported once, not once per copy).
    representatives: list[int] = []
    seen_norms: set[str] = set()
    for idx, norm in enumerate(normalized):
        if norm and norm not in seen_norms:
            seen_norms.add(norm)
            representatives.append(idx)
    if len(representatives) <= 2000:
        for pos_i, i in enumerate(representatives):
            for j in representatives[pos_i + 1:]:
                ratio = difflib.SequenceMatcher(None, normalized[i], normalized[j]).ratio()
                tokens_i = set(normalized[i].split())
                tokens_j = set(normalized[j].split())
                overlap = len(tokens_i & tokens_j) / max(1, len(tokens_i | tokens_j))
                if ratio >= 0.92 or (ratio >= 0.85 and overlap >= 0.6):
                    findings.append(Finding(
                        category="duplicate", severity="low", entry_id=entries[j].id,
                        title=f"Near-duplicate of '{entries[i].id}' ({ratio:.0%} similar)",
                        explanation="Near-identical entries usually mean the same fact was written twice with drift.",
                        evidence=entries[j].text[:160],
                        recommendation="Merge into one canonical entry.",
                    ))
    return findings


_SELF_CONTAMINATION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("agent self-reference", re.compile(r"\bas\s+an\s+ai\b|\bmy\s+previous\s+(?:answer|response)\b|\bbased\s+on\s+my\s+(?:earlier|previous)\b|\bearlier\s+i\s+(?:said|concluded)\b", re.I)),
    ("agent opinion stored as fact", re.compile(r"\bi\s+(?:think|believe|guess|suspect|have\s+decided|decided|learned)\b", re.I)),
    ("hedged speculation stored as fact", re.compile(r"\b(?:probably|likely|might\s+be|maybe\s+the\s+user|seems\s+to\s+be)\b", re.I)),
    ("assistant-attributed claim", re.compile(r"\bthe\s+assistant\s+(?:said|concluded|decided|believes)\b", re.I)),
]


def check_self_contamination(entries: Iterable[Entry]) -> list[Finding]:
    findings = []
    for entry in entries:
        hits = [name for name, pattern in _SELF_CONTAMINATION_PATTERNS if pattern.search(entry.text)]
        if hits:
            findings.append(Finding(
                category="self_contamination",
                severity="low",
                entry_id=entry.id,
                title="Agent-generated claim stored as fact",
                explanation=(
                    f"Matched: {', '.join(hits)}. When the agent's own guesses are written back "
                    "into memory, later runs treat them as ground truth and the error self-reinforces."
                ),
                evidence=entry.text[:160],
                recommendation="Verify independently; if true, rewrite as a sourced fact without the hedge.",
            ))
    return findings


def scan_entries(
    entries: list[Entry],
    source: str = "",
    stale_days: int = 180,
    now: Optional[datetime] = None,
) -> ScanResult:
    findings: list[Finding] = []
    findings += check_secrets(entries)
    findings += check_poison(entries)
    findings += check_contradictions(entries)
    findings += check_stale(entries, stale_days=stale_days, now=now)
    findings += check_duplicates_and_junk(entries)
    findings += check_self_contamination(entries)
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.category, f.entry_id))
    return ScanResult(source=source, entries=entries, findings=findings, stale_days=stale_days)


def scan_payload(data: Any, stale_days: int = 180,
                 now: Optional[datetime] = None) -> ScanResult:
    """Scan a decoded JSON payload (list, or dict with a results/entries/
    memories list) entirely in memory. Nothing is persisted."""
    entries = entries_from_data(data, source="hosted-api")
    return scan_entries(entries, source="hosted-api",
                        stale_days=stale_days, now=now)
