"""Shared fixtures for the gate test suite.

The launch promo (200 free scans per new key until 31 Dec 2026) is ON in
production, but the historical tests were written against the standing
20-free-scans baseline. This autouse fixture turns the promo OFF for every
test unless the test itself re-enables it (see the promo tests in
test_billing.py, which monkeypatch PROMO_END / PROMO_FREE_SCANS).
"""
from datetime import date

import pytest

from gate import billing


@pytest.fixture(autouse=True)
def _promo_off(monkeypatch):
    monkeypatch.setattr(billing, "PROMO_END", date(2020, 1, 1))
    yield


def drain_free_pool(key: str) -> None:
    """Spend a key's whole free pool on dummy scans (5c each).

    Since the launch promo, free scans are spent first on tools and
    pipelines too, so a fresh key no longer 402s on tools. Tests that
    assert the OLD paid-only metering (402 on an unfunded key, exact
    paid-balance deduction) call this first to restore that baseline.
    """
    row = billing.verify_key(key)
    for _ in range(row["free_scans_total"]):
        billing.charge(row["id"], endpoint="scan")

