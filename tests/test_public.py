"""Public smoke tests for FIDO metadata blobs."""

from __future__ import annotations

import hashlib
import json

import pytest

from fidomds import (
    check_blob,
    digest_batch,
    filter_entries,
    parse_blob,
    statement_hash,
    status_of,
    verify_entry,
)


def make_statement(aaguid="a1"):
    return {"description": "key " + aaguid, "attestation_types": ["basic"]}


def make_entry(aaguid="a1", reports=None, chain=None, digest=None):
    statement = make_statement(aaguid)
    return {
        "aaguid": aaguid,
        "statement": statement,
        "statement_hash": statement_hash(statement) if digest is None else digest,
        "chain": ["c1"] if chain is None else chain,
        "status_reports": reports
        or [{"status": "FIDO_CERTIFIED", "effective_date": "2026-01-01"}],
    }


def make_blob(entries=None, number=7, next_update="2027-01-01"):
    return {
        "legal_header": "legal",
        "no": number,
        "next_update": next_update,
        "entries": [make_entry()] if entries is None else entries,
    }


def policy(**overrides):
    value = {
        "today": "2026-12-01",
        "max_entries": 4,
        "aaguids": ["a1", "a2"],
        "accept": ["FIDO_CERTIFIED"],
        "statuses": ["FIDO_CERTIFIED", "FIDO_CERTIFIED_L1"],
        "max_chain": 2,
    }
    value.update(overrides)
    return value


def test_blob_needs_entries():
    assert parse_blob(make_blob())["no"] == 7
    with pytest.raises(ValueError):
        parse_blob(make_blob(entries=[]))
    with pytest.raises(ValueError):
        parse_blob(make_blob(next_update=""))


def test_freshness_boundary():
    assert check_blob(parse_blob(make_blob()), policy())["ok"] is True
    edge = parse_blob(make_blob(next_update="2026-12-01"))
    assert check_blob(edge, policy())["reason"] == "stale"


def test_entry_limit_boundary():
    four = [make_entry("a%d" % index) for index in range(4)]
    assert check_blob(parse_blob(make_blob(entries=four)), policy())["ok"] is True
    five = four + [make_entry("a5")]
    assert check_blob(parse_blob(make_blob(entries=five)), policy())["reason"] == "size"


def test_latest_status_report_wins():
    entry = make_entry(
        reports=[
            {"status": "FIDO_CERTIFIED", "effective_date": "2026-01-01"},
            {"status": "REVOKED", "effective_date": "2026-06-01"},
        ]
    )
    assert status_of(entry, policy())["reason"] == "status"
    entry["status_reports"].append(
        {"status": "FIDO_CERTIFIED", "effective_date": "2026-09-01"}
    )
    assert status_of(entry, policy())["status"] == "FIDO_CERTIFIED"


def test_filter_commits_accepted_entries():
    state = {}
    blob = make_blob(
        entries=[make_entry("a1"), make_entry("a2", reports=[
            {"status": "FIDO_CERTIFIED_L1", "effective_date": "2026-02-01"}
        ])]
    )
    result = filter_entries(blob, policy(), state)
    assert result["ok"] is True
    assert [item["aaguid"] for item in result["entries"]] == ["a1"]
    assert state["stats"] == {"batches": 1, "entries": 1, "refused": 0}
    manual = hashlib.sha256(
        json.dumps(
            {"no": 7, "next_update": "2027-01-01", "aaguids": ["a1"]},
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    ).hexdigest()[:32]
    assert result["digest"] == manual
    assert verify_entry(make_entry("a1"), policy())["ok"] is True
    assert digest_batch({"no": 7}) == digest_batch({"no": 7})