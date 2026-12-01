"""FIDO metadata service blobs: freshness, entry status and attestation.

A relying party downloads the metadata blob, checks that it is not stale, walks
every entry, recomputes the metadata statement hash, checks the attestation
certificate chain length and folds the status reports into one effective status.
Only entries whose effective status is accepted and whose authenticator is on
the local allowlist are surfaced. Batches are committed once, and a blob with a
newer next_update must not reuse the cached result of an older one.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping

MAX_ENTRIES = 32
MAX_CHAIN = 4


def _fail(reason):
    return {"ok": False, "reason": reason, "entries": [], "digest": None, "cached": False}


def statement_hash(statement):
    """Hash one metadata statement in its canonical form."""
    if not isinstance(statement, Mapping):
        raise ValueError("statement must be a mapping")
    canonical = json.dumps(
        dict(statement), sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def parse_blob(value):
    """Parse one metadata blob into its entries."""
    if not isinstance(value, Mapping):
        raise ValueError("blob must be a mapping")
    header = value.get("legal_header")
    if not isinstance(header, str) or not header:
        raise ValueError("blob needs a legal header")
    number = value.get("no")
    if isinstance(number, bool) or not isinstance(number, int) or number < 0:
        raise ValueError("blob serial must be a non-negative integer")
    next_update = value.get("next_update")
    if not isinstance(next_update, str) or not next_update:
        raise ValueError("blob needs a next update date")
    entries = value.get("entries")
    if not isinstance(entries, (list, tuple)):
        raise ValueError("blob needs at least one entry")
    if len(entries) < 1:
        raise ValueError("blob needs at least one entry")
    out = []
    for entry in entries:
        if not isinstance(entry, Mapping):
            raise ValueError("every entry must be a mapping")
        aaguid = entry.get("aaguid")
        if not isinstance(aaguid, str) or not aaguid:
            raise ValueError("every entry needs an aaguid")
        out.append(dict(entry))
    return {
        "legal_header": header,
        "no": number,
        "next_update": next_update,
        "entries": out,
    }


def check_blob(blob, policy):
    """Check freshness and shape limits of one parsed blob."""
    if not isinstance(blob, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("blob and policy must be mappings")
    if not blob.get("legal_header"):
        return {"ok": False, "reason": "legal"}
    today = policy.get("today")
    if not isinstance(today, str) or not today:
        raise ValueError("policy needs a today date")
    if blob.get("next_update") <= today:
        return {"ok": False, "reason": "stale"}
    limit = policy.get("max_entries", MAX_ENTRIES)
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("max_entries must be a positive integer")
    if len(blob.get("entries", ())) > limit:
        return {"ok": False, "reason": "size"}
    return {"ok": True, "reason": None}


def status_of(entry, policy):
    """Fold the status reports of one entry into its effective status."""
    if not isinstance(entry, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("entry and policy must be mappings")
    reports = entry.get("status_reports")
    if not isinstance(reports, (list, tuple)) or not reports:
        return {"ok": False, "reason": "status", "status": None}
    allowed = policy.get("statuses", ("FIDO_CERTIFIED", "FIDO_CERTIFIED_L1"))
    if not isinstance(allowed, (list, tuple)):
        raise ValueError("policy statuses must be a sequence")
    latest = None
    for report in reports:
        if not isinstance(report, Mapping):
            raise ValueError("status report must be a mapping")
        status = report.get("status")
        date = report.get("effective_date")
        if not isinstance(status, str) or not isinstance(date, str):
            raise ValueError("status reports need a status and a date")
        if latest is None or date > latest[1]:
            latest = (status, date)
    if not latest[0] or latest[0] not in allowed:
        return {"ok": False, "reason": "status", "status": latest[0]}
    return {"ok": True, "reason": None, "status": latest[0]}


def verify_entry(entry, policy):
    """Recompute the statement hash and check the certificate chain."""
    if not isinstance(entry, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("entry and policy must be mappings")
    statement = entry.get("statement")
    if not isinstance(statement, Mapping):
        return {"ok": False, "reason": "statement"}
    expected = statement_hash(statement)
    given = entry.get("statement_hash")
    if not isinstance(given, str) or not hmac_compare(given, expected):
        return {"ok": False, "reason": "hash"}
    chain = entry.get("chain")
    if not isinstance(chain, (list, tuple)) or not chain:
        return {"ok": False, "reason": "chain"}
    maximum = policy.get("max_chain", MAX_CHAIN)
    if isinstance(maximum, bool) or not isinstance(maximum, int) or maximum < 1:
        raise ValueError("max_chain must be a positive integer")
    if len(chain) > maximum:
        return {"ok": False, "reason": "chain"}
    return {"ok": True, "reason": None, "hash": expected}


def hmac_compare(left, right):
    """Compare two digests without leaking their common prefix."""
    if not isinstance(left, str) or not isinstance(right, str):
        raise ValueError("digests must be strings")
    if len(left) != len(right):
        return False
    result = 0
    for one, two in zip(left, right):
        result |= ord(one) ^ ord(two)
    return result == 0


def filter_entries(blob, policy, state):
    """Return the accepted authenticators of one blob."""
    if not isinstance(blob, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("blob and policy must be mappings")
    if not isinstance(state, Mapping):
        raise ValueError("state must be a mapping")
    cache = state.setdefault("blobs", {})
    stats = state.setdefault("stats", {"batches": 0, "entries": 0, "refused": 0})
    if not isinstance(cache, dict) or not isinstance(stats, dict):
        raise ValueError("session tables are malformed")
    try:
        parsed = parse_blob(blob)
    except ValueError:
        stats["refused"] += 1
        return _fail("blob")
    verdict = check_blob(parsed, policy)
    if not verdict["ok"]:
        stats["refused"] += 1
        return _fail(verdict["reason"])
    key = "%s|%s" % (parsed["no"], parsed["next_update"])
    if key in cache:
        result = dict(cache[key])
        result["cached"] = True
        return result
    accepted = policy.get("aaguids", ())
    if not isinstance(accepted, (list, tuple)):
        raise ValueError("policy aaguids must be a sequence")
    chosen = []
    for entry in parsed["entries"]:
        checked = verify_entry(entry, policy)
        if not checked["ok"]:
            stats["refused"] += 1
            return _fail(checked["reason"])
        folded = status_of(entry, policy)
        if not folded["ok"]:
            stats["refused"] += 1
            return _fail(folded["reason"])
        if entry["aaguid"] not in accepted:
            continue
        if folded["status"] not in policy.get("accept", ("FIDO_CERTIFIED",)):
            continue
        chosen.append({"aaguid": entry["aaguid"], "status": folded["status"]})
    digest = digest_batch(
        {"no": parsed["no"], "next_update": parsed["next_update"],
         "aaguids": sorted(item["aaguid"] for item in chosen)}
    )
    stats["batches"] += 1
    stats["entries"] += len(chosen)
    result = {"ok": True, "reason": None, "entries": chosen, "digest": digest, "cached": False}
    cache[key] = dict(result)
    return result


def digest_batch(record):
    """Fold one batch result into a stable digest."""
    if not isinstance(record, Mapping):
        raise ValueError("record must be a mapping")
    canonical = json.dumps(
        dict(record), sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]