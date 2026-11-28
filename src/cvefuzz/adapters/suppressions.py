"""Explicit, exact-fingerprint static suppressions with retained evidence."""

from dataclasses import asdict
import json
import re


def load_suppressions(path):
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, list):
        raise ValueError("Suppressions must be a JSON array")
    records = {}
    for entry in data:
        if not isinstance(entry, dict) or set(entry) != {"fingerprint", "reason"}:
            raise ValueError("Each suppression requires exactly fingerprint and reason")
        fingerprint, reason = entry["fingerprint"], entry["reason"]
        if not isinstance(fingerprint, str) or not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
            raise ValueError("Suppression fingerprint must be a lowercase SHA-256 hex string")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("Suppression reason must be nonempty text")
        if fingerprint in records:
            raise ValueError("Duplicate suppression fingerprint")
        records[fingerprint] = reason.strip()
    return records


def apply_suppressions(findings, records):
    active, suppressed, matched = [], [], set()
    for finding in findings:
        if finding.fingerprint in records:
            suppressed.append({"finding": asdict(finding), "reason": records[finding.fingerprint]})
            matched.add(finding.fingerprint)
        else:
            active.append(finding)
    return active, suppressed, sorted(set(records) - matched)
