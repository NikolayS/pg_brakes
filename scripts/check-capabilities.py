#!/usr/bin/env python3
"""Validate the capability registry, generate its Markdown view, and catch claim drift."""

from __future__ import annotations

import argparse
import difflib
import json
import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
REGISTRY = ROOT / "capabilities.json"
GENERATED = ROOT / "docs" / "capabilities.md"
ALLOWED_MATURITY = {
    "implemented",
    "experimental",
    "development-only",
    "parsed-but-inert",
    "deferred",
}
ID_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")


def fail(message: str) -> None:
    raise ValueError(message)


def reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict:
    """Build a JSON object while refusing silent last-key-wins drift."""
    result = {}
    for key, value in pairs:
        if key in result:
            fail(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def require_string(record: dict, key: str, where: str) -> str:
    value = record.get(key)
    if not isinstance(value, str) or not value.strip():
        fail(f"{where}.{key} must be a non-empty string")
    return value


def validate(data: dict) -> None:
    if data.get("schema_version") != 1:
        fail("schema_version must be 1")
    require_string(data, "updated", "registry")
    decision = require_string(data, "decision", "registry")
    if not (ROOT / decision).is_file():
        fail(f"decision path does not exist: {decision}")
    require_string(data, "public_write_guarantee", "registry")

    definitions = data.get("maturity_definitions")
    if not isinstance(definitions, dict) or set(definitions) != ALLOWED_MATURITY:
        fail("maturity_definitions must define exactly the supported maturity values")
    if any(not isinstance(value, str) or not value.strip() for value in definitions.values()):
        fail("every maturity definition must be a non-empty string")

    postures = data.get("postures")
    if not isinstance(postures, list) or not postures:
        fail("postures must be a non-empty list")
    posture_ids: set[str] = set()
    for index, posture in enumerate(postures):
        where = f"postures[{index}]"
        posture_id = require_string(posture, "id", where)
        if not ID_RE.fullmatch(posture_id) or posture_id in posture_ids:
            fail(f"{where}.id is invalid or duplicated: {posture_id}")
        posture_ids.add(posture_id)
        require_string(posture, "name", where)
        maturity = require_string(posture, "maturity", where)
        if maturity not in ALLOWED_MATURITY:
            fail(f"{where}.maturity is unknown: {maturity}")
        require_string(posture, "summary", where)
        require_string(posture, "eligibility", where)

    capabilities = data.get("capabilities")
    if not isinstance(capabilities, list) or not capabilities:
        fail("capabilities must be a non-empty list")
    capability_ids: set[str] = set()
    for index, capability in enumerate(capabilities):
        where = f"capabilities[{index}]"
        capability_id = require_string(capability, "id", where)
        if not ID_RE.fullmatch(capability_id) or capability_id in capability_ids:
            fail(f"{where}.id is invalid or duplicated: {capability_id}")
        capability_ids.add(capability_id)
        require_string(capability, "name", where)
        maturity = require_string(capability, "maturity", where)
        if maturity not in ALLOWED_MATURITY:
            fail(f"{where}.maturity is unknown: {maturity}")
        require_string(capability, "summary", where)

        used_postures = capability.get("postures")
        if not isinstance(used_postures, list) or not used_postures:
            fail(f"{where}.postures must be a non-empty list")
        if len(used_postures) != len(set(used_postures)):
            fail(f"{where}.postures contains duplicates")
        unknown_postures = set(used_postures) - posture_ids
        if unknown_postures:
            fail(f"{where}.postures contains unknown values: {sorted(unknown_postures)}")

        limitations = capability.get("limitations")
        if not isinstance(limitations, list) or not limitations:
            fail(f"{where}.limitations must be a non-empty list")
        if any(not isinstance(item, str) or not item.strip() for item in limitations):
            fail(f"{where}.limitations must contain non-empty strings")
        evidence = capability.get("evidence")
        if not isinstance(evidence, list) or not evidence:
            fail(f"{where}.evidence must be a non-empty list")
        for path_text in evidence:
            if not isinstance(path_text, str) or Path(path_text).is_absolute() or ".." in Path(path_text).parts:
                fail(f"{where}.evidence contains an unsafe path: {path_text!r}")
            if not (ROOT / path_text).exists():
                fail(f"{where}.evidence path does not exist: {path_text}")

    audit = data.get("audit_coverage")
    if not isinstance(audit, dict):
        fail("audit_coverage must be an object")
    for key in ("authoritative_chain", "process_log_only"):
        values = audit.get(key)
        if not isinstance(values, list) or not values:
            fail(f"audit_coverage.{key} must be a non-empty list")

    claims = data.get("claim_policy")
    if not isinstance(claims, dict):
        fail("claim_policy must be an object")
    for key in ("active_docs", "historical_docs", "published_historical_docs"):
        values = claims.get(key)
        if not isinstance(values, list) or not values:
            fail(f"claim_policy.{key} must be a non-empty list")
        for path_text in values:
            if not (ROOT / path_text).is_file():
                fail(f"claim_policy.{key} path does not exist: {path_text}")
    active_docs = set(claims["active_docs"])
    historical_docs = set(claims["historical_docs"])
    if active_docs & historical_docs:
        fail("claim_policy active_docs and historical_docs must be disjoint")
    if not set(claims["published_historical_docs"]).issubset(historical_docs):
        fail("published_historical_docs must be a subset of historical_docs")
    required = claims.get("required_active_phrases")
    if not isinstance(required, dict) or not required:
        fail("claim_policy.required_active_phrases must be a non-empty object")
    for path_text, required_phrases in required.items():
        if path_text not in active_docs:
            fail(f"required_active_phrases path is not an active document: {path_text}")
        if not isinstance(required_phrases, list) or not required_phrases:
            fail(f"required_active_phrases[{path_text!r}] must be a non-empty list")
        if any(not isinstance(phrase, str) or not phrase.strip() for phrase in required_phrases):
            fail(f"required_active_phrases[{path_text!r}] contains an empty phrase")
    phrases = claims.get("forbidden_active_phrases")
    if not isinstance(phrases, list) or not phrases:
        fail("claim_policy.forbidden_active_phrases must be a non-empty list")
    if any(not isinstance(phrase, str) or not phrase.strip() for phrase in phrases):
        fail("forbidden_active_phrases must contain non-empty strings")


def cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render(data: dict) -> str:
    lines = [
        "<!-- Generated by scripts/check-capabilities.py from capabilities.json. Do not edit. -->",
        "# Capability status",
        "",
        f"Current as of **{data['updated']}**. The machine-readable source is "
        "[`capabilities.json`](../capabilities.json); the governing decision is "
        f"[`ADR-0001`](../{data['decision']}).",
        "",
        f"Public write guarantee: **{data['public_write_guarantee']}**",
        "",
        "Maturity describes the current tree, not deployment eligibility. An implemented capability",
        "is production-eligible only when every prerequisite for its runtime posture is proven.",
        "",
        "## Runtime postures",
        "",
        "| Posture | Maturity | Scope and eligibility |",
        "|---|---|---|",
    ]
    for posture in data["postures"]:
        scope = f"{posture['summary']} {posture['eligibility']}"
        lines.append(
            f"| {cell(posture['name'])} | `{posture['maturity']}` | {cell(scope)} |"
        )

    lines.extend(
        [
            "",
            "## Capabilities",
            "",
            "| Capability | Maturity | Postures | Current scope |",
            "|---|---|---|---|",
        ]
    )
    posture_names = {posture["id"]: posture["name"] for posture in data["postures"]}
    for capability in data["capabilities"]:
        postures = ", ".join(posture_names[item] for item in capability["postures"])
        limitations = " ".join(f"Limitation: {item}" for item in capability["limitations"])
        scope = f"{capability['summary']} {limitations}"
        lines.append(
            f"| {cell(capability['name'])} | `{capability['maturity']}` | "
            f"{cell(postures)} | {cell(scope)} |"
        )

    lines.extend(["", "## Evidence", ""])
    for capability in data["capabilities"]:
        links = ", ".join(
            f"[`{path}`](../{path})" for path in capability["evidence"]
        )
        lines.append(f"- **{capability['name']}:** {links}")

    lines.extend(["", "## Audit coverage", "", "Authoritative `_meta` chain:", ""])
    lines.extend(f"- {item}" for item in data["audit_coverage"]["authoritative_chain"])
    lines.extend(["", "Cooperative process log only:", ""])
    lines.extend(f"- {item}" for item in data["audit_coverage"]["process_log_only"])
    lines.extend(
        [
            "",
            "The local file/HMAC anchor is a Development Anchor. No production",
            "retention-enforced anchor Adapter exists in v0.1.",
            "",
            "## Maturity vocabulary",
            "",
        ]
    )
    lines.extend(
        f"- **`{name}`:** {description}"
        for name, description in data["maturity_definitions"].items()
    )
    return "\n".join(lines) + "\n"


def check_claims(data: dict) -> list[str]:
    errors: list[str] = []
    policy = data["claim_policy"]
    for path_text in policy["active_docs"]:
        content = (ROOT / path_text).read_text(encoding="utf-8")
        for phrase in policy["forbidden_active_phrases"]:
            if phrase.casefold() in content.casefold():
                errors.append(f"{path_text}: stale/overbroad active claim: {phrase!r}")
    for path_text, phrases in policy["required_active_phrases"].items():
        content = (ROOT / path_text).read_text(encoding="utf-8").casefold()
        for phrase in phrases:
            if phrase.casefold() not in content:
                errors.append(f"{path_text}: required current claim is missing: {phrase!r}")
    for path_text in policy["published_historical_docs"]:
        content = (ROOT / path_text).read_text(encoding="utf-8")
        if "historical" not in content.casefold():
            errors.append(f"{path_text}: published frozen artifact lacks a historical banner")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--write",
        action="store_true",
        help="update docs/capabilities.md instead of checking it",
    )
    args = parser.parse_args()

    try:
        data = json.loads(
            REGISTRY.read_text(encoding="utf-8"),
            object_pairs_hook=reject_duplicate_keys,
        )
        validate(data)
    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(f"capability registry error: {error}", file=sys.stderr)
        return 1

    expected = render(data)
    if args.write:
        GENERATED.write_text(expected, encoding="utf-8")
    else:
        actual = GENERATED.read_text(encoding="utf-8") if GENERATED.exists() else ""
        if actual != expected:
            print(
                "docs/capabilities.md is stale; run scripts/check-capabilities.py --write",
                file=sys.stderr,
            )
            print(
                "".join(
                    difflib.unified_diff(
                        actual.splitlines(keepends=True),
                        expected.splitlines(keepends=True),
                        fromfile="docs/capabilities.md",
                        tofile="generated",
                    )
                ),
                file=sys.stderr,
            )
            return 1

    claim_errors = check_claims(data)
    if claim_errors:
        print("\n".join(claim_errors), file=sys.stderr)
        return 1
    print("capability registry, generated status, and active documentation claims are consistent")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
