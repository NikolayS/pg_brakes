#!/usr/bin/env python3
"""Enforce a per-crate line-coverage floor on the enforcement crates (SPEC §4,
§10.6).

`cargo llvm-cov --workspace --json` emits one record per source file. We
aggregate covered/total lines per enforcement crate (by path prefix) and FAIL
(exit 1) if any crate is below its floor. A short, exact list of live-Postgres
adapter files is excluded from this DB-free denominator; the regular
real-Postgres CI job exercises those seams. The script fails if an expected
adapter is absent, so a rename cannot silently broaden the exclusion.

Floors are set from the ACTUAL current DB-free numbers with a small headroom so
the gate is green today but catches real regressions. RATCHET THEM UP as
coverage improves — never down to make a red build green.

Usage:  coverage_floor.py <llvm-cov-json-path>
"""

import json
import sys

# Enforcement crates: path prefix -> (crate name, DB-free line-coverage floor %).
# Floors protect deterministic enforcement logic. Keep them below the measured
# value only by enough headroom for normal churn; ratchet up, never down.
FLOORS = {
    "crates/core/": ("pgb-core", 95.0),
    "crates/policy/": ("pgb-policy", 95.0),
    "crates/pgwire/": ("pgb-pgwire", 89.0),
    "crates/clone-orchestrator/": ("pgb-clone-orchestrator", 85.0),
    "crates/proxy/": ("pgb-proxy", 54.0),
    "crates/warden/": ("pgb-warden", 85.0),
    "crates/audit/": ("pgb-audit", 80.0),
    "crates/applyd/": ("pgb-applyd", 54.0),
    # The shared transport's certificate/hostname/no-downgrade branches are
    # exercised by the env-gated real-PG TLS IT; DB-free coverage still pins its
    # DSN classification and production plaintext guard.
    "crates/pg-client/": ("pgb-pg-client", 30.0),
}

# Exact adapter seams intentionally absent from a DB-free instrumented run.
# These are not generic glob patterns: every path must appear in coverage.json,
# and every exclusion is printed with its excluded line count for auditability.
# The named real-Postgres jobs run in `.github/workflows/ci.yml`.
DB_FREE_ADAPTER_EXCLUSIONS = {
    "crates/clone-orchestrator/src/conn.rs": (
        "real-Postgres rehearsal/apply/revert adapter; exercised by "
        "clone governance, dry_run/apply/revert, and applyd integration tests"
    ),
    "crates/warden/src/run/pg.rs": (
        "real-Postgres observation/termination adapter; exercised by warden_it"
    ),
}


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: coverage_floor.py <llvm-cov-json>", file=sys.stderr)
        return 2

    with open(sys.argv[1]) as fh:
        data = json.load(fh)

    # covered, total per crate
    agg = {name: [0, 0] for name, _ in FLOORS.values()}
    excluded = {}
    for f in data["data"][0]["files"]:
        fn = f["filename"].replace("\\", "/")
        excluded_path = next(
            (
                path
                for path in DB_FREE_ADAPTER_EXCLUSIONS
                if fn.endswith("/" + path) or fn == path
            ),
            None,
        )
        if excluded_path is not None:
            lines = f["summary"]["lines"]
            excluded[excluded_path] = (lines["covered"], lines["count"])
            continue
        for prefix, (name, _floor) in FLOORS.items():
            if prefix in fn:
                lines = f["summary"]["lines"]
                agg[name][0] += lines["covered"]
                agg[name][1] += lines["count"]
                break

    missing_exclusions = set(DB_FREE_ADAPTER_EXCLUSIONS) - set(excluded)
    if missing_exclusions:
        print(
            "FAIL: configured DB-free coverage exclusion(s) were absent: "
            + ", ".join(sorted(missing_exclusions)),
            file=sys.stderr,
        )
        return 1

    print("Explicit DB-free adapter exclusions (covered by real-Postgres CI):")
    for path in sorted(excluded):
        covered, total = excluded[path]
        print(
            f"  {path}: {covered}/{total} DB-free lines — "
            f"{DB_FREE_ADAPTER_EXCLUSIONS[path]}"
        )
    print()

    floors_by_name = {name: floor for name, floor in FLOORS.values()}
    ok = True
    print("Enforcement-crate line coverage (floor gate):")
    print(f"  {'crate':26s} {'lines':>8s}  {'floor':>6s}  status")
    for name in sorted(agg):
        covered, total = agg[name]
        pct = 100.0 * covered / total if total else 0.0
        floor = floors_by_name[name]
        status = "OK" if pct >= floor else "FAIL"
        if pct < floor:
            ok = False
        print(
            f"  {name:26s} {pct:7.2f}%  {floor:5.1f}%  {status}"
            f"   ({covered}/{total})"
        )

    if not ok:
        print(
            "\nFAIL: an enforcement crate dropped below its coverage floor.",
            file=sys.stderr,
        )
        return 1
    print("\nAll enforcement crates meet their coverage floor.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
