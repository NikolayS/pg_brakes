# ADR-0001: Narrow v0.1 to production reads and experimental exact-key writes

- **Status:** Accepted
- **Date:** 2026-07-09
- **Supersedes:** the parts of `docs/spec/decisions.md` and SPEC §12 that allow
  primary transaction rehearsal as a sufficient write preview; the broad public
  zero-false-negative construction claim

## Context

At decision time, the implementation and adversarial review exposed several
mismatches between the advertised write guarantee and the deployed path:

- catalog certification accepts any sole `int4` primary-key name, while apply
  and revert use a column literally named `id`;
- the then-served apply path discarded its typed inverse at the wire;
- transaction rehearsal can invoke non-transactional or external effects on the
  primary;
- the then-served dry-run left a load-bearing predicate gate disabled;
- generated columns and other PostgreSQL relation features are not certified as
  restorable;
- clone configuration does not route production rehearsal to a clone;
- the benchmark establishes results for its frozen corpus, not all PostgreSQL
  behavior.

Implementation note (2026-07-10): the hardcoded-PK, served-predicate,
recovery-wire, replica-routing, and distinct-postmaster checks have since been
implemented. The decision remains controlling because write audit finalization,
clone provenance/governance, operator identity, and production anchoring still
do not qualify writes for production.

Continuing to expand the accepted SQL surface would deepen these mismatches.

## Decision

1. `Production Read Posture` is the only v0.1 posture eligible for production
   evaluation; the repository alone does not confer support.
2. Writes require explicit `Experimental Write Posture` and are refused unless
   an operator-provisioned distinct-postmaster rehearsal target and durable
   Recovery Material are available. Instance separation is not DBLab provenance
   or external-side-effect isolation.
3. The initial Certified Write Envelope is limited to exact-key, single-table
   `UPDATE` and `DELETE` as defined in `CONTEXT.md`.
4. Catalog-derived Certified Target identity is carried through certification,
   rehearsal, guarded apply, Recovery Material, and revert. Conventional names
   such as `id` are never substituted.
5. Apply success requires durable, retrievable Recovery Material; the recovery
   workflow must survive process restart.
6. Unknown relation semantics, deployment prerequisites, rehearsal placement,
   or audit/anchor posture fail closed.
7. Public claims describe supported postures and the frozen-corpus benchmark
   separately. The product guarantee is: **fail-closed writes for explicitly
   certified PostgreSQL shapes**.

## Consequences

- The existing no-clone guarded-write path becomes development-only and cannot
  silently serve Experimental Write Posture.
- Trigger, cascade, RLS, partition, broad-predicate, and generated-column write
  support are removed from the v0.1 envelope even where parts of the engine can
  currently measure them.
- Exact-set and bounded-predicate modes may be added later as separately named
  envelopes with their own evidence.
- Some existing demos and tests must opt into Development Posture or be rewritten
  against the narrowed Interface.
- The default configuration remains useful: it provides the Production Read
  Posture while write capability matures behind an explicit seam.
