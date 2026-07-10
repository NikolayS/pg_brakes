# pg_brakes documentation

Current behavior and public claims are governed by the machine-readable
[`capabilities.json`](../capabilities.json), its generated
[`capabilities.md`](capabilities.md) view, and
[`ADR-0001`](adr/0001-v0-1-safety-postures.md).

The v0.1 posture is intentionally narrow:

- Production Read Posture is the only posture eligible for production
  evaluation, and only after all deployment prerequisites are proven. The
  repository alone does not confer production support.
- Experimental Write Posture is non-production and limited to the Certified
  Write Envelope.
- Development Posture covers local fixtures, primary transaction rehearsal, and
  the local file/HMAC anchor.

## Guides

| Document | Purpose |
|---|---|
| [`index.html`](index.html) | Current public-site homepage. |
| [`capabilities.md`](capabilities.md) | Generated capability maturity, limitations, and evidence. |
| [`architecture.md`](architecture.md) | Runtime postures, enforcement seams, read flow, write flow, and audit coverage. |
| [`quickstart.md`](quickstart.md) | Local evaluation plus the prerequisites for a production-eligible read deployment. |
| [`deployment-patterns.md`](deployment-patterns.md) | Currently evaluable self-managed topology plus non-supported managed-cloud/Supabase reference designs and required evidence. |
| [`components.md`](components.md) | Concise map of the Rust crates and deployment assets. |
| [`demo.md`](demo.md) | Development Posture demonstrations and exactly what they prove. |
| [`development.md`](development.md) | TDD, CI, integration tests, and contribution process. |

## Historical design records

The files under [`spec/`](spec/) are frozen design history. They explain how the
project arrived here, but some sprint state and broad guarantees in them are
superseded by ADR-0001. In particular, the active public guarantee is
**fail-closed writes for explicitly certified PostgreSQL shapes**.

- [`spec/SPEC.md`](spec/SPEC.md) — frozen product specification.
- [`spec/SPEC.amendments.md`](spec/SPEC.amendments.md) — historical deviations.
- [`spec/decisions.md`](spec/decisions.md) — historical decisions and rationale.
- [`spec/brief.md`](spec/brief.md) — historical design brief.
- [`spec/fidelity-spike-report.md`](spec/fidelity-spike-report.md) — early fidelity work.

Known implementation limits remain in
[`../KNOWN_BYPASSES.md`](../KNOWN_BYPASSES.md) and operational hazards in
[`../KNOWN_DANGERS.md`](../KNOWN_DANGERS.md).
