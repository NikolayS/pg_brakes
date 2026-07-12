# Known dangers — operational hazards in pg_brakes' own setup. Honesty-first; see also [KNOWN_BYPASSES.md](KNOWN_BYPASSES.md).

## D1 — The strict `PUBLIC` lockdown (`deploy/sql/21_public_lockdown.sql`) can take down an existing production database — it is now OPT-IN, never the default
**FIXED in M2 (#108).** The original `deploy/sql/10_hardened_role.sql` revoked privileges from **`PUBLIC`** in schema `public` — `REVOKE EXECUTE ON ALL FUNCTIONS … FROM PUBLIC`, `ALTER DEFAULT PRIVILEGES … REVOKE EXECUTE … FROM PUBLIC`, and the `CREATE` / `TEMPORARY` / `lo_*` revokes. Those change the privilege model for **every role in the database, not just `pgb_agent`**, and applied to a production primary they stripped implicit `PUBLIC` grants the application relied on, breaking it for users (recoverable with a re-`GRANT`, but the blast radius is invisible until something breaks).

**What changed (#108).** The **default** BYO hardening
`deploy/sql/10_hardened_role.sql` is now **agent-role-only**: it constrains
`pgb_agent`/`pgb_applier` and **never mutates `PUBLIC`**, avoiding the known
global privilege failure mode. That is not a universal migration-safety claim;
review role names, ownership, existing grants, and application dependencies on a
clone before applying it to an existing database. The strict `… FROM PUBLIC`
revokes moved to the separate opt-in `deploy/sql/21_public_lockdown.sql`. The
dev/test/CI fixtures apply the lockdown so the strict posture stays tested; a
BYO user does not apply it unless they deliberately choose to.

**If you opt into `21_public_lockdown.sql`:** apply it **only** to a
dedicated/greenfield database, or rehearse it on a thin clone and smoke-test the
application first. The shared-database residual is documented in
[KNOWN_BYPASSES.md](KNOWN_BYPASSES.md) B-lo. Through the proxy it is gated by the
default-deny Recognized Read Subset (`SELECT lo_create()`/write-function/
qualified-cast is denied); direct-to-database access is gated by the proxy-origin
network seam.

The lesson: a safety tool's own setup must obey the tool's own floor — bounded, reversible, rehearsed-on-a-clone. The original default didn't; the agent-only default does, and the strict lockdown is now an explicit, blast-radius-checked, clone-rehearsed opt-in.
