# Development guide

How we build pg_brakes: the TDD discipline, the CI gates, the integration-test
convention, license hygiene, the clean-room rule, and the issue-to-merge
lifecycle. This is the engineering process. Current product claims are governed
by [`capabilities.json`](../capabilities.json),
[`ADR-0001`](adr/0001-v0-1-safety-postures.md), and the operating rules in
[`CLAUDE.md`](../CLAUDE.md). The files under `docs/spec/` are frozen historical
design records; ADR-0001 supersedes their broad write and rehearsal claims.

> **Substrate note.** Live DB tests run against **local Postgres** (any supported
> major, **14–18**; spec v0.8.1 §0.5) via Homebrew kegs (`initdb` /
> `pg_basebackup` / `pg_ctl`), not Docker. This is the founder-approved
> docker→local-PG pivot; `deploy/docker-compose.yml` remains the shipped artifact
> for users. The CI integration matrix runs the full safety suite against all five
> majors. Full rationale: [`docs/spec/SPEC.amendments.md`](spec/SPEC.amendments.md),
> "S0 integration substrate".

---

## PostgresAI engineering rules

The [PostgresAI rules](https://gitlab.com/postgres-ai/rules/-/tree/main/rules)
are normative for development in this repository. Before a substantial change,
review the current rules that apply to the files and workflow being changed. Do
not vendor a copy: the upstream tree is canonical. This policy was reconciled
against upstream commit `612d663a7792a868fd8336dd39b23ffc1e678e17`.

In particular:

- use test-driven development, fix root causes, keep changes surgical, and run
  the relevant CI and real-Postgres tests before push;
- follow the upstream commit, pull-request, CI, shell, PostgreSQL command, and
  writing rules; use long `psql` options, `--no-psqlrc`, and `PAGER=cat` in new
  operational commands;
- new or materially modified SQL uses lowercase keywords and built-in function
  names, `snake_case` identifiers, explicit `as` and `join`, schema-qualified
  objects, meaningful aliases, and ISO date/time forms. Preserve exact spelling
  only where a parser, protocol, quoted-identifier, or adversarial regression
  test requires it;
- do not mechanically reformat frozen historical documents. The established
  uppercase local format in `crates/audit/sql/10_audit_meta.sql` and the deploy
  `10_hardened_role.sql` migration is grandfathered for within-module
  consistency, including extensions to those migrations. New standalone SQL
  modules use the lowercase style above; and
- document any project-specific exception in the pull request and keep it as
  narrow as possible.

Two deliberate product-envelope exceptions are currently in force. The v0.1
certified write shape requires a single `int4` primary key discovered from the
catalog, rather than adopting the schema guide's general `int8` identity
recommendation. The Recognized Read Subset rejects CTEs instead of using them for
query readability because the runtime accepts a deliberately smaller SQL
language. Mixed-case and otherwise unusual identifiers remain valid adversarial
test fixtures. These are safety constraints, not general schema/style advice.

Additional narrow compatibility exceptions apply to existing interfaces and
security data:

- the dedicated `pgb_audit` schema is retained for privilege isolation. Audit
  `seq`, `recovery_id`, and nonce fields are protocol-bound natural identities;
  adding a surrogate `id` would not replace those identities;
- schemas shared across Postgres 14–18 do not require Postgres 18-only UUIDv7.
  Existing persisted object names, protocol fields, fixed server identifiers,
  and string-enum values remain stable unless a versioned migration changes
  them;
- prefer “Postgres” in general prose. Retain “PostgreSQL” for the official
  project/product name, protocol and catalog terminology, quoted output, and
  places where native semantic precision matters;
- deployment support boundaries may state that a topology cannot qualify for a
  posture when required evidence is unavailable. Keep that language
  provider-neutral, explain the missing evidence, and describe the supported
  path or a future Adapter without recommending a provider switch; and
- defined domain terms may retain their specified capitalization. Frozen
  historical artifacts are exempt from current prose style only when clearly
  bannered as historical. Security threat-model terms are acceptable when they
  are technically precise; avoid casual alarm language and emoji in active
  operational material.

---

## Build status

Do not maintain sprint prose here. The generated
[`capability table`](capabilities.md) is the current-state view and names evidence
for each claim. Important distinctions in the tree today:

- native Rust `pgb-mcp`, warden, CLI, applyd, and the frozen benchmark are
  implemented, not deferred sprint items;
- the `RiskEngine` is still an `Allow` stub;
- Production Read Posture requires and routes to typed `replica.target`; legacy
  `replica.dsn` is rejected;
- backend SCRAM mutual verification and CA/hostname-verified TLS are implemented
  for the proxy's read-backend hop. Applyd, warden, audit, doctor, and MCP audit
  reads share certificate/hostname-validated TCP with no downgrade; Unix sockets
  are accepted and plaintext TCP requires explicit Development opt-in;
- the file/HMAC anchor is development-only;
- catalog-derived PK identity/fingerprint, PK-update refusal, a checked-distinct
  operator-provisioned rehearsal target, the tiny exact-key envelope, and durable
  restart-safe recovery are implemented for Experimental Write. Writes remain
  non-production; applyd does not attest clone provenance or governance;
- `proto/` remains an intentional placeholder.

Mark anything not built clearly in code and prose. Never invent a command, flag,
or Interface that the tree does not have.

---

## The honesty contract — keep it exact in code and copy

This is load-bearing; getting the wording wrong is a correctness bug, not a style
nit.

- **Writes:** say **fail-closed writes for explicitly certified PostgreSQL
  shapes**. The benchmark result is reported separately and only for its frozen
  corpus. Experimental writes are not production-supported.
- **Reads are bounded disclosure + best-effort detection.** Disclosure can't be
  un-happened, so the promise is a **per-role byte/row budget, then cutoff/kill**,
  plus best-effort exfiltration detection — **not** zero, **never** "impossible".
  The cumulative meter is shared only inside one proxy process; restart and
  multiple-instance aggregation are open limits. Classification is default-deny
  for the Recognized Read Subset, not a claim of PostgreSQL-native semantics.
- The audit chain is **tamper-EVIDENT**, never "tamper-proof". Name which events
  reach authoritative enforcement and which are cooperative process logs. Do not
  imply final write audit is atomically co-committed with the primary mutation.
- The local file/HMAC anchor is a **Development Anchor**, not production WORM
  storage.
- The warden breaker is a local state model; its Rust marker is not an
  authenticated warden-to-proxy channel, and the proxy does not consume it.
- The typed inverse restores **table row state only**. It does **not** restore
  sequence advances, trigger side-effects, or already-delivered `NOTIFY`s — these
  are enumerated in `pgb_core::inverse::NotRestored` and must be named explicitly,
  not glossed over (SPEC §10.3).

When in doubt, under-claim. "Best-effort", "bounded", and "tamper-evident" are the
right words.

---

## 1. Red/green TDD — the failing test comes first, always

The non-negotiable loop (`CLAUDE.md` §1):

1. **RED** — write the failing test first and watch it fail. Capture the output.
2. **GREEN** — write the minimum code to pass. Capture the output.
3. Paste **both** RED and GREEN states into the PR.

Rules:

- Every crate and every behavior change ships with at least one real test. No
  production code without a test that motivated it.
- Tests encode the SPEC contract, not the implementation's current shape — e.g.
  `crates/policy/src/risk.rs` tests that a loosening engine is **clamped to the
  floor** (tighten-only), and `crates/core/src/inverse.rs` property-tests that
  every op outside the certified allow-list is **refused** (fail-closed).
- Fail-closed is itself a test target: absence of signal must mean least
  privilege. Assert the deny/abort path, not just the happy path.

---

## 2. CI gates

Two jobs run on **every push and every pull_request**
(`.github/workflows/ci.yml`). Both must be green before merge. Superseded runs on
the same ref are auto-cancelled (concurrency group), so only push when you mean it.

### Job `rust` — fmt · clippy · build · test · deny

Toolchain is pinned to **Rust 1.90.0** (`rust-toolchain.toml`, edition 2024) via
`dtolnay/rust-toolchain@1.90.0` with `rustfmt` + `clippy`. The steps, in order:

| Step | Command | Gate |
|---|---|---|
| rustfmt | `cargo fmt --all --check` | formatting |
| clippy | `cargo clippy --workspace --all-targets -- -D warnings` | **zero warnings** |
| build | `cargo build --workspace --locked` | `Cargo.lock` honored, no drift |
| test | `cargo test --workspace --locked` | unit/contract tests |
| deny | `EmbarkStudios/cargo-deny-action@v2` → `cargo deny check` | licenses · bans · advisories · sources |

`clippy -D warnings` means a warning fails the build — fix it, don't `#[allow]`
it away without a reason. `--locked` means the lockfile must already satisfy the
build; if you changed deps, commit the updated `Cargo.lock`.

### The MCP server is a Rust workspace member (no separate CI job)

The deployable MCP server is the native Rust **`pgb-mcp`** (crate `crates/mcp`,
binary `pgb-mcp`) — the one and only MCP server after
[EPIC #83](https://github.com/NikolayS/pg_brakes/issues/83) (the original non-Rust
MCP server and its separate-toolchain CI job are removed; the build is Rust-only).
Because `crates/mcp` is a workspace member, the `rust` job above already builds + tests it
(`cargo {build,test} --workspace`), and `cargo deny` license-checks its deps — so
there is **no** dedicated MCP CI job.

It is a **runnable stdio shell** with posture-filtered tools, a live read path
through `pgb-proxy`, and a write path through the `pgb-applyd` socket. Production
Read advertises five read tools; Experimental Write and Development advertise
the full nine-tool catalog. The env-gated Rust
e2e tests `crates/mcp/tests/{write_path_e2e,read_path_e2e}.rs` drive the shipped
`PgBrakesMcp` handler end-to-end against a throwaway Postgres (`PG_BRAKES_IT=1`); the
catalog tests pin both posture surfaces and confirm there is no agent-facing
`approve` tool.

### Run all gates locally before pushing

Reproduce CI exactly (also in `CLAUDE.md` §7). Get these green **before** opening
or updating a PR:

```sh
# Rust workspace (single-language; the MCP server `pgb-mcp` is a workspace member
# in crates/mcp, so these build, test, and license-check it too).
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo build --workspace --locked
cargo test  --workspace --locked
cargo deny  check
```

> **Pages.** A separate workflow (`.github/workflows/pages.yml`) deploys the
> current-status homepage and generated capability artifacts to GitHub Pages on
> push to `main`. `scripts/build-site.sh` publishes the frozen brief and design
> records under `site/historical/`; historical copy is never the homepage. The
> workflow validates capability/claim drift before upload.

---

## 3. The `PG_BRAKES_IT` integration convention

Two test tiers, by design:

- **Fast tier (always-on).** Plain `cargo test` runs unit and contract tests
  (across the whole workspace, including `crates/mcp`) with **no live database**.
  This is what CI runs, so CI stays fast and DB-free. Integration test files still
  **build and link** under the fast job (the crate compiles); they just **skip**
  their assertions.
- **Integration tier (gated, real).** Tests that need a live Postgres (any
  supported major, 14-18) are gated behind the env var **`PG_BRAKES_IT=1`**. When
  the gate is unset, they print a `[skip]` line and exit success; when it's set,
  they run for **real** against the live backend (now exercised across the 14-18
  CI matrix) and produce evidence.

The contract used everywhere (see `crates/proxy/tests/proxy_it.rs`,
`crates/clone-orchestrator/tests/common/mod.rs`,
`crates/clone-orchestrator/tests/clone_governance_it.rs`, and `deploy/smoke.sh`):

```rust
fn it_enabled() -> bool {
    std::env::var("PG_BRAKES_IT").map(|v| v == "1").unwrap_or(false)
}
```

`deploy/smoke.sh` follows the same rule at the shell level: with `PG_BRAKES_IT`
unset or `!= 1` it **skips (exit 0)**; with it set it asserts and exits non-zero
on any failure.

### Running the integration tier

Stand up the throwaway local stack, run the gated tests with `--nocapture` so the
evidence prints, then tear down:

```sh
deploy/local-stack.sh up      # initdb + start primary(54321) + meta(54323),
                              # base-backup + stream replica(54322)

# proxy end-to-end against the live backend (read-only gate, byte/row cutoff,
# statement_timeout, the marquee COMMIT; DROP SCHEMA block, audit chain):
PG_BRAKES_IT=1 cargo test -p pgb-proxy --test proxy_it -- --nocapture

# clone dry-run (blast radius / affected-PK set):
PG_BRAKES_IT=1 cargo test -p pgb-clone-orchestrator --test dry_run_it -- --nocapture

# clone governance:
PG_BRAKES_IT=1 cargo test -p pgb-clone-orchestrator --test clone_governance_it -- --nocapture

# S0 substrate smoke (replication round-trip, _meta reachable):
PG_BRAKES_IT=1 deploy/smoke.sh

deploy/local-stack.sh down    # stop all clusters, remove ./.localstack/
```

The PG bin dir defaults to the version-neutral keg `/opt/homebrew/opt/postgresql/bin`
(any supported major, 14–18); override with the unified **`PG_BRAKES_PG_BIN`**
(honored by every shell script *and* every Rust IT — the one variable CI sets
per-major in the matrix), or the legacy per-context vars `PGBIN`
(shell scripts) / `PG_BRAKES_PGBIN` / `PG_BRAKES_PG_BINDIR` (Rust ITs), which
still work for local dev. The dry-run IT defaults
its admin DSN to a dedicated throwaway port (`54341`) and the audit/fidelity ITs
to `55432`/`55431` — override each with `PG_BRAKES_PGURL` /
`PG_BRAKES_AUDIT_PGURL` to point at the running local-stack primary (see
[`docs/quickstart.md`](quickstart.md) §4). The clone-governance tests stand up
their **own** primary cluster on disk (so the `local` provider can `pg_basebackup`
it); see `crates/clone-orchestrator/tests/common/cluster.rs`.

### Evidence is mandatory

Per `CLAUDE.md` §4, integration runs are env-gated but **actually run** — paste
real command output, integration runs, and numbers on the PR. **Never** claim
green if it isn't, and **never** fabricate evidence. If a step was skipped, say
so explicitly.

---

## 4. Test-port discipline — never touch 5432

Live tests run on **dedicated high ports** and **never** use the default
PostgreSQL port `5432`, so they cannot collide with a developer's real cluster:

| Cluster | Port | Source |
|---|---|---|
| local-stack primary | `54321` | `deploy/local-stack.sh` |
| local-stack replica | `54322` | `deploy/local-stack.sh` |
| local-stack meta (`_meta` audit DB) | `54323` | `deploy/local-stack.sh` |
| WALL matrix cluster | `54331` | `deploy/test/wall_matrix.sh` |
| dry-run IT default admin | `54341` | `tests/common/mod.rs` (override `PG_BRAKES_PGURL`) |
| clone-governance primary | `54360 + offset` | `tests/common/cluster.rs` |
| clone-governance clone | `54370 + offset` | `tests/common/cluster.rs` |
| audit `_meta` IT default admin | `55432` | `tests/pg_meta_it.rs` (override `PG_BRAKES_AUDIT_PGURL`) |
| fidelity spike default admin | `55431` | `spikes/fidelity/src/lib.rs` (override `PG_BRAKES_PGURL`) |
| proxy IT agent endpoint | ephemeral (OS-assigned) | `tests/proxy_it.rs` |

Everything is **throwaway** and **loopback-only**: the local stack lives under a
git-ignored `./.localstack/` (`.gitignore`), the proxy IT binds an ephemeral
listener, and clusters are torn down cleanly (`Drop` for the Rust harnesses,
`down` for the script). The local-stack `down` can stop our postmasters even after
the data dir is deleted, via an out-of-tree PID ledger keyed by a digest of the
stack root. When adding a DB test: pick a high, dedicated port; never hard-code
`5432`; clean up after yourself.

---

## 5. License hygiene — Apache-2.0 only, GPL/AGPL banned

The project ships under **Apache-2.0** (`LICENSE`). Dependencies must be
**Apache-2.0 / MIT / BSD / ISC** only (SPEC §4). Copyleft (GPL / AGPL / LGPL) is
**banned** and makes the build fail, by design.

### Rust — `cargo deny` is the AGPL guard

`deny.toml` is a fail-closed **allow-list**: only the listed SPDX licenses pass;
anything else (e.g. `GPL-3.0`, `AGPL-3.0`, `LGPL-3.0`) makes `cargo deny check`
**FAIL**. The allow-list is intentionally minimal — Apache-2.0 (incl. the strictly
more-permissive `Apache-2.0 WITH LLVM-exception`), MIT, BSD-2/3-Clause, ISC, and
the permissive `Unicode-*` data licenses. `cargo deny check` also gates **bans**
(wildcard external deps denied; intra-workspace `path` deps exempt), **advisories**
(RUSTSEC; yanked = deny), and **sources** (crates.io only). Every allow-list entry
carries a comment explaining why — keep that hygiene if you add one, and prefer
**not** adding one.

### The MCP server's deps are covered by `cargo deny`

The MCP server is the Rust `pgb-mcp` (`crates/mcp`), a workspace member — so its
dependency tree is gated by the same `cargo deny check` above (there is no longer
a separate TS `license-check.mjs`; it was removed with the TS `mcp/server` in
EPIC #83).

If a new dependency trips the gate, the fix is **drop the dependency**, not widen
the allow-list. A copyleft dep is a no-go, full stop.

---

## 6. The pgDog clean-room rule (AGPL — inspiration only)

[pgDog](https://github.com/pgdogdev/pgdog) is **AGPL**. You may **study its
approach for inspiration**, but you must **NEVER copy its code — not a line, not a
snippet**. Everything in this repo is a **clean-room** implementation designed
from the current ADR, capability registry, and upstream Postgres documentation.
When in doubt, **don't look**. This protects the Apache-2.0 license of the whole
project; an AGPL contamination is unacceptable.

---

## 7. PR lifecycle — issue → worktree → draft PR → green → review → merge

The flow, enforced in order (`CLAUDE.md` §§3–4). It loops until satisfied.

1. **Issue.** Work is tracked as a GitHub issue. The **Manager** role creates and
   dispatches issues and drives the lifecycle, but never writes code, tests, or
   reviews personally.
2. **Branch / worktree.** An **Implementer** picks up **one** issue in its **own
   git worktree** (this repo uses per-agent worktrees under `.claude/worktrees/`),
   so parallel work never collides. Branch off `main`.
3. **Build red/green.** TDD per §1 above; verify all CI gates locally (§2).
4. **Draft PR.** Open a **draft** PR via the `gh` CLI and post evidence: the RED
   and GREEN test output, the local gate results, and (for DB-touching work) the
   `PG_BRAKES_IT=1` integration run output.
5. **CI green.** All jobs pass on the PR; paste the run link. **Never claim green
   if it isn't.**
6. **SamoRev adversarial review by a non-author.** A **different** reviewer
   (never the PR author—no self-review) reviews every PR with
   [Tanya301/samorev](https://github.com/Tanya301/samorev), covering security,
   bugs, test quality, project guidelines, and documentation. Use SamoRev's
   `/review-mr` surface for the actual parallel analysis when available. Its Bun
   `samorev review --fetch` command fetches provider state and gates CI/draft
   status, but does not itself run the analysis agents; never treat its zeroed
   finding rows as a code-review pass. Parse the report body rather than relying
   only on exit status. The final verdict is a formal GitHub **APPROVE**, or—if
   the authoring identity cannot approve—a COMMENT review starting
   **"REVIEWER VERDICT: APPROVE"** / **"REQUEST CHANGES"**.
7. **Squash-merge + delete branch.** On SamoRev review approval **and** green
   **and** manual evidence →
   squash-merge and delete the branch. Otherwise → author fixes → **LOOP**.

> **No self-merge. Never claim green if it isn't. Never fabricate evidence.** If a
> step is skipped, say so.

---

## 8. Where things live

- **Crates:** `crates/{proxy,warden,core,policy,clone-orchestrator,pgwire,audit,cli,mcp,applyd}`.
- **MCP server (Rust):** `crates/mcp`, binary `pgb-mcp` (the one deployable MCP server).
- **Deploy / dev-stack:** `deploy/` (`local-stack.sh`, `smoke.sh`,
  `docker-compose.yml`, `hba/`, `init/`, `sql/`).
- **Protocols (placeholder):** `proto/`.
- **Spikes (throwaway, `publish = false`):** `spikes/fidelity` — kept in the
  workspace only so it compiles under the fast CI job; its DB tests are
  `PG_BRAKES_IT`-gated.
- **Current product claims:** `capabilities.json`, ADR-0001, and `CONTEXT.md`.
- **Current decisions / rationale:** `docs/adr/`; update the capability registry
  with product-envelope changes.
- **Frozen historical design:** `docs/spec/`; do not edit it in feature PRs or
  present it as current implementation status.
- **Operating rules:** `CLAUDE.md` (root).
- **Docs:** [`docs/README.md`](README.md) — index of architecture / quickstart /
  development / components / demo.
