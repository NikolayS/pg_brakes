-- pg_brakes — the append-only, hash-chained AUDIT table in the `_meta` DB.
-- =====================================================================================
-- Source of truth: docs/spec/SPEC.md (v0.8) §3 (architecture: "hash-chained AUDIT …
-- audited cannot write audit"), §4 ("Audit (Rust): append-only hash-chained rows in
-- `_meta` DB … REVOKE so the audited principal cannot write/rewrite audit"), §5
-- (hash-chain integrity + tamper-injection), §10.9
-- (root-of-trust: audited principal REVOKEd from writing audit). Issue #21.
--
-- This schema delivers the S1 slice of the audit root-of-trust:
--   * an append-only table holding one row per recorded statement (incl. rejects);
--   * each row carries the chain links (prev_hash, record_hash) + the canonical payload
--     bytes that the Rust `verify_chain()` recomputes the hash from;
--   * GRANTS so ONLY the dedicated audit-WRITER role inserts, the agent-facing
--     `get_audit` read-through uses a SEPARATE SELECT-ONLY audit-READER role (no
--     write-credential ever lands in the agent process), and the audited principal
--     (the agent role) is REVOKEd from INSERT/UPDATE/DELETE — it "cannot write audit".
--
-- This file installs the chain and write-side REVOKE only. The shipped runtime anchor is
-- a deletable local Development Anchor; no production WORM/KMS Adapter exists. This SQL
-- is IDEMPOTENT (safe to re-run; re-asserts grants to drift-correct) and is meant to run
-- against the `_meta` database.
--
-- Identifiers are plain literals on purpose (no psql :vars inside DO bodies) — matches
-- deploy/sql/10_hardened_role.sql. To re-target roles, change the names here.
-- =====================================================================================

\set ON_ERROR_STOP on

BEGIN;

-- -------------------------------------------------------------------------------------
-- 0. Roles. THREE principals with SEPARATED duties (SPEC §3/§10.9 "audited cannot write
--    audit") + least privilege on the agent-facing read-through:
--      * pgb_audit_writer — the ONLY role allowed to INSERT audit rows. The proxy/warden
--        write the chain as THIS role, never as the agent. It also SELECTs (it reads the
--        head to chain the next row). (Dev password; production credentials come from the
--        secret store, not this file.) This WRITE credential stays ONLY where rows are
--        legitimately appended (proxy/applyd/warden) — NEVER in the agent process.
--      * pgb_audit_reader — a SELECT-ONLY reader for the agent-facing `get_audit`
--        read-through. It can SELECT the chain but has NO INSERT/UPDATE/DELETE, so the
--        DSN that pgb-mcp forwards into the agent process can read the audit tail WITHOUT
--        carrying a credential able to forge audit rows (least privilege / fail-closed).
--      * pgb_agent — the audited principal (created by the WALL migration). It is the
--        SUBJECT of audit rows but must NOT be able to write/rewrite — or directly read —
--        them.
--    All are created here if absent so this file stands alone against a bare `_meta` DB.
-- -------------------------------------------------------------------------------------
-- The `IF NOT EXISTS` check + CREATE is non-atomic, so two concurrent applies can
-- both pass the check and race on the CREATE; we catch `duplicate_object` /
-- `unique_violation` and treat them as "already created" so the migration stays
-- idempotent even under concurrency (the integration suite applies it in parallel).
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pgb_audit_writer') THEN
    BEGIN
      CREATE ROLE pgb_audit_writer LOGIN PASSWORD 'pgb_audit_writer_dev_pw';
    EXCEPTION WHEN duplicate_object OR unique_violation THEN
      NULL;  -- created concurrently; fine.
    END;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pgb_audit_reader') THEN
    -- The SELECT-ONLY reader the agent-facing pgb-mcp `get_audit` connects as. It can
    -- read the chain but is granted NO write — a stolen reader credential cannot forge
    -- audit history. NOSUPERUSER/NOINHERIT for least privilege.
    BEGIN
      CREATE ROLE pgb_audit_reader LOGIN PASSWORD 'pgb_audit_reader_dev_pw' NOSUPERUSER NOINHERIT;
    EXCEPTION WHEN duplicate_object OR unique_violation THEN
      NULL;  -- created concurrently; fine.
    END;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pgb_agent') THEN
    -- The audited principal. The authoritative hardening lives in the WALL migration
    -- (deploy/sql/10_hardened_role.sql); we only need it to EXIST here so the REVOKE
    -- below has a subject even when `_meta` is a standalone database.
    BEGIN
      CREATE ROLE pgb_agent LOGIN PASSWORD 'pgb_agent_dev_pw' NOSUPERUSER NOINHERIT;
    EXCEPTION WHEN duplicate_object OR unique_violation THEN
      NULL;  -- created concurrently; fine.
    END;
  END IF;
END
$$;

-- -------------------------------------------------------------------------------------
-- 1. A dedicated schema for the audit log so grants are scoped tightly.
-- -------------------------------------------------------------------------------------
CREATE SCHEMA IF NOT EXISTS pgb_audit;

-- -------------------------------------------------------------------------------------
-- 2. The append-only chain table. One row per recorded statement (incl. rejects).
--    Columns mirror the Rust `AuditRecord`:
--      * seq            — monotonic chain position (0 = genesis); UNIQUE so a duplicate
--                         seq (a replay/forge attempt) is rejected by the DB itself.
--      * prev_hash      — predecessor's record_hash (genesis = 64 hex zeros).
--      * record_hash    — sha256(prev_hash || canonical(payload)); UNIQUE.
--      * payload        — the EXACT canonical JSON bytes the Rust side hashed, stored as
--                         jsonb? NO: jsonb re-orders keys and would change the bytes, so
--                         we store the canonical bytes verbatim as `text` to keep the
--                         hash reproducible on read-back. (A jsonb mirror could be added
--                         for querying without affecting verification.)
--    No UPDATE/DELETE is ever issued by the app; the REVOKE below removes the privilege
--    from the agent, and the writer role only ever INSERTs.
-- -------------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS pgb_audit.audit_log (
    seq          bigint       NOT NULL,
    prev_hash    text         NOT NULL,
    record_hash  text         NOT NULL,
    payload      text         NOT NULL,            -- canonical JSON bytes, verbatim
    inserted_at  timestamptz  NOT NULL DEFAULT now(),  -- DB-side receipt time (not the
                                                       -- chain timestamp, which is in
                                                       -- payload via core::Clock)
    CONSTRAINT audit_log_seq_key         UNIQUE (seq),
    CONSTRAINT audit_log_record_hash_key UNIQUE (record_hash),
    CONSTRAINT audit_log_seq_nonneg      CHECK (seq >= 0)
);

-- -------------------------------------------------------------------------------------
-- 2b. Durable write-recovery material (ADR-0001 / CONTEXT.md `Recovery Material`).
--
-- A guarded write stages its complete typed inverse here BEFORE the primary transaction
-- commits. The payload is immutable after INSERT; only the recovery state and its receipt
-- timestamps may advance. This closes the deployed-path gap where applyd captured an
-- inverse in memory and then discarded it at the wire.
--
-- Recovery rows can contain full pre-images and are therefore MORE sensitive than the
-- ordinary audit tail. `pgb_audit_reader` deliberately receives no SELECT grant here.
-- -------------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS pgb_audit.write_recovery (
    recovery_id  text         PRIMARY KEY,
    proposal_id  text         NOT NULL UNIQUE,
    inverse_json text         NOT NULL, -- canonical serialized Recovery Material
    inverse_hash text         NOT NULL, -- sha256:<hex> over inverse_json
    state        text         NOT NULL DEFAULT 'STAGED',
    created_at   timestamptz  NOT NULL DEFAULT now(),
    applied_at   timestamptz,
    reverted_at  timestamptz,
    last_error   text,
    CONSTRAINT write_recovery_state_check CHECK (
      state IN ('STAGED', 'APPLIED', 'REVERTING', 'REVERTED', 'ABORTED')
    )
);

-- Append-only evidence for signed, single-use operator revert approvals. The
-- nonce is globally unique, so a signed approval cannot be replayed after an
-- applyd restart or after a failed revert attempt.
CREATE TABLE IF NOT EXISTS pgb_audit.write_revert_approval (
    nonce         text        PRIMARY KEY,
    recovery_id   text        NOT NULL REFERENCES pgb_audit.write_recovery(recovery_id),
    approver_id   text        NOT NULL,
    expiry_millis bigint      NOT NULL,
    signature_hex text        NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now()
);

-- -------------------------------------------------------------------------------------
-- 3. Append-only enforcement at the table level (defense-in-depth beyond grants).
--    A BEFORE UPDATE/DELETE trigger raises, so even a role that somehow held UPDATE/
--    DELETE cannot mutate history. (Grants below are the primary control; this is the
--    belt-and-suspenders the matrix test also asserts.)
-- -------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION pgb_audit.deny_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'pgb_audit.audit_log is append-only: % is not permitted', TG_OP
    USING ERRCODE = 'insufficient_privilege';
END
$$;

DROP TRIGGER IF EXISTS audit_log_no_mutation ON pgb_audit.audit_log;
CREATE TRIGGER audit_log_no_mutation
  BEFORE UPDATE OR DELETE ON pgb_audit.audit_log
  FOR EACH ROW EXECUTE FUNCTION pgb_audit.deny_mutation();

DROP TRIGGER IF EXISTS write_revert_approval_no_mutation
  ON pgb_audit.write_revert_approval;
CREATE TRIGGER write_revert_approval_no_mutation
  BEFORE UPDATE OR DELETE ON pgb_audit.write_revert_approval
  FOR EACH ROW EXECUTE FUNCTION pgb_audit.deny_mutation();

-- Recovery payloads are immutable, deletions are forbidden, and state movement is a
-- small explicit state machine. A role with an accidental broad UPDATE grant still
-- cannot replace an inverse or skip the operator recovery lifecycle.
CREATE OR REPLACE FUNCTION pgb_audit.guard_write_recovery() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'pgb_audit.write_recovery rows cannot be deleted'
      USING ERRCODE = 'insufficient_privilege';
  END IF;

  IF NEW.recovery_id IS DISTINCT FROM OLD.recovery_id
     OR NEW.proposal_id IS DISTINCT FROM OLD.proposal_id
     OR NEW.inverse_json IS DISTINCT FROM OLD.inverse_json
     OR NEW.inverse_hash IS DISTINCT FROM OLD.inverse_hash
     OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'pgb_audit.write_recovery payload identity is immutable'
      USING ERRCODE = 'insufficient_privilege';
  END IF;

  IF NOT (
       (OLD.state = 'STAGED'    AND NEW.state IN ('APPLIED', 'ABORTED'))
    OR (OLD.state = 'APPLIED'   AND NEW.state = 'REVERTING')
    OR (OLD.state = 'REVERTING' AND NEW.state IN ('APPLIED', 'REVERTED'))
    OR (OLD.state = NEW.state)
  ) THEN
    RAISE EXCEPTION 'invalid write_recovery state transition: % -> %', OLD.state, NEW.state
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS write_recovery_guard ON pgb_audit.write_recovery;
CREATE TRIGGER write_recovery_guard
  BEFORE UPDATE OR DELETE ON pgb_audit.write_recovery
  FOR EACH ROW EXECUTE FUNCTION pgb_audit.guard_write_recovery();

-- -------------------------------------------------------------------------------------
-- 4. GRANTS — the "audited cannot write audit" guarantee (SPEC §3/§4/§10.9).
--    Re-assert UNCONDITIONALLY every run (idempotent drift defense).
--
--    (a) Only the writer role may INSERT. It gets no UPDATE/DELETE — append-only.
--    (b) The SELECT-ONLY reader role (pgb_audit_reader) backs the agent-facing
--        `get_audit` read-through: USAGE + SELECT, and NOTHING else (it must never be
--        able to forge audit rows — least privilege for the credential the agent holds).
--    (c) The audited principal (pgb_agent) is explicitly REVOKEd from INSERT/UPDATE/
--        DELETE on the audit table. It is the SUBJECT of the log, never its author.
--    (d) PUBLIC gets nothing on this schema (default-deny); future tables inherit the
--        default-privilege revoke.
-- -------------------------------------------------------------------------------------

-- (d) Default-deny: strip any PUBLIC defaults on the schema/table first.
REVOKE ALL ON SCHEMA pgb_audit FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA pgb_audit FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA pgb_audit REVOKE ALL ON TABLES FROM PUBLIC;

-- The MCP reader is treated as hostile. On the dedicated `_meta` database it may
-- execute NO user-defined function/procedure at all: even SECURITY INVOKER code can
-- perform external effects with caller-supplied credentials. Trigger functions do
-- not require caller EXECUTE, so stripping these grants does not affect the internal
-- append-only/recovery triggers. Re-assert for existing and future functions.
REVOKE EXECUTE ON ALL ROUTINES IN SCHEMA pgb_audit FROM PUBLIC, pgb_audit_reader;
-- Function EXECUTE is granted to PUBLIC by PostgreSQL's *global* built-in
-- default. A per-schema default REVOKE cannot subtract that global grant, so
-- revoke it at the same scope first. This is intentionally database-wide for
-- the dedicated `_meta` database; doctor rejects any later reachable user code.
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM pgb_audit_reader;
ALTER DEFAULT PRIVILEGES IN SCHEMA pgb_audit REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA pgb_audit REVOKE EXECUTE ON FUNCTIONS FROM pgb_audit_reader;

-- Dedicated `_meta` confinement: the hostile MCP reader must not create persistent
-- or temporary objects. PostgreSQL 14 grants CREATE on `public` and every supported
-- major grants TEMPORARY through PUBLIC by default, so revoke those database-wide
-- defaults here. This migration is for the standalone `_meta` database; do not apply
-- it to an application database that depends on those PUBLIC grants.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
DO $$
DECLARE
  namespace_name name;
BEGIN
  -- Re-applying this migration is the supported ACL drift correction. Remove
  -- every direct privilege the hostile credential may have accumulated anywhere
  -- in this dedicated database before granting back the one intended read
  -- surface below. Ownership cannot be revoked and remains a blocking doctor
  -- finding that requires explicit operator repair.
  FOR namespace_name IN
    SELECT nspname
    FROM pg_namespace
    WHERE nspname !~ '^pg_temp_'
      AND nspname !~ '^pg_toast_temp_'
  LOOP
    EXECUTE format(
      'REVOKE ALL PRIVILEGES ON SCHEMA %I FROM pgb_audit_reader',
      namespace_name
    );
    EXECUTE format(
      'REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA %I FROM pgb_audit_reader',
      namespace_name
    );
    EXECUTE format(
      'REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA %I FROM pgb_audit_reader',
      namespace_name
    );
    EXECUTE format(
      'REVOKE ALL PRIVILEGES ON ALL ROUTINES IN SCHEMA %I FROM pgb_audit_reader',
      namespace_name
    );
  END LOOP;
  EXECUTE format(
    'REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC',
    current_database()
  );
  EXECUTE format(
    'REVOKE CREATE, TEMPORARY ON DATABASE %I FROM pgb_audit_reader',
    current_database()
  );
END
$$;

-- (a) The writer role: USAGE on the schema + INSERT + SELECT on the table. NO UPDATE,
--     NO DELETE, NO TRUNCATE — append-only even for the writer.
GRANT USAGE ON SCHEMA pgb_audit TO pgb_audit_writer;
GRANT INSERT, SELECT ON pgb_audit.audit_log TO pgb_audit_writer;
-- The writer reads the head (last seq + record_hash) to chain the next row, hence SELECT.
-- It needs the sequence-less table's identity, so nothing else is required.

-- (b) The reader role: USAGE on the schema + SELECT on the table — and that is ALL. This
--     is the role the agent-facing pgb-mcp `get_audit` connects as, so the agent process
--     holds a credential that can READ only the audit tail, can execute no user code,
--     and can NEVER write/forge it. This assumes a dedicated `_meta` database. We
--     re-assert the SELECT grant AND explicitly REVOKE every write privilege every run so
--     the read-only posture is drift-corrected and auditable line-by-line.
GRANT USAGE ON SCHEMA pgb_audit TO pgb_audit_reader;
GRANT SELECT ON pgb_audit.audit_log TO pgb_audit_reader;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
  ON pgb_audit.audit_log FROM pgb_audit_reader;

-- Recovery writer access is deliberately separate from the audit-tail reader. The
-- writer may append a recovery row, read it for an operator revert, and update ONLY
-- state/receipt columns. The trigger above independently protects the inverse payload.
GRANT INSERT, SELECT ON pgb_audit.write_recovery TO pgb_audit_writer;
GRANT UPDATE (state, applied_at, reverted_at, last_error)
  ON pgb_audit.write_recovery TO pgb_audit_writer;
REVOKE DELETE, TRUNCATE ON pgb_audit.write_recovery FROM pgb_audit_writer;
GRANT INSERT, SELECT ON pgb_audit.write_revert_approval TO pgb_audit_writer;
REVOKE UPDATE, DELETE, TRUNCATE ON pgb_audit.write_revert_approval
  FROM pgb_audit_writer;

REVOKE ALL ON pgb_audit.write_recovery FROM pgb_audit_reader;
REVOKE ALL ON pgb_audit.write_revert_approval FROM pgb_audit_reader;

-- (c) THE KEY REVOKE: the audited principal cannot write/rewrite the audit table.
--     REVOKE of a never-granted privilege is a harmless no-op; we issue it explicitly so
--     the guarantee is auditable line-by-line and drift-corrected on every re-apply.
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON pgb_audit.audit_log FROM pgb_agent;
REVOKE ALL ON pgb_audit.write_recovery FROM pgb_agent;
REVOKE ALL ON pgb_audit.write_revert_approval FROM pgb_agent;
REVOKE ALL ON SCHEMA pgb_audit FROM pgb_agent;
-- The agent gets NO grant back on this schema. It cannot even read other principals'
-- audit rows from here (default-deny); read access for forensics is a separate,
-- audited path (the MCP `get_audit` tool), not direct table access by the agent.

COMMIT;

-- =====================================================================================
-- Done. pgb_audit.audit_log is append-only (grants + trigger), written ONLY by
-- pgb_audit_writer, readable by the SELECT-ONLY pgb_audit_reader (the agent-facing
-- `get_audit` credential — read but never forge), and the audited principal pgb_agent is
-- REVOKEd from INSERT/UPDATE/DELETE — it "cannot write audit" (SPEC §3/§4/§10.9). The
-- The Rust `_meta` sink (crates/audit/src/pg.rs) INSERTs as the writer role and reads
-- rows back for `verify_chain()`. The local file/HMAC Development Anchor is separate
-- from this schema and does not provide independent retention.
-- =====================================================================================
