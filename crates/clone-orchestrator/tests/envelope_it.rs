//! Real-Postgres adversarial coverage for the deliberately tiny certified-write
//! envelope. Every negative case calls both catalog-backed certification gates
//! and proves that neither gate executed the candidate statement.

mod common;

use common::{base_pgurl, create_seeded_db, drop_db, it_enabled};
use pgb_clone_orchestrator::{
    ApplyConn, PgApplyConn, PgRehearsal, Rehearsal, WriteKind, dry_run, propose,
};
use pgb_core::{PkTuple, PkValue, SystemClock};
use postgres::Client;

fn relation_fingerprint(client: &mut Client, relation: &str) -> String {
    client
        .query_one(
            &format!(
                "SELECT COALESCE(jsonb_agg(to_jsonb(row_value) ORDER BY id), \
                 '[]'::jsonb)::text FROM {relation} AS row_value"
            ),
            &[],
        )
        .expect("read relation fingerprint")
        .get(0)
}

fn assert_refused_at_both_gates(
    client: &mut Client,
    statement: &str,
    where_sql: &str,
    kind: WriteKind,
    relation: &str,
) {
    let clock = SystemClock::new();
    let rehearsal_reason = {
        let mut rehearsal = PgRehearsal::new(client, &clock).with_self_determined_gate(true);
        rehearsal.certify_apply_shape(statement, kind, relation)
    };
    let Some(rehearsal_reason) = rehearsal_reason else {
        panic!("rehearsal gate accepted out-of-envelope statement: {statement}");
    };
    assert!(
        !rehearsal_reason.trim().is_empty(),
        "rehearsal refusal must explain itself for: {statement}"
    );

    let apply_error = {
        let mut apply = PgApplyConn::new(client, statement, where_sql);
        apply.certified_target(kind, relation).err()
    };
    let Some(apply_error) = apply_error else {
        panic!("apply gate accepted out-of-envelope statement: {statement}");
    };
    assert!(
        !apply_error.to_string().trim().is_empty(),
        "apply refusal must explain itself for: {statement}"
    );
}

fn assert_refused_without_mutation(
    client: &mut Client,
    statement: &str,
    where_sql: &str,
    kind: WriteKind,
    relation: &str,
    observed_relations: &[&str],
) {
    let before: Vec<String> = observed_relations
        .iter()
        .map(|observed| relation_fingerprint(client, observed))
        .collect();
    assert_refused_at_both_gates(client, statement, where_sql, kind, relation);
    let after: Vec<String> = observed_relations
        .iter()
        .map(|observed| relation_fingerprint(client, observed))
        .collect();
    assert_eq!(
        after, before,
        "a rejected statement must never mutate: {statement}"
    );
}

fn assert_allowed_without_mutation(
    client: &mut Client,
    statement: &str,
    where_sql: &str,
    kind: WriteKind,
    relation: &str,
    expected_keys: &[i64],
) {
    let before = relation_fingerprint(client, relation);
    let clock = SystemClock::new();
    let proposal = propose(statement, None, &clock);
    let blast_radius = {
        let mut rehearsal = PgRehearsal::new(client, &clock).with_self_determined_gate(true);
        dry_run(&proposal, &mut rehearsal, &clock)
            .unwrap_or_else(|error| panic!("grant-bound rehearsal refused `{statement}`: {error}"))
    };
    let expected: Vec<PkTuple> = expected_keys
        .iter()
        .map(|key| PkTuple::single(PkValue::Int(*key)))
        .collect();
    assert_eq!(
        blast_radius.affected.exact_pk_set_by_table[relation], expected,
        "approval receives the actual typed key set observed by rehearsal"
    );
    {
        let mut apply = PgApplyConn::new(client, statement, where_sql);
        apply
            .certified_target(kind, relation)
            .unwrap_or_else(|error| {
                panic!("apply gate refused certified-envelope statement `{statement}`: {error}")
            });
    }
    assert_eq!(
        relation_fingerprint(client, relation),
        before,
        "certification must inspect, not execute: {statement}"
    );
}

#[test]
fn refuses_nonordinary_foreign_partitioned_and_inherited_relations() {
    if !it_enabled() {
        eprintln!("[skip] set PG_BRAKES_IT=1 to run certified-envelope integration tests");
        return;
    }
    let (admin, dbname, mut client) = create_seeded_db(&base_pgurl(), "envelope_relation_kind");
    client
        .batch_execute(
            r#"
            CREATE TABLE public.envelope_canary(
                id int PRIMARY KEY,
                payload text NOT NULL
            );
            INSERT INTO public.envelope_canary VALUES (1, 'untouched');

            CREATE TABLE public.view_base(
                id int PRIMARY KEY,
                payload text NOT NULL
            );
            INSERT INTO public.view_base VALUES (1, 'before');
            CREATE VIEW public.view_target AS
                SELECT id, payload FROM public.view_base;

            CREATE FOREIGN DATA WRAPPER envelope_dummy_fdw NO HANDLER NO VALIDATOR;
            CREATE SERVER envelope_dummy_server
                FOREIGN DATA WRAPPER envelope_dummy_fdw;
            CREATE FOREIGN TABLE public.foreign_target(
                id int,
                payload text
            ) SERVER envelope_dummy_server;

            CREATE TABLE public.partition_target(
                id int PRIMARY KEY,
                payload text NOT NULL
            ) PARTITION BY RANGE (id);
            CREATE TABLE public.partition_target_p0
                PARTITION OF public.partition_target FOR VALUES FROM (0) TO (100);
            INSERT INTO public.partition_target VALUES (1, 'before');

            CREATE TABLE public.inherited_parent(
                id int PRIMARY KEY,
                payload text NOT NULL
            );
            CREATE TABLE public.inherited_child()
                INHERITS (public.inherited_parent);
            ALTER TABLE public.inherited_child ADD PRIMARY KEY (id);
            INSERT INTO public.inherited_parent VALUES (1, 'parent-before');
            INSERT INTO public.inherited_child VALUES (2, 'child-before');
            "#,
        )
        .unwrap();

    assert_refused_without_mutation(
        &mut client,
        "UPDATE public.view_target SET payload = 'changed' WHERE id = 1",
        "id = 1",
        WriteKind::Update,
        "public.view_target",
        &["public.view_base"],
    );
    // The dummy FDW cannot be scanned, so the independent canary proves that
    // both gates remained catalog-only while rejecting the foreign relkind.
    assert_refused_without_mutation(
        &mut client,
        "DELETE FROM public.foreign_target WHERE id = 1",
        "id = 1",
        WriteKind::Delete,
        "public.foreign_target",
        &["public.envelope_canary"],
    );
    assert_refused_without_mutation(
        &mut client,
        "UPDATE public.partition_target SET payload = 'changed' WHERE id = 1",
        "id = 1",
        WriteKind::Update,
        "public.partition_target",
        &["public.partition_target"],
    );
    assert_refused_without_mutation(
        &mut client,
        "UPDATE public.inherited_parent SET payload = 'changed' WHERE id = 1",
        "id = 1",
        WriteKind::Update,
        "public.inherited_parent",
        &["public.inherited_parent"],
    );
    assert_refused_without_mutation(
        &mut client,
        "DELETE FROM public.inherited_child WHERE id = 2",
        "id = 2",
        WriteKind::Delete,
        "public.inherited_child",
        &["public.inherited_child"],
    );

    drop(client);
    drop_db(&admin, &dbname);
}

#[test]
fn refuses_user_code_dependencies_triggers_rules_indexes_and_rls_before_execution() {
    if !it_enabled() {
        eprintln!("[skip] set PG_BRAKES_IT=1 to run certified-envelope integration tests");
        return;
    }
    let (admin, dbname, mut client) = create_seeded_db(&base_pgurl(), "envelope_side_effects");
    client
        .batch_execute(
            r#"
            CREATE TABLE public.envelope_effects(
                id int GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                payload text NOT NULL
            );

            CREATE TABLE public.trigger_target(
                id int PRIMARY KEY,
                payload text NOT NULL
            );
            INSERT INTO public.trigger_target VALUES (1, 'before');
            CREATE FUNCTION public.envelope_trigger_effect() RETURNS trigger
            LANGUAGE plpgsql AS $$
            BEGIN
                INSERT INTO public.envelope_effects(payload) VALUES ('trigger-fired');
                RETURN NEW;
            END;
            $$;
            CREATE TRIGGER envelope_user_trigger
                AFTER UPDATE ON public.trigger_target
                FOR EACH ROW EXECUTE FUNCTION public.envelope_trigger_effect();

            CREATE TABLE public.rule_target(
                id int PRIMARY KEY,
                payload text NOT NULL
            );
            INSERT INTO public.rule_target VALUES (1, 'before');
            CREATE RULE envelope_user_rule AS
                ON UPDATE TO public.rule_target
                DO ALSO INSERT INTO public.envelope_effects(payload) VALUES ('rule-fired');

            CREATE TABLE public.rls_target(
                id int PRIMARY KEY,
                payload text NOT NULL
            );
            INSERT INTO public.rls_target VALUES (1, 'before');
            ALTER TABLE public.rls_target ENABLE ROW LEVEL SECURITY;
            CREATE POLICY envelope_rls_policy ON public.rls_target
                USING (true) WITH CHECK (true);

            CREATE SEQUENCE public.envelope_side_effect_seq;
            CREATE FUNCTION public.envelope_check_effect(value text) RETURNS boolean
            VOLATILE LANGUAGE plpgsql AS $$
            BEGIN
                PERFORM nextval('public.envelope_side_effect_seq');
                RETURN true;
            END;
            $$;
            CREATE TABLE public.check_target(
                id int PRIMARY KEY,
                payload text NOT NULL,
                CHECK (public.envelope_check_effect(payload))
            );
            INSERT INTO public.check_target VALUES (1, 'before');

            CREATE FUNCTION public.envelope_index_effect(value text) RETURNS text
            IMMUTABLE LANGUAGE plpgsql AS $$
            BEGIN
                PERFORM nextval('public.envelope_side_effect_seq');
                RETURN value;
            END;
            $$;
            CREATE TABLE public.expression_index_target(
                id int PRIMARY KEY,
                payload text NOT NULL
            );
            INSERT INTO public.expression_index_target VALUES (1, 'before');
            CREATE INDEX expression_side_effect_idx ON public.expression_index_target
                ((public.envelope_index_effect(payload)));

            CREATE TABLE public.secondary_index_target(
                id int PRIMARY KEY,
                payload text NOT NULL UNIQUE
            );
            INSERT INTO public.secondary_index_target VALUES (1, 'before');
            "#,
        )
        .unwrap();

    assert_refused_without_mutation(
        &mut client,
        "UPDATE public.trigger_target SET payload = 'changed' WHERE id = 1",
        "id = 1",
        WriteKind::Update,
        "public.trigger_target",
        &["public.trigger_target", "public.envelope_effects"],
    );
    assert_refused_without_mutation(
        &mut client,
        "UPDATE public.rule_target SET payload = 'changed' WHERE id = 1",
        "id = 1",
        WriteKind::Update,
        "public.rule_target",
        &["public.rule_target", "public.envelope_effects"],
    );
    assert_refused_without_mutation(
        &mut client,
        "DELETE FROM public.rls_target WHERE id = 1",
        "id = 1",
        WriteKind::Delete,
        "public.rls_target",
        &["public.rls_target"],
    );
    let sequence_before: i64 = client
        .query_one(
            "SELECT last_value FROM public.envelope_side_effect_seq",
            &[],
        )
        .unwrap()
        .get(0);
    assert_refused_without_mutation(
        &mut client,
        "UPDATE public.check_target SET payload = 'changed' WHERE id = 1",
        "id = 1",
        WriteKind::Update,
        "public.check_target",
        &["public.check_target"],
    );
    assert_refused_without_mutation(
        &mut client,
        "UPDATE public.expression_index_target SET payload = 'changed' WHERE id = 1",
        "id = 1",
        WriteKind::Update,
        "public.expression_index_target",
        &["public.expression_index_target"],
    );
    assert_refused_without_mutation(
        &mut client,
        "UPDATE public.secondary_index_target SET payload = 'changed' WHERE id = 1",
        "id = 1",
        WriteKind::Update,
        "public.secondary_index_target",
        &["public.secondary_index_target"],
    );
    let sequence_after: i64 = client
        .query_one(
            "SELECT last_value FROM public.envelope_side_effect_seq",
            &[],
        )
        .unwrap()
        .get(0);
    assert_eq!(
        sequence_after, sequence_before,
        "catalog refusal happens before CHECK/index user code can advance a sequence"
    );

    drop(client);
    drop_db(&admin, &dbname);
}

#[test]
fn refuses_generated_identity_and_both_directions_of_cascade_relationships() {
    if !it_enabled() {
        eprintln!("[skip] set PG_BRAKES_IT=1 to run certified-envelope integration tests");
        return;
    }
    let (admin, dbname, mut client) = create_seeded_db(&base_pgurl(), "envelope_recovery_shape");
    client
        .batch_execute(
            r#"
            CREATE TABLE public.generated_target(
                id int PRIMARY KEY,
                payload text NOT NULL,
                payload_length int GENERATED ALWAYS AS (length(payload)) STORED
            );
            INSERT INTO public.generated_target(id, payload) VALUES (1, 'before');

            CREATE TABLE public.identity_target(
                id int GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                payload text NOT NULL
            );
            INSERT INTO public.identity_target(payload) VALUES ('before');

            CREATE TABLE public.cascade_parent(
                id int PRIMARY KEY,
                payload text NOT NULL
            );
            CREATE TABLE public.cascade_hub(
                id int PRIMARY KEY,
                parent_id int NOT NULL REFERENCES public.cascade_parent(id)
                    ON UPDATE CASCADE ON DELETE CASCADE,
                payload text NOT NULL
            );
            CREATE TABLE public.cascade_leaf(
                id int PRIMARY KEY,
                hub_id int NOT NULL REFERENCES public.cascade_hub(id)
                    ON UPDATE CASCADE ON DELETE CASCADE,
                payload text NOT NULL
            );
            INSERT INTO public.cascade_parent VALUES (1, 'parent-before');
            INSERT INTO public.cascade_hub VALUES (10, 1, 'hub-before');
            INSERT INTO public.cascade_leaf VALUES (100, 10, 'leaf-before');

            CREATE TABLE public.setnull_parent(
                id int PRIMARY KEY,
                payload text NOT NULL
            );
            CREATE TABLE public.setnull_child(
                id int PRIMARY KEY,
                parent_id int REFERENCES public.setnull_parent(id) ON DELETE SET NULL
            );
            INSERT INTO public.setnull_parent VALUES (1, 'before');
            INSERT INTO public.setnull_child VALUES (10, 1);
            "#,
        )
        .unwrap();

    assert_refused_without_mutation(
        &mut client,
        "DELETE FROM public.generated_target WHERE id = 1",
        "id = 1",
        WriteKind::Delete,
        "public.generated_target",
        &["public.generated_target"],
    );
    assert_refused_without_mutation(
        &mut client,
        "DELETE FROM public.identity_target WHERE id = 1",
        "id = 1",
        WriteKind::Delete,
        "public.identity_target",
        &["public.identity_target"],
    );
    // Referenced by a CASCADE FK: the target is on the inbound side.
    assert_refused_without_mutation(
        &mut client,
        "DELETE FROM public.cascade_parent WHERE id = 1",
        "id = 1",
        WriteKind::Delete,
        "public.cascade_parent",
        &[
            "public.cascade_parent",
            "public.cascade_hub",
            "public.cascade_leaf",
        ],
    );
    // Owns a CASCADE FK: the target is on the outbound side.
    assert_refused_without_mutation(
        &mut client,
        "UPDATE public.cascade_leaf SET payload = 'changed' WHERE id = 100",
        "id = 100",
        WriteKind::Update,
        "public.cascade_leaf",
        &["public.cascade_leaf"],
    );
    assert_refused_without_mutation(
        &mut client,
        "DELETE FROM public.setnull_parent WHERE id = 1",
        "id = 1",
        WriteKind::Delete,
        "public.setnull_parent",
        &["public.setnull_parent", "public.setnull_child"],
    );
    assert_refused_without_mutation(
        &mut client,
        "UPDATE public.setnull_child SET parent_id = 1 WHERE id = 10",
        "id = 10",
        WriteKind::Update,
        "public.setnull_child",
        &["public.setnull_child"],
    );

    drop(client);
    drop_db(&admin, &dbname);
}

#[test]
fn exact_pk_predicates_and_literal_assignments_are_the_only_accepted_sql_shape() {
    if !it_enabled() {
        eprintln!("[skip] set PG_BRAKES_IT=1 to run certified-envelope integration tests");
        return;
    }
    let (admin, dbname, mut client) = create_seeded_db(&base_pgurl(), "envelope_sql_shape");
    client
        .batch_execute(
            r#"
            CREATE TABLE public.envelope_target(
                id int PRIMARY KEY,
                payload text NOT NULL,
                other text NOT NULL
            );
            INSERT INTO public.envelope_target VALUES
                (1, 'one', 'other-one'),
                (2, 'two', 'other-two'),
                (3, 'three', 'other-three');

            CREATE TABLE public.uncapturable_target(
                id int PRIMARY KEY,
                document jsonb NOT NULL
            );
            INSERT INTO public.uncapturable_target VALUES (1, '{"before": true}');
            "#,
        )
        .unwrap();

    assert_refused_without_mutation(
        &mut client,
        "UPDATE public.uncapturable_target SET document = '{}' WHERE id = 1",
        "id = 1",
        WriteKind::Update,
        "public.uncapturable_target",
        &["public.uncapturable_target"],
    );

    let rejected = [
        (
            "UPDATE public.envelope_target SET payload = 'range' WHERE id > 1",
            "id > 1",
            WriteKind::Update,
        ),
        (
            "DELETE FROM public.envelope_target WHERE id % 2 = 0",
            "id % 2 = 0",
            WriteKind::Delete,
        ),
        (
            "UPDATE public.envelope_target SET payload = 'function' WHERE abs(id) = 1",
            "abs(id) = 1",
            WriteKind::Update,
        ),
        (
            "DELETE FROM public.envelope_target WHERE id IN \
             (SELECT id FROM public.envelope_target WHERE id = 1)",
            "id IN (SELECT id FROM public.envelope_target WHERE id = 1)",
            WriteKind::Delete,
        ),
        (
            "UPDATE public.envelope_target SET payload = other WHERE id = 1",
            "id = 1",
            WriteKind::Update,
        ),
        (
            "UPDATE public.envelope_target SET payload = payload || '-changed' WHERE id = 1",
            "id = 1",
            WriteKind::Update,
        ),
        (
            "UPDATE public.envelope_target SET payload = upper('changed') WHERE id = 1",
            "id = 1",
            WriteKind::Update,
        ),
        (
            "UPDATE public.envelope_target SET payload = (SELECT 'changed') WHERE id = 1",
            "id = 1",
            WriteKind::Update,
        ),
    ];
    for (statement, where_sql, kind) in rejected {
        assert_refused_without_mutation(
            &mut client,
            statement,
            where_sql,
            kind,
            "public.envelope_target",
            &["public.envelope_target"],
        );
    }

    assert_allowed_without_mutation(
        &mut client,
        "UPDATE public.envelope_target SET payload = 'literal' WHERE id = 1",
        "id = 1",
        WriteKind::Update,
        "public.envelope_target",
        &[1],
    );
    assert_allowed_without_mutation(
        &mut client,
        "DELETE FROM public.envelope_target WHERE id IN (1, 2)",
        "id IN (1, 2)",
        WriteKind::Delete,
        "public.envelope_target",
        &[1, 2],
    );

    drop(client);
    drop_db(&admin, &dbname);
}
