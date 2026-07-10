//! Adversarial real-Postgres coverage for catalog-derived row identity.

mod common;

use common::{base_pgurl, create_seeded_db, drop_db, it_enabled};
use pgb_clone_orchestrator::apply::{ApplyConn, ApplyError, ForwardResult};
use pgb_clone_orchestrator::revert::{RevertError, revert};
use pgb_clone_orchestrator::{
    PgApplyConn, PgRehearsal, PgRevertConn, PitrConfig, Rehearsal, WriteKind, dry_run,
    guarded_apply, propose,
};
use pgb_core::inverse::InversePlanBuilder;
use pgb_core::{InverseKind, InverseRow, NoopBarrier, SystemClock, WriteCap};

fn inverse_for(relation: &str, forward: &ForwardResult) -> pgb_core::InversePlan {
    let mut builder = InversePlanBuilder::new(relation, InverseKind::for_update())
        .row_identity(relation, forward.target_identity.clone());
    for row in &forward.written {
        builder = builder.push_row(
            InverseRow::new(row.pk.clone(), row.before_image.clone())
                .with_after_image(row.after_image.clone()),
        );
    }
    builder.build()
}

#[test]
fn schema_drop_and_recreate_after_rehearsal_fails_catalog_identity_closed() {
    if !it_enabled() {
        eprintln!("[skip] set PG_BRAKES_IT=1 to run catalog identity integration tests");
        return;
    }
    let (admin, dbname, mut client) =
        create_seeded_db(&base_pgurl(), "identity_drop_recreate_after_rehearsal");
    client
        .batch_execute(
            "CREATE TABLE public.identity_catalog_target(\
                 user_id int PRIMARY KEY, payload text NOT NULL); \
             INSERT INTO public.identity_catalog_target VALUES (1, 'one'), (2, 'two');",
        )
        .unwrap();

    let sql = "UPDATE public.identity_catalog_target SET payload = 'changed' \
               WHERE user_id IN (1, 2)";
    let clock = SystemClock::new();
    let proposal = propose(sql, Some(2), &clock);
    let blast_radius = {
        let mut rehearsal = PgRehearsal::new(&mut client, &clock).with_self_determined_gate(true);
        dry_run(&proposal, &mut rehearsal, &clock).expect("original relation rehearses")
    };
    let rehearsed_oid = blast_radius
        .target_identity
        .as_ref()
        .and_then(|identity| identity.relation_oid())
        .expect("rehearsal binds the relation OID");

    client
        .batch_execute(
            "DROP TABLE public.identity_catalog_target; \
             CREATE TABLE public.identity_catalog_target(\
                 user_id int PRIMARY KEY, payload text NOT NULL); \
             INSERT INTO public.identity_catalog_target VALUES \
                 (1, 'replacement-one'), (2, 'replacement-two');",
        )
        .unwrap();

    let error = {
        let mut apply = PgApplyConn::new(&mut client, sql, "user_id IN (1, 2)");
        guarded_apply(
            &proposal.id,
            WriteKind::Update,
            "public.identity_catalog_target",
            &blast_radius,
            WriteCap::new(u64::MAX, u64::MAX),
            PitrConfig::disabled(),
            &mut apply,
            &NoopBarrier::new(),
            &clock,
        )
        .expect_err("same-name replacement relation must not consume the rehearsal grant")
    };
    assert!(
        matches!(error, ApplyError::InvalidGrant(ref reason) if reason.contains("catalog identity drift")),
        "{error:?}"
    );
    let replacement_oid: u32 = client
        .query_one(
            "SELECT 'public.identity_catalog_target'::regclass::oid",
            &[],
        )
        .unwrap()
        .get(0);
    assert_ne!(
        rehearsed_oid, replacement_oid,
        "test must create a new relation"
    );
    let rows: Vec<(i32, String)> = client
        .query(
            "SELECT user_id, payload FROM public.identity_catalog_target ORDER BY user_id",
            &[],
        )
        .unwrap()
        .into_iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    assert_eq!(
        rows,
        vec![(1, "replacement-one".into()), (2, "replacement-two".into())],
        "catalog drift refusal occurs before candidate mutation"
    );

    drop(client);
    drop_db(&admin, &dbname);
}

#[test]
fn revert_cas_refuses_later_row_change_and_rolls_back_other_restores() {
    if !it_enabled() {
        eprintln!("[skip] set PG_BRAKES_IT=1 to run catalog identity integration tests");
        return;
    }
    let (admin, dbname, mut client) =
        create_seeded_db(&base_pgurl(), "identity_revert_later_row_change");
    client
        .batch_execute(
            "CREATE TABLE public.identity_cas_target(\
                 user_id int PRIMARY KEY, payload text NOT NULL); \
             INSERT INTO public.identity_cas_target VALUES (1, 'one'), (2, 'two');",
        )
        .unwrap();

    let sql = "UPDATE public.identity_cas_target SET payload = 'applied' \
               WHERE user_id IN (1, 2)";
    let mut apply = PgApplyConn::new(&mut client, sql, "user_id IN (1, 2)");
    let target = apply
        .certified_target(WriteKind::Update, "public.identity_cas_target")
        .unwrap();
    apply.begin(5_000).unwrap();
    let forward = apply
        .apply_forward(WriteKind::Update, &target, &[])
        .unwrap();
    let inverse = inverse_for("public.identity_cas_target", &forward);
    apply.commit().unwrap();

    client
        .execute(
            "UPDATE public.identity_cas_target SET payload = 'later-legitimate-change' \
             WHERE user_id = 1",
            &[],
        )
        .unwrap();
    let mut revert_conn = PgRevertConn::new(&mut client);
    let error = revert(&inverse, &mut revert_conn).unwrap_err();
    assert!(
        matches!(
            error,
            RevertError::CardinalityMismatch {
                expected: 2,
                actual: 1,
                ..
            }
        ),
        "{error:?}"
    );
    let rows: Vec<(i32, String)> = client
        .query(
            "SELECT user_id, payload FROM public.identity_cas_target ORDER BY user_id",
            &[],
        )
        .unwrap()
        .into_iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    assert_eq!(
        rows,
        vec![(1, "later-legitimate-change".into()), (2, "applied".into()),],
        "CAS protects the later change and rollback undoes the partial restore of row 2"
    );

    drop(client);
    drop_db(&admin, &dbname);
}

#[test]
fn non_id_pk_with_duplicate_non_pk_id_applies_and_reverts_by_actual_key() {
    if !it_enabled() {
        eprintln!("[skip] set PG_BRAKES_IT=1 to run catalog identity integration tests");
        return;
    }
    let (admin, dbname, mut client) =
        create_seeded_db(&base_pgurl(), "identity_non_id_duplicate_id");
    client
        .batch_execute(
            "CREATE TABLE public.identity_target(\
                 user_id int PRIMARY KEY, id int NOT NULL, payload text NOT NULL); \
             INSERT INTO public.identity_target VALUES (1, 7, 'one'), (2, 7, 'two');",
        )
        .unwrap();

    // A trailing line comment used to swallow a textually appended RETURNING
    // clause. Capture now modifies the parsed AST, so both rows must still be
    // present in Recovery Material.
    let sql = "UPDATE public.identity_target SET payload = 'changed' \
               WHERE user_id IN (1, 2) -- RETURNING capture must not be swallowed";
    let mut apply = PgApplyConn::new(&mut client, sql, "user_id IN (1, 2)");
    let target = apply
        .certified_target(WriteKind::Update, "public.identity_target")
        .expect("catalog certifies actual user_id PK");
    assert_eq!(target.key_column(), "user_id");
    apply.begin(5_000).unwrap();
    let forward = apply
        .apply_forward(WriteKind::Update, &target, &[])
        .unwrap();
    assert_eq!(
        forward.written.len(),
        2,
        "line comment cannot hide RETURNING"
    );
    for row in &forward.written {
        let columns: Vec<&str> = row
            .before_image
            .iter()
            .map(|(column, _)| column.as_str())
            .collect();
        assert_eq!(
            columns,
            vec!["user_id", "id", "payload"],
            "UPDATE recovery material is a full-row pre-image"
        );
    }
    let inverse = inverse_for("public.identity_target", &forward);
    apply.commit().unwrap();

    let changed: Vec<(i32, String)> = client
        .query(
            "SELECT user_id, payload FROM public.identity_target ORDER BY user_id",
            &[],
        )
        .unwrap()
        .into_iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    assert_eq!(changed, vec![(1, "changed".into()), (2, "changed".into())]);

    let mut revert_conn = PgRevertConn::new(&mut client);
    revert(&inverse, &mut revert_conn).expect("revert uses user_id, never duplicate id");
    let restored: Vec<(i32, String)> = client
        .query(
            "SELECT user_id, payload FROM public.identity_target ORDER BY user_id",
            &[],
        )
        .unwrap()
        .into_iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    assert_eq!(restored, vec![(1, "one".into()), (2, "two".into())]);

    drop(client);
    drop_db(&admin, &dbname);
}

#[test]
fn revert_refuses_a_missing_update_target_and_rolls_back_partial_restore() {
    if !it_enabled() {
        eprintln!("[skip] set PG_BRAKES_IT=1 to run catalog identity integration tests");
        return;
    }
    let (admin, dbname, mut client) =
        create_seeded_db(&base_pgurl(), "identity_revert_missing_row");
    client
        .batch_execute(
            "CREATE TABLE public.identity_restore_target(\
                 user_id int PRIMARY KEY, payload text NOT NULL); \
             INSERT INTO public.identity_restore_target VALUES (1, 'one'), (2, 'two');",
        )
        .unwrap();

    let sql = "UPDATE public.identity_restore_target SET payload = 'changed' \
               WHERE user_id IN (1, 2)";
    let mut apply = PgApplyConn::new(&mut client, sql, "user_id IN (1, 2)");
    let target = apply
        .certified_target(WriteKind::Update, "public.identity_restore_target")
        .unwrap();
    apply.begin(5_000).unwrap();
    let forward = apply
        .apply_forward(WriteKind::Update, &target, &[])
        .unwrap();
    let inverse = inverse_for("public.identity_restore_target", &forward);
    apply.commit().unwrap();

    client
        .execute(
            "DELETE FROM public.identity_restore_target WHERE user_id = 1",
            &[],
        )
        .unwrap();
    let mut revert_conn = PgRevertConn::new(&mut client);
    let error = revert(&inverse, &mut revert_conn).unwrap_err();
    assert!(
        matches!(
            error,
            RevertError::CardinalityMismatch {
                expected: 2,
                actual: 1,
                ..
            }
        ),
        "{error:?}"
    );
    let remaining: Vec<(i32, String)> = client
        .query(
            "SELECT user_id, payload FROM public.identity_restore_target ORDER BY user_id",
            &[],
        )
        .unwrap()
        .into_iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    assert_eq!(
        remaining,
        vec![(2, "changed".into())],
        "the partial restore of user_id=2 was rolled back"
    );

    drop(client);
    drop_db(&admin, &dbname);
}

#[test]
fn mixed_case_quoted_pk_round_trips_and_pk_mutation_is_refused_pre_txn() {
    if !it_enabled() {
        eprintln!("[skip] set PG_BRAKES_IT=1 to run catalog identity integration tests");
        return;
    }
    let (admin, dbname, mut client) = create_seeded_db(&base_pgurl(), "identity_quoted_mixed_case");
    client
        .batch_execute(
            "CREATE TABLE public.mixed_identity(\
                 \"UserID\" int PRIMARY KEY, id int NOT NULL, \
                 \"PayloadValue\" text NOT NULL); \
             INSERT INTO public.mixed_identity VALUES (1, 9, 'one'), (2, 9, 'two');",
        )
        .unwrap();

    let mutation = "UPDATE public.mixed_identity SET \"UserID\" = 10 WHERE \"UserID\" = 1";
    let clock = SystemClock::new();
    {
        let mut rehearsal = PgRehearsal::new(&mut client, &clock);
        let reason = rehearsal
            .certify_apply_shape(mutation, WriteKind::Update, "public.mixed_identity")
            .expect("dry-run certification refuses a PK mutation");
        assert!(reason.contains("primary-key mutation"), "{reason}");
    }
    let mut refused = PgApplyConn::new(&mut client, mutation, "\"UserID\" = 1");
    let error = refused
        .certified_target(WriteKind::Update, "public.mixed_identity")
        .unwrap_err();
    assert!(
        error.to_string().contains("primary-key mutation"),
        "{error}"
    );
    drop(refused);
    let unchanged: i32 = client
        .query_one(
            "SELECT count(*)::int FROM public.mixed_identity WHERE \"UserID\" = 1",
            &[],
        )
        .unwrap()
        .get(0);
    assert_eq!(unchanged, 1, "PK mutation was refused before a txn opened");

    let sql = "UPDATE public.mixed_identity SET \"PayloadValue\" = 'changed' \
               WHERE \"UserID\" IN (1, 2)";
    let mut apply = PgApplyConn::new(&mut client, sql, "\"UserID\" IN (1, 2)");
    let target = apply
        .certified_target(WriteKind::Update, "public.mixed_identity")
        .unwrap();
    assert_eq!(target.key_column(), "UserID");
    assert_eq!(target.key_sql(), "\"UserID\"");
    apply.begin(5_000).unwrap();
    let forward = apply
        .apply_forward(WriteKind::Update, &target, &[])
        .unwrap();
    let inverse = inverse_for("public.mixed_identity", &forward);
    apply.commit().unwrap();

    let mut revert_conn = PgRevertConn::new(&mut client);
    revert(&inverse, &mut revert_conn).expect("quoted key survives recovery material");
    let restored: Vec<(i32, String)> = client
        .query(
            "SELECT \"UserID\", \"PayloadValue\" FROM public.mixed_identity ORDER BY \"UserID\"",
            &[],
        )
        .unwrap()
        .into_iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    assert_eq!(restored, vec![(1, "one".into()), (2, "two".into())]);

    drop(client);
    drop_db(&admin, &dbname);
}
