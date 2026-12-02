//! Founding with explicit root edges: each root names its audience and its
//! power, and the founder is a root only if listed.

use keyhive_core::{
    principal::{
        document::GenerateDocError,
        individual::{op::KeyOp, IndividualState},
    },
    test_utils::{make_simple_keyhive, Hive, TestResult},
};
use keyhive_crypto::identifier::Identifier;
use keyline::power::Power::{Admin, Edit, Read};
use nonempty::nonempty;

/// Make `who` known to `observer`, so it can be named as a root.
async fn learn(observer: &Hive, who: &Hive) -> Identifier {
    let prekey = who.expand_prekeys().await.expect("prekeys expand");
    let indie = IndividualState::new(KeyOp::Add(prekey));
    let id = indie.id();
    observer.register_individual(indie).await;
    id.into()
}

#[tokio::test]
async fn a_document_rooted_at_edit_has_no_admin_anywhere() -> TestResult<()> {
    let alice = make_simple_keyhive().await?;
    // The founder administers the role, so it reaches the document through the
    // role although it is not a root audience itself.
    let role = alice.generate_group(vec![]).await?;
    let doc = alice
        .generate_doc_with_roots(vec![(role.into(), Edit)], nonempty![[0u8; 32]])
        .await?;

    let members = alice.reachable_members(doc).await?;
    assert_eq!(members.get(&role.into()), Some(&Edit));
    assert_eq!(
        members.get(&alice.id().into()),
        Some(&Edit),
        "the founder reads and writes through the role, capped at Edit"
    );
    assert!(
        members.values().all(|power| *power < Admin),
        "nobody holds Admin over the document: {members:?}"
    );
    assert!(
        alice
            .cgka_members_for(doc)
            .await?
            .is_some_and(|members| members.contains(&alice.id())),
        "the founder is in the document's CGKA group"
    );
    Ok(())
}

#[tokio::test]
async fn a_role_is_founded_with_the_admin_the_caller_names() -> TestResult<()> {
    let alice = make_simple_keyhive().await?;
    let bob = make_simple_keyhive().await?;
    let bob_id = learn(&alice, &bob).await;

    let role = alice
        .generate_group_with_roots(vec![(bob_id, Admin)])
        .await?;

    let members = alice.reachable_members(role).await?;
    assert_eq!(members.get(&bob_id), Some(&Admin), "the named admin");
    assert_eq!(
        members.get(&alice.id().into()),
        None,
        "the founder is not a root, so it holds nothing"
    );
    assert_eq!(members.len(), 1);
    Ok(())
}

#[tokio::test]
async fn the_admin_roots_helper_reproduces_the_default_shape() -> TestResult<()> {
    let alice = make_simple_keyhive().await?;
    let team = alice.generate_group(vec![]).await?;

    let roots = alice.admin_roots(vec![team.into()]);
    assert_eq!(
        roots,
        vec![(alice.id().into(), Admin), (team.into(), Admin)]
    );

    let by_helper = alice
        .generate_doc_with_roots(roots, nonempty![[0u8; 32]])
        .await?;
    let by_default = alice
        .generate_doc(vec![team.into()], nonempty![[0u8; 32]])
        .await?;
    assert_eq!(
        alice.reachable_members(by_helper).await?,
        alice.reachable_members(by_default).await?,
    );
    assert_eq!(
        alice
            .reachable_members(by_default)
            .await?
            .get(&alice.id().into()),
        Some(&Admin)
    );
    Ok(())
}

/// A founder with no read power over the roots cannot found a document: the
/// CGKA group needs its first member to hold the secret that starts it.
#[tokio::test]
async fn a_founder_who_cannot_read_the_roots_cannot_found_a_document() -> TestResult<()> {
    let alice = make_simple_keyhive().await?;
    let bob = make_simple_keyhive().await?;
    let bob_id = learn(&alice, &bob).await;
    let bobs_role = alice
        .generate_group_with_roots(vec![(bob_id, Admin)])
        .await?;

    let result = alice
        .generate_doc_with_roots(vec![(bobs_role.into(), Edit)], nonempty![[0u8; 32]])
        .await;
    assert!(
        matches!(result, Err(GenerateDocError::OwnerCannotRead)),
        "{result:?}"
    );
    Ok(())
}

/// A founder that reaches the document at Edit through a role it does not
/// administer starts the history: the root edges name it as the founder, and it
/// reaches a root audience at Edit.
#[tokio::test]
async fn a_founder_who_reaches_a_root_audience_at_edit_starts_the_history() -> TestResult<()> {
    let alice = make_simple_keyhive().await?;
    // Alice is the role's only root, at Edit: she reads and writes through it,
    // but does not administer it.
    let role = alice
        .generate_group_with_roots(vec![(alice.id().into(), Edit)])
        .await?;

    let doc = alice
        .generate_doc_with_roots(vec![(role.into(), Edit)], nonempty![[0u8; 32]])
        .await?;
    assert!(alice
        .cgka_members_for(doc)
        .await?
        .is_some_and(|members| members.contains(&alice.id())));
    Ok(())
}

/// A founder whose reach of the roots is below Edit is refused rather than
/// founding a document its peers would reject: whether it only reads through
/// the role, or the root edge itself is below Edit.
#[tokio::test]
async fn a_founder_below_edit_is_refused() -> TestResult<()> {
    let alice = make_simple_keyhive().await?;
    let reads_only = alice
        .generate_group_with_roots(vec![(alice.id().into(), Read)])
        .await?;
    let result = alice
        .generate_doc_with_roots(vec![(reads_only.into(), Edit)], nonempty![[0u8; 32]])
        .await;
    assert!(
        matches!(result, Err(GenerateDocError::OwnerCannotStartHistory)),
        "a founder that reaches the role at Read: {result:?}"
    );

    let administered = alice.generate_group(vec![]).await?;
    let result = alice
        .generate_doc_with_roots(vec![(administered.into(), Read)], nonempty![[0u8; 32]])
        .await;
    assert!(
        matches!(result, Err(GenerateDocError::OwnerCannotStartHistory)),
        "a root edge at Read: {result:?}"
    );
    Ok(())
}

#[tokio::test]
async fn the_founder_is_a_root_audience_only_if_listed() -> TestResult<()> {
    let alice = make_simple_keyhive().await?;
    let doc = alice
        .generate_doc_with_roots(vec![(alice.id().into(), Edit)], nonempty![[0u8; 32]])
        .await?;
    let members = alice.reachable_members(doc).await?;
    assert_eq!(members.get(&alice.id().into()), Some(&Edit));
    assert_eq!(members.len(), 1);
    Ok(())
}

/// The ADR 073 shape: a document rooted in a role at `Edit`, plus the founder
/// as a root audience at `Edit`. Nobody holds Admin, and the founder starts
/// the history as a root audience, whatever its power.
#[tokio::test]
async fn an_edit_root_audience_founds_a_document_nobody_administers() -> TestResult<()> {
    let alice = make_simple_keyhive().await?;
    let bob = make_simple_keyhive().await?;
    let bob_id = learn(&alice, &bob).await;
    let drawer = alice
        .generate_group_with_roots(vec![(bob_id, Admin)])
        .await?;

    let doc = alice
        .generate_doc_with_roots(
            vec![(drawer.into(), Edit), (alice.id().into(), Edit)],
            nonempty![[0u8; 32]],
        )
        .await?;

    let members = alice.reachable_members(doc).await?;
    assert_eq!(members.get(&alice.id().into()), Some(&Edit));
    assert!(
        members.values().all(|power| *power < Admin),
        "nobody holds Admin over the document: {members:?}"
    );
    assert!(alice
        .cgka_members_for(doc)
        .await?
        .is_some_and(|members| members.contains(&alice.id())));
    Ok(())
}
