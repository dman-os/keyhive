//! A document's root edges name its founder (a claim signed by the document's own key), and the
//! first CGKA operation is authorized iff its signer is that founder and, in the certificates the
//! operation cites, the founder reaches a root audience at `Edit` or above. A member that is not
//! the founder, or a founder below `Edit`, cannot start the history; a founder revoked after the
//! fact keeps the genesis it was entitled to.

use keyhive_core::{
    principal::{
        document::{id::DocumentId, GenerateDocError},
        individual::{op::KeyOp, IndividualState},
    },
    test_utils::{make_simple_keyhive, Hive, TestResult},
};
use keyhive_crypto::identifier::Identifier;
use keyline::power::Power::{Edit, Read};
use nonempty::nonempty;

/// Make `who` known to `observer`, so it can be named and added.
async fn learn(observer: &Hive, who: &Hive) -> Identifier {
    let prekey = who.expand_prekeys().await.expect("prekeys expand");
    let indie = IndividualState::new(KeyOp::Add(prekey));
    let id = indie.id();
    observer.register_individual(indie).await;
    id.into()
}

/// What `from` knows of what `to` may see, delivered to `to`.
async fn deliver(from: &Hive, to: &Hive) -> TestResult<()> {
    to.ingest_event_table(from.events_for_agent(to.id()).await?)
        .await?;
    Ok(())
}

/// Alice founds a role and adds Bob to it at `power`; Bob learns of the role and of Alice.
async fn role_with_member(power: keyline::power::Power) -> TestResult<(Hive, Hive, Identifier)> {
    let alice = make_simple_keyhive().await?;
    let bob = make_simple_keyhive().await?;
    let bob_id = learn(&alice, &bob).await;
    learn(&bob, &alice).await;
    let role = alice.generate_group(vec![]).await?;
    alice.add_member(bob_id, role, power).await?;
    deliver(&alice, &bob).await?;
    Ok((alice, bob, role.into()))
}

async fn history_of(observer: &Hive, doc: DocumentId) -> usize {
    observer
        .cgka_ops_for_doc(&doc)
        .await
        .map_or(0, |ops| ops.len())
}

/// An `Edit` member of the role founds a document rooted only in the role, starts its
/// history, and the role's administrator accepts that history.
#[tokio::test]
async fn an_edit_member_founds_and_starts_a_history() -> TestResult<()> {
    let (alice, bob, role) = role_with_member(Edit).await?;

    let doc = bob
        .generate_doc_with_roots(vec![(role, Edit)], nonempty![[0u8; 32]])
        .await?;
    assert!(bob
        .cgka_members_for(doc)
        .await?
        .is_some_and(|members| members.contains(&bob.id())));

    deliver(&bob, &alice).await?;
    assert!(
        history_of(&alice, doc).await > 0,
        "the administrator holds the genesis the Edit member signed"
    );
    Ok(())
}

/// A founder is not its document's Admin: nothing in the root edges grants it anything.
#[tokio::test]
async fn the_founder_claim_grants_the_founder_nothing() -> TestResult<()> {
    let (_alice, bob, role) = role_with_member(Edit).await?;
    let doc = bob
        .generate_doc_with_roots(vec![(role, Edit)], nonempty![[0u8; 32]])
        .await?;
    let members = bob.reachable_members(doc).await?;
    assert_eq!(members.get(&role), Some(&Edit));
    assert!(
        members
            .values()
            .all(|power| *power < keyline::power::Power::Admin),
        "nobody holds Admin: {members:?}"
    );
    Ok(())
}

/// A founder whose reach of the root is below `Edit` is refused at founding.
#[tokio::test]
async fn a_founder_below_edit_is_refused_at_founding() -> TestResult<()> {
    let (_alice, bob, role) = role_with_member(Read).await?;
    let result = bob
        .generate_doc_with_roots(vec![(role, Edit)], nonempty![[0u8; 32]])
        .await;
    assert!(
        matches!(result, Err(GenerateDocError::OwnerCannotStartHistory)),
        "{result:?}"
    );
    Ok(())
}

/// Revoking the founder after the genesis does not invalidate it: the first operation is judged
/// over the certificates it cites, which predate the revocation.
#[tokio::test]
async fn a_later_revocation_of_the_founder_keeps_the_genesis_it_was_entitled_to() -> TestResult<()>
{
    let (alice, bob, role) = role_with_member(Edit).await?;
    let doc = bob
        .generate_doc_with_roots(vec![(role, Edit)], nonempty![[0u8; 32]])
        .await?;

    alice
        .revoke_member(
            bob.id(),
            true,
            keyhive_core::principal::group::id::GroupId::from(role),
        )
        .await?;
    deliver(&bob, &alice).await?;
    assert!(
        history_of(&alice, doc).await > 0,
        "the genesis the founder was entitled to stands after its revocation"
    );
    Ok(())
}
