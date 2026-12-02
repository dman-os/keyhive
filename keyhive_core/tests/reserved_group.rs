//! A group founded under an identity reserved ahead of time.

use future_form::Sendable;
use keyhive_core::{
    principal::group::id::GroupId,
    test_utils::{TestContext, TestResult as Result},
};
use keyhive_crypto::identifier::Identifier;
use keyline::{
    contract::Keyline,
    power::Power::{Admin, Edit},
};
use nonempty::nonempty;

#[tokio::test]
async fn a_reserved_identity_becomes_the_group_id_and_can_root_a_document() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;

    let reserved = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
    let expected = GroupId::from(Identifier::from(&reserved));
    let group = alice
        .generate_group_with_reserved_signer(reserved, alice.admin_roots(vec![]))
        .await?;
    assert_eq!(group, expected, "the reserved key's identity is the id");
    assert_eq!(
        alice
            .reachable_members(group)
            .await?
            .get(&alice.id().into()),
        Some(&Admin)
    );

    // the identity, known before the founding, roots a document founded after it
    let doc = alice
        .generate_doc_with_roots(vec![(expected.into(), Edit)], nonempty![[7u8; 32]])
        .await?;
    assert_eq!(
        alice.reachable_members(doc).await?.get(&alice.id().into()),
        Some(&Edit),
        "the founder reaches the document through the reserved group"
    );
    Ok(())
}

#[tokio::test]
async fn founding_a_reserved_group_again_signs_the_same_edges_and_changes_nothing() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;

    let reserved = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
    let roots = alice.admin_roots(vec![]);
    let group = alice
        .generate_group_with_reserved_signer(reserved.clone(), roots.clone())
        .await?;
    let members = alice.reachable_members(group).await?;
    let certificates = Keyline::<Sendable>::certificates(alice.keyline())
        .await?
        .value
        .len();

    let again = alice
        .generate_group_with_reserved_signer(reserved, roots)
        .await?;
    assert_eq!(again, group, "a retry is the first attempt's group");
    assert_eq!(alice.reachable_members(group).await?, members);
    assert_eq!(
        Keyline::<Sendable>::certificates(alice.keyline())
            .await?
            .value
            .len(),
        certificates,
        "the same key and roots sign the same root edges, so nothing new is stored"
    );
    Ok(())
}
