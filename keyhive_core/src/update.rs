//! What a membership write produced: the Keyline certificates it inserted,
//! the CGKA adds and removes it issued for each local document whose
//! readers those certificates changed.

use crate::content::heads::ContentHeads;
use beekem::operation::CgkaOperation;
use keyhive_content::reference::ContentRef;
use keyhive_crypto::verified::Verified;
use crate::principal::{document::AddMemberError, group::RevokeMemberError, membered::id::MemberedId};
use crate::certificate::KeylineStorageError;
use crate::store::HydrateError;
use keyhive_crypto::identifier::Identifier;
use keyline::{delegation::Delegation, power::Power, revocation::Revocation};
use std::sync::Arc;

/// What [`Keyhive::add_member`](crate::keyhive::Keyhive::add_member) produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddMemberUpdate {
    /// The delegation granting the new member its power.
    pub delegation: Arc<Verified<Delegation>>,

    /// The CGKA operations issued for each local document whose readers
    /// this write changed.
    pub cgka_ops: Vec<Verified<CgkaOperation>>,
}

/// What [`Keyhive::add_member_to_each`](crate::keyhive::Keyhive::add_member_to_each) produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddMembersUpdate {
    /// One delegation for each resource, in the order given.
    pub delegations: Vec<Arc<Verified<Delegation>>>,

    /// The CGKA operations issued for each local document whose readers
    /// this write changed.
    pub cgka_ops: Vec<Verified<CgkaOperation>>,
}

/// What [`Keyhive::revoke_member`](crate::keyhive::Keyhive::revoke_member) produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeMemberUpdate<T: ContentRef> {
    pub(crate) revocations: Vec<Arc<Verified<Revocation<ContentHeads<T>>>>>,
    pub(crate) redelegations: Vec<Arc<Verified<Delegation>>>,
    pub(crate) cgka_ops: Vec<Verified<CgkaOperation>>,
}

impl<T: ContentRef> RevokeMemberUpdate<T> {
    /// A revocation of every delegation from the resource to the member that
    /// the writer could revoke.
    pub fn revocations(&self) -> &[Arc<Verified<Revocation<ContentHeads<T>>>>] {
        &self.revocations
    }

    /// Adoption: delegations from the revoker that keep the members the
    /// revoked member had admitted.
    pub fn redelegations(&self) -> &[Arc<Verified<Delegation>>] {
        &self.redelegations
    }

    /// The CGKA operations issued for each local document whose readers
    /// this write changed.
    pub fn cgka_ops(&self) -> &[Verified<CgkaOperation>] {
        &self.cgka_ops
    }
}

/// One change of a [`Keyhive::apply_membership_batch`](crate::keyhive::Keyhive::apply_membership_batch).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MembershipChange {
    /// As [`Keyhive::add_member`](crate::keyhive::Keyhive::add_member).
    Add {
        to_add: Identifier,
        resource: MemberedId,
        can: Power,
    },
    /// As [`Keyhive::revoke_member`](crate::keyhive::Keyhive::revoke_member).
    Revoke {
        to_revoke: Identifier,
        resource: MemberedId,
        retain_all_other_members: bool,
    },
}

/// What [`Keyhive::apply_membership_batch`](crate::keyhive::Keyhive::apply_membership_batch)
/// produced: everything its changes signed, inserted as one batch, and the CGKA operations the
/// one reconciliation issued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembershipBatchUpdate<T: ContentRef> {
    /// The delegation of each [`MembershipChange::Add`], in order.
    pub delegations: Vec<Arc<Verified<Delegation>>>,
    /// The revocations of every [`MembershipChange::Revoke`], in order.
    pub revocations: Vec<Arc<Verified<Revocation<ContentHeads<T>>>>>,
    /// The adoptions of the revocations that retained other members.
    pub redelegations: Vec<Arc<Verified<Delegation>>>,
    /// The CGKA operations issued for each local document whose readers the batch changed.
    pub cgka_ops: Vec<Verified<CgkaOperation>>,
}

/// Why a membership batch was refused: the change that was, and why. Nothing was inserted
/// unless the error is a failure of the insert itself.
#[derive(Debug, thiserror::Error)]
pub enum MembershipBatchError<E: core::error::Error + 'static> {
    /// The change at `at` was refused as an add.
    #[error("change {at}: {error}")]
    Add {
        at: usize,
        error: AddMemberError<E>,
    },
    /// The change at `at` was refused as a revocation.
    #[error("change {at}: {error}")]
    Revoke {
        at: usize,
        error: RevokeMemberError<E>,
    },
    /// Loading from the store failed while reconciling.
    #[error(transparent)]
    Hydrate(#[from] HydrateError),
    /// The store failed while inserting.
    #[error(transparent)]
    KeylineStorage(#[from] KeylineStorageError<E>),
}
