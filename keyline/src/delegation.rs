//! Delegations: signed edges granting a power level over a subject.

use crate::{power::Power, revocation::RevocationId};
use alloc::vec::Vec;
use keyhive_codec::{
    error::DecodeError,
    traits::{Decode, Encode},
};
use keyhive_crypto::{
    digest::Digest,
    identifier::Identifier,
    signable::{Kind, Kinded},
};

/// An edge in the authority graph.
///
/// Reads: _the issuer asserts that `audience` may exercise `power` over
/// `subject`_. The issuer is whoever signs it, carried in the signed envelope
/// ([`Verified::issuer`](keyhive_crypto::verified::Verified::issuer)), not in
/// the payload. The edge rides the issuer's own standing over `subject`:
/// `audience` receives `min(power, issuer's effective power over subject)`.
/// The edge can be live only while the issuer has standing over `subject`;
/// revocations narrow that further (see [`crate::revocation::Revocation`]).
///
/// Anyone may issue a delegation over any subject. Issuing needs no Admin;
/// Admin matters for revocation reach.
///
/// # `citation`
///
/// Certificates are content-addressed, so an issuer re-issuing an identical
/// delegation produces the same digest: the same certificate. `citation` lets a
/// delegation identical to a revoked one be re-issued with a fresh digest. It
/// names the revocation the issuer is re-issuing past, and evaluation ignores
/// it. Absent means first issuance. When several revocations name the same
/// delegation, any of them serves. For why it names a revocation, and why not
/// a random nonce, see `design/keyline/alternatives.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Delegation {
    /// The key the delegation is issued to.
    pub audience: Identifier,

    /// Scope: which subject's routes this edge may participate in. A role key
    /// here is membership in that role. A delegation the subject itself signs
    /// is a root edge: the subject grounding its own authority, which the evaluator treats like any other
    /// edge because every subject stands at `Admin` over itself by axiom.
    pub subject: Identifier,

    /// Requested level; clamped by the issuer's own level, never raised.
    pub power: Power,

    /// The revocation this delegation is re-issued past. Ignored by evaluation.
    pub citation: Option<Digest<RevocationId>>,

    /// The founder a root edge names: the key whose first CGKA operation starts the
    /// subject's history. Only a root edge (issued by the subject, about itself) is read for
    /// it, and the claim is signed by the subject's own key, so it cannot be forged; it grants
    /// the founder nothing. Absent on every other delegation, whose encoding it leaves
    /// untouched.
    pub founder: Option<Identifier>,
}

impl Delegation {
    /// A first issuance: `audience` may exercise `power` over `subject`, with no
    /// `citation`. Whoever signs it is the issuer.
    pub fn new(audience: Identifier, subject: Identifier, power: Power) -> Self {
        Delegation {
            audience,
            subject,
            power,
            citation: None,
            founder: None,
        }
    }

    /// This root edge names `founder` as the key that starts the subject's history.
    pub fn founded_by(self, founder: Identifier) -> Self {
        Delegation {
            founder: Some(founder),
            ..self
        }
    }

    /// Re-issue this delegation past a revocation, giving it a fresh hash.
    pub fn reissue(self, citation: Digest<RevocationId>) -> Self {
        Delegation {
            citation: Some(citation),
            ..self
        }
    }
}

impl Kinded for Delegation {
    const KIND: Kind = Kind::DELEGATION;
    const VERSION: u8 = 0;
}

// Layout: audience ‖ subject ‖ power ‖ flags ‖ citation? ‖ founder?
// Placeholder until the bespoke codec lands; see design/keyline/implementation.md.
//
// `flags` is `0` (neither), `1` (a citation), `2` (a founder) or `3` (both). A delegation with
// no founder encodes as it did before the founder existed, so its digest is unchanged.

/// Encoded length with neither optional field.
const BASE_LEN: usize = Identifier::LEN * 2 + 1 + 1;

const HAS_CITATION: u8 = 1;
const HAS_FOUNDER: u8 = 2;

impl Encode for Delegation {
    fn encode_into(&self, out: &mut Vec<u8>) {
        self.audience.encode_into(out);
        self.subject.encode_into(out);
        self.power.encode_into(out);
        let flags = if self.citation.is_some() { HAS_CITATION } else { 0 }
            | if self.founder.is_some() { HAS_FOUNDER } else { 0 };
        out.push(flags);
        if let Some(citation) = &self.citation {
            out.extend_from_slice(citation.as_slice());
        }
        if let Some(founder) = &self.founder {
            founder.encode_into(out);
        }
    }
}

impl Decode for Delegation {
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() < BASE_LEN {
            return Err(DecodeError::UnexpectedEnd);
        }

        let (ids, rest) = bytes.split_at(Identifier::LEN * 2);
        let audience = Identifier::decode_field(&ids[..Identifier::LEN], "audience")?;
        let subject = Identifier::decode_field(&ids[Identifier::LEN..], "subject")?;
        let power = Power::decode(&rest[..1])?;

        let flags = rest[1];
        if flags & !(HAS_CITATION | HAS_FOUNDER) != 0 {
            return Err(DecodeError::InvalidTag(flags));
        }
        let mut tail = &rest[2..];
        let citation = if flags & HAS_CITATION != 0 {
            if tail.len() < Digest::<RevocationId>::LEN {
                return Err(DecodeError::UnexpectedEnd);
            }
            let (raw, after) = tail.split_at(Digest::<RevocationId>::LEN);
            tail = after;
            let raw: [u8; Digest::<RevocationId>::LEN] =
                raw.try_into().expect("split at the digest's length");
            Some(Digest::from(raw))
        } else {
            None
        };
        let founder = if flags & HAS_FOUNDER != 0 {
            if tail.len() < Identifier::LEN {
                return Err(DecodeError::UnexpectedEnd);
            }
            let (raw, after) = tail.split_at(Identifier::LEN);
            tail = after;
            Some(Identifier::decode_field(raw, "founder")?)
        } else {
            None
        };
        if !tail.is_empty() {
            return Err(DecodeError::TrailingBytes);
        }

        Ok(Delegation {
            audience,
            subject,
            power,
            citation,
            founder,
        })
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for Delegation {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let citation: Option<[u8; Digest::<RevocationId>::LEN]> = u.arbitrary()?;
        Ok(Delegation {
            audience: u.arbitrary()?,
            subject: u.arbitrary()?,
            power: u.arbitrary()?,
            citation: citation.map(Digest::from),
            founder: u.arbitrary()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::id;
    use alloc::string::String;

    #[test]
    fn citation_changes_hash_and_nothing_else() {
        let d = Delegation::new(id(2), id(3), Power::Edit);
        let r = d.reissue(Digest::from([9u8; 32]));
        assert_eq!(
            (r.audience, r.subject, r.power),
            (d.audience, d.subject, d.power)
        );
        assert_ne!(
            Digest::of(&id(1), &d.encode()),
            Digest::of(&id(1), &r.encode())
        );
    }

    #[test]
    fn encoded_lengths() {
        let d = Delegation::new(id(2), id(3), Power::Read);
        assert_eq!(d.encode().len(), BASE_LEN);
        assert_eq!(
            d.reissue(Digest::from([0u8; 32])).encode().len(),
            BASE_LEN + Digest::<RevocationId>::LEN
        );
        let founded = d.founded_by(id(4));
        assert_eq!(founded.encode().len(), BASE_LEN + Identifier::LEN);
        assert_eq!(
            founded.reissue(Digest::from([0u8; 32])).encode().len(),
            BASE_LEN + Digest::<RevocationId>::LEN + Identifier::LEN
        );
    }

    /// A delegation with no founder encodes as it did before the field existed, and a founder
    /// changes the digest: a founded root edge is a different statement.
    #[test]
    fn a_founder_is_part_of_the_statement() {
        let d = Delegation::new(id(2), id(3), Power::Edit);
        let founded = d.founded_by(id(4));
        assert_ne!(
            Digest::of(&id(3), &d.encode()),
            Digest::of(&id(3), &founded.encode())
        );
        assert_eq!(Delegation::decode(founded.encode().as_bytes()), Ok(founded));
        let both = founded.reissue(Digest::from([6u8; 32]));
        assert_eq!(Delegation::decode(both.encode().as_bytes()), Ok(both));
    }

    #[test]
    fn rejects_non_canonical() {
        let d = Delegation::new(id(2), id(3), Power::Read);
        let mut bytes = d.encode().into_bytes();

        // trailing byte after an absent `citation`
        bytes.push(0);
        assert_eq!(Delegation::decode(&bytes), Err(DecodeError::TrailingBytes));
        bytes.pop();

        // bad flags
        let last = bytes.len() - 1;
        bytes[last] = 4;
        assert_eq!(Delegation::decode(&bytes), Err(DecodeError::InvalidTag(4)));

        // bad power tag
        bytes[last] = 0;
        bytes[last - 1] = 7;
        assert_eq!(Delegation::decode(&bytes), Err(DecodeError::InvalidTag(7)));

        // present tag with too few bytes (restore a valid `power` first)
        bytes[last - 1] = Power::Read as u8;
        bytes[last] = 1;
        assert_eq!(Delegation::decode(&bytes), Err(DecodeError::UnexpectedEnd));

        // present tag with one byte too many
        let mut long = d.reissue(Digest::from([5u8; 32])).encode().into_bytes();
        long.push(0);
        assert_eq!(Delegation::decode(&long), Err(DecodeError::TrailingBytes));

        // truncated
        assert_eq!(
            Delegation::decode(&bytes[..10]),
            Err(DecodeError::UnexpectedEnd)
        );
    }

    #[test]
    #[cfg(feature = "arbitrary")]
    fn codec_laws() {
        bolero::check!()
            .with_arbitrary::<Delegation>()
            .for_each(|d| {
                let encoded = d.encode();
                let decoded = Delegation::decode(encoded.as_bytes()).expect("round trip");
                assert_eq!(&decoded, d);
            });
    }

    /// Pins the wire encoding of one fixed delegation, and its digest when
    /// `id(1)` issues it. Changing the codec, the version or the kind must
    /// change this test on purpose.
    #[test]
    fn known_answer() {
        let hex =
            |bytes: &[u8]| -> String { bytes.iter().map(|b| alloc::format!("{b:02x}")).collect() };
        let d = Delegation::new(id(2), id(3), Power::Edit);
        assert_eq!(
            hex(d.encode().as_bytes()),
            "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394\
             ed4928c628d1c2c6eae90338905995612959273a5c63f93636c14614ac8737d1\
             4500"
        );
        assert_eq!(
            hex(Digest::of(&id(1), &d.encode()).as_slice()),
            "e1ee04162147ce5f19a3c1635496c7eb22cd9b4ef9430b266973ad6535416145"
        );
    }
}
