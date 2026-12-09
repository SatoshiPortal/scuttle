//! Evidence for the global cosigners of a directly refreshed hArk VTXO.

use std::collections::{BTreeMap, BTreeSet};

use bitcoin::{BlockHash, OutPoint, Transaction};
use bitcoin::hashes::{sha256, Hash, HashEngine};
use bitcoin::secp256k1::{schnorr, Keypair, Message, PublicKey, XOnlyPublicKey};

use super::{Full, VtxoValidationError};
use super::genesis::GenesisTransition;
use crate::{Vtxo, VtxoId, SECP};

/// The session commitment and output receipts emitted by one standalone signer.
/// Output receipts are indexed by the tweaked output key they authenticate.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RefreshSignerEvidence {
	pub identity: PublicKey,
	pub session: PublicKey,
	pub nonce_digest: sha256::Hash,
	pub identity_signature: schnorr::Signature,
	pub session_signature: schnorr::Signature,
	pub output_receipts: BTreeMap<XOnlyPublicKey, schnorr::Signature>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RefreshProofV1 {
	pub chain: BlockHash,
	pub attempt: sha256::Hash,
	pub coordinator: PublicKey,
	pub anchor: OutPoint,
	pub signers: Vec<RefreshSignerEvidence>,
	/// The captain authenticates the complete roster it issued for this funding outpoint.
	pub roster_signature: schnorr::Signature,
}

#[derive(Debug, thiserror::Error)]
pub enum RefreshProofError {
	#[error("refresh proof is for a different chain, funding outpoint or VTXO")]
	WrongAnchor,
	#[error("expected a direct hArk refresh with at least one signed internal node")]
	WrongPath,
	#[error("duplicate or non-external signer key")]
	InvalidSigner,
	#[error("invalid roster signature, session commitment or output receipt")]
	InvalidSignature,
	#[error("signer did not cover the entire VTXO path")]
	MissingParticipation,
	#[error(transparent)]
	InvalidVtxo(#[from] VtxoValidationError),
}

fn tagged_engine(tag: &str) -> sha256::HashEngine {
	let tag = sha256::Hash::hash(tag.as_bytes());
	let mut e = sha256::Hash::engine();
	e.input(tag.as_byte_array());
	e.input(tag.as_byte_array());
	e
}

impl RefreshSignerEvidence {
	/// Verify the portable reservation against the expected attempt and coordinator.
	pub fn verify_binding(
		&self, chain: BlockHash, attempt: sha256::Hash, coordinator: PublicKey,
	) -> Result<(), RefreshProofError> {
		let id_x = self.identity.x_only_public_key().0;
		let sess_x = self.session.x_only_public_key().0;
		let coord_x = coordinator.x_only_public_key().0;
		if id_x == sess_x || id_x == coord_x || sess_x == coord_x {
			return Err(RefreshProofError::InvalidSigner);
		}
		let mut e = tagged_engine("snot/refresh/session/v1");
		e.input(chain.as_byte_array());
		e.input(attempt.as_byte_array());
		e.input(&coordinator.serialize());
		e.input(&self.identity.serialize());
		e.input(&self.session.serialize());
		e.input(self.nonce_digest.as_byte_array());
		let msg = Message::from_digest(sha256::Hash::from_engine(e).to_byte_array());
		for (signature, pk) in [(&self.identity_signature, self.identity), (&self.session_signature, self.session)] {
			SECP.verify_schnorr(signature, &msg, &pk.x_only_public_key().0)
				.map_err(|_| RefreshProofError::InvalidSignature)?;
		}
		Ok(())
	}

	fn verify_output(&self, key: XOnlyPublicKey) -> Result<(), RefreshProofError> {
		let signature = self.output_receipts.get(&key).ok_or(RefreshProofError::MissingParticipation)?;
		let mut e = tagged_engine("snot/attestation/output-key/v1");
		e.input(&key.serialize());
		let msg = Message::from_digest(sha256::Hash::from_engine(e).to_byte_array());
		SECP.verify_schnorr(signature, &msg, &self.identity.x_only_public_key().0)
			.map_err(|_| RefreshProofError::InvalidSignature)
	}
}

impl RefreshProofV1 {
	/// Issue the roster in stable session-key order. Receipts are left outside
	/// the roster signature so they can be delivered per wallet path.
	pub fn issue(
		chain: BlockHash, attempt: sha256::Hash, coordinator: PublicKey, anchor: OutPoint,
		mut signers: Vec<RefreshSignerEvidence>, server: &Keypair,
	) -> Self {
		signers.sort_unstable_by_key(|s| s.session.serialize());
		let msg = Self::roster_message(chain, attempt, coordinator, anchor, &signers);
		let roster_signature = SECP.sign_schnorr_with_aux_rand(&msg, server, &rand::random());
		Self { chain, attempt, coordinator, anchor, signers, roster_signature }
	}

	fn roster_message(
		chain: BlockHash, attempt: sha256::Hash, coordinator: PublicKey, anchor: OutPoint,
		signers: &[RefreshSignerEvidence],
	) -> Message {
		let mut e = tagged_engine("bark/refresh/roster/v1");
		e.input(chain.as_byte_array());
		e.input(attempt.as_byte_array());
		e.input(&coordinator.serialize());
		e.input(anchor.txid.as_byte_array());
		e.input(&anchor.vout.to_le_bytes());
		e.input(&(signers.len() as u64).to_le_bytes());
		for signer in signers {
			e.input(&signer.identity.serialize());
			e.input(&signer.session.serialize());
			e.input(signer.nonce_digest.as_byte_array());
		}
		Message::from_digest(sha256::Hash::from_engine(e).to_byte_array())
	}

	/// Unique internal Taproot output keys on one directly refreshed wallet path.
	pub fn output_keys(vtxo: &Vtxo<Full>) -> Result<BTreeSet<XOnlyPublicKey>, RefreshProofError> {
		let (leaf, ancestors) = vtxo.genesis.items.split_last().ok_or(RefreshProofError::WrongPath)?;
		if ancestors.is_empty() || !matches!(leaf.transition,
			GenesisTransition::HashLockedCosigned(_) | GenesisTransition::HashLockedCosigned_v0(_)
		) { return Err(RefreshProofError::WrongPath); }
		let mut keys = BTreeSet::new();
		for item in ancestors {
			let GenesisTransition::Cosigned(ref node) = item.transition else { return Err(RefreshProofError::WrongPath); };
			keys.insert(node.input_taproot(vtxo.server_pubkey(), vtxo.expiry_height()).output_key().to_x_only_public_key());
		}
		Ok(keys)
	}

	/// Return the distinct external identities proven on the entire path.
	/// The wallet supplies its locally recorded output ID and trusted chain
	/// anchor and evaluates the returned identities against its own policy.
	pub fn verify(
		&self, chain: BlockHash, expected_vtxo: VtxoId, vtxo: &Vtxo<Full>, funding: &Transaction,
	) -> Result<BTreeSet<XOnlyPublicKey>, RefreshProofError> {
		if self.chain != chain || vtxo.id() != expected_vtxo || self.anchor != vtxo.chain_anchor()
			|| funding.compute_txid() != self.anchor.txid
		{
			return Err(RefreshProofError::WrongAnchor);
		}
		let msg = Self::roster_message(self.chain, self.attempt, self.coordinator, self.anchor, &self.signers);
		SECP.verify_schnorr(&self.roster_signature, &msg, &vtxo.server_pubkey().x_only_public_key().0)
			.map_err(|_| RefreshProofError::InvalidSignature)?;
		vtxo.validate(funding)?;
		let (leaf, ancestors) = vtxo.genesis.items.split_last().ok_or(RefreshProofError::WrongPath)?;
		if ancestors.is_empty() || !matches!(leaf.transition,
			GenesisTransition::HashLockedCosigned(_) | GenesisTransition::HashLockedCosigned_v0(_)
		) {
			return Err(RefreshProofError::WrongPath);
		}
		let mut used = BTreeSet::from([
			self.coordinator.x_only_public_key().0, vtxo.server_pubkey().x_only_public_key().0,
		]);
		if let Some(key) = vtxo.user_pubkey() {
			used.insert(key.x_only_public_key().0);
		}
		let mut verified = BTreeSet::new();
		let mut sessions = BTreeSet::new();
		if self.signers.is_empty() {
			return Err(RefreshProofError::MissingParticipation);
		}
		for signer in &self.signers {
			let id = signer.identity.x_only_public_key().0;
			if !used.insert(id) || !used.insert(signer.session.x_only_public_key().0) {
				return Err(RefreshProofError::InvalidSigner);
			}
			sessions.insert(signer.session);
			verified.insert(id);
		}
		let mut checked_outputs = BTreeSet::new();
		for item in ancestors {
			let GenesisTransition::Cosigned(ref node) = item.transition else {
				return Err(RefreshProofError::WrongPath);
			};
			let output_key = node.input_taproot(vtxo.server_pubkey(), vtxo.expiry_height()).output_key().to_x_only_public_key();
			let mut covered = BTreeSet::new();
			for pk in &node.pubkeys {
				if sessions.contains(pk) && !covered.insert(*pk) {
					return Err(RefreshProofError::InvalidSigner);
				}
			}
			if covered.len() != sessions.len() { return Err(RefreshProofError::MissingParticipation); }
			checked_outputs.insert(output_key);
		}
		for signer in &self.signers {
			signer.verify_binding(self.chain, self.attempt, self.coordinator)?;
			for key in &checked_outputs { signer.verify_output(*key)?; }
		}
		Ok(verified)
	}
}

/// A wallet's local trust policy. Keys are compared as BIP340 verification keys.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(try_from = "ConfiguredRefreshCosigners")]
pub struct RefreshCosignerPolicy {
	minimum: u16,
	identities: BTreeSet<XOnlyPublicKey>,
}

#[derive(Deserialize)]
struct ConfiguredRefreshCosigners {
	minimum: u16,
	identities: Vec<String>,
}

impl TryFrom<ConfiguredRefreshCosigners> for RefreshCosignerPolicy {
	type Error = &'static str;

	fn try_from(value: ConfiguredRefreshCosigners) -> Result<Self, Self::Error> {
		let keys = value.identities.iter().map(|k| Self::parse_identity(k)).collect::<Result<_, _>>()?;
		Self::new(value.minimum, keys)
	}
}

impl RefreshCosignerPolicy {
	/// Accept daemon-published compressed identities and BIP340 x-only identities.
	pub fn parse_identity(value: &str) -> Result<XOnlyPublicKey, &'static str> {
		match value.len() {
			64 => value.parse().map_err(|_| "invalid BIP340 cosigner identity"),
			66 => value.parse::<PublicKey>().map(|k| k.x_only_public_key().0).map_err(|_| "invalid compressed cosigner identity"),
			_ => Err("expected an x-only or compressed cosigner identity"),
		}
	}

	pub fn new(minimum: u16, identities: Vec<XOnlyPublicKey>) -> Result<Self, &'static str> {
		let count = identities.len();
		let identities = identities.into_iter().collect::<BTreeSet<_>>();
		if identities.len() != count {
			return Err("duplicate trusted cosigner identity");
		}
		if minimum == 0 || usize::from(minimum) > count {
			return Err("cosigner minimum must be positive and fit the trusted identity set");
		}
		Ok(Self { minimum, identities })
	}

	pub fn minimum(&self) -> u16 { self.minimum }

	pub fn identities(&self) -> &BTreeSet<XOnlyPublicKey> { &self.identities }

	/// Count distinct identities from a successfully verified proof.
	pub fn trusted_count(&self, verified: &BTreeSet<XOnlyPublicKey>) -> usize {
		self.identities.intersection(verified).count()
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn policy_normalizes_daemon_keys_and_rejects_aliases() {
		let even = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
		let odd = format!("03{}", &even[2..]);
		let key = RefreshCosignerPolicy::parse_identity(even).unwrap();
		assert_eq!(key, RefreshCosignerPolicy::parse_identity(&odd).unwrap());
		assert_eq!(key, RefreshCosignerPolicy::parse_identity(&even[2..]).unwrap());
		assert!(RefreshCosignerPolicy::new(1, vec![key, key]).is_err());
		assert!(RefreshCosignerPolicy::new(0, vec![key]).is_err());
		assert!(RefreshCosignerPolicy::new(2, vec![key]).is_err());
		assert_eq!(RefreshCosignerPolicy::new(1, vec![key]).unwrap().trusted_count(&BTreeSet::from([key])), 1);
	}
}
