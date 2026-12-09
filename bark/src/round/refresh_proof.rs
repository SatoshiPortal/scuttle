//! The wallet's record of a directly delegated refresh. Verification is independent of settlement.

use std::collections::{BTreeSet, HashMap};
use std::time::Duration;
use anyhow::Context;
use ark::{ProtocolEncoding, Vtxo, VtxoId};
use ark::tree::signed::UnlockHash;
use ark::vtxo::{Full, refresh::RefreshProofV1};
use bitcoin::{BlockHash, OutPoint, Transaction};
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{PublicKey, XOnlyPublicKey};
use futures::{stream, StreamExt};
use server_rpc::{protos, ServerConnection};
use tokio::sync::OnceCell;
use crate::Wallet;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Origin {
	pub id: VtxoId,
	pub unlock_hash: UnlockHash,
	pub anchor: OutPoint,
}

/// Cached signature verification for one output, independent of the active trust policy.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verification {
	#[default]
	Awaiting,
	Invalid,
	Verified(BTreeSet<XOnlyPublicKey>),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Evidence {
	pub funding: Transaction,
	pub proof: RefreshProofV1,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
	PolicyOff,
	AwaitingProof,
	InvalidProof,
	ThresholdUnmet,
	ThresholdMet,
}

impl Status {
	pub fn as_str(&self) -> &'static str {
		match self {
			Self::PolicyOff => "policy_off",
			Self::AwaitingProof => "awaiting_proof",
			Self::InvalidProof => "invalid_proof",
			Self::ThresholdUnmet => "threshold_unmet",
			Self::ThresholdMet => "threshold_met",
		}
	}
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verdict {
	pub status: Status,
	pub verified_identities: Vec<XOnlyPublicKey>,
	pub trusted_count: u16,
	pub required_count: u16,
}

impl Verdict {
	pub fn safe(&self) -> Option<bool> {
		(self.status != Status::PolicyOff).then_some(self.status == Status::ThresholdMet)
	}

	fn evaluate(policy: Option<&ark::vtxo::refresh::RefreshCosignerPolicy>, cached: &Verification) -> Self {
		let mut ids = BTreeSet::new();
		if let Verification::Verified(external) = cached {
			ids.extend(external.iter().copied());
		}
		let (status, trusted_count, required_count) = match policy {
			None => (Status::PolicyOff, 0, 0),
			Some(p) => {
				let (status, count) = match cached {
					Verification::Awaiting => (Status::AwaitingProof, 0),
					Verification::Invalid => (Status::InvalidProof, 0),
					Verification::Verified(_) => {
						let count = p.trusted_count(&ids);
						let status = if count >= usize::from(p.minimum()) { Status::ThresholdMet } else { Status::ThresholdUnmet };
						(status, u16::try_from(count).unwrap_or(u16::MAX))
					},
				};
				(status, count, p.minimum())
			},
		};
		Self { status, trusted_count, required_count, verified_identities: ids.into_iter().collect() }
	}
}

impl Wallet {
	/// Look up already verified evidence. Evaluating a new trust policy does not require a network call.
	pub async fn refresh_cosigner_verdicts(&self, ids: &[VtxoId]) -> anyhow::Result<HashMap<VtxoId, Verdict>> {
		let policy = self.config().refresh_cosigners.as_ref();
		if ids.is_empty() { return Ok(HashMap::new()); }
		// Only an authenticated direct participation has a proof to wait for.
		// A board or a later transfer does not inherit the parent's verdict.
		let cache = self.inner.db.refresh_verifications(ids).await?;
		Ok(cache.into_iter().map(|(id, v)| (id, Verdict::evaluate(policy, &v))).collect())
	}

	pub(super) async fn remember_refresh_origin(&self, hash: UnlockHash, v: &Vtxo<Full>) {
		let origin = Origin { id: v.id(), unlock_hash: hash, anchor: v.chain_anchor() };
		if let Err(e) = self.inner.db.remember_refresh_origin(&origin).await {
			log::warn!("Failed to store refresh proof reference for {}: {:#}", origin.id, e);
		}
	}

	/// Schedule proof retrieval after settlement. A slow proof service must not
	/// extend ordinary wallet sync, exit checks or the daemon's next tick.
	pub(crate) fn schedule_refresh_cosigner_sync(&self) {
		if self.config().refresh_cosigners.is_none() { return; }
		let wallet = self.clone();
		bark_runtime::spawn(async move {
			let Ok(mut retries) = wallet.inner.refresh_proof_retries.try_lock() else { return; };
			if let Err(e) = wallet.fetch_refresh_proofs(&mut retries).await {
				log::debug!("Refresh proof sync unavailable: {e:#}");
			}
		});
	}

	/// Poll independently of the round/forfeit state machine. A missing response stays eligible for retry.
	pub async fn sync_refresh_cosigner_proofs(&self) -> anyhow::Result<()> {
		if self.config().refresh_cosigners.is_none() { return Ok(()); }
		let mut retries = self.inner.refresh_proof_retries.lock().await;
		self.fetch_refresh_proofs(&mut retries).await
	}

	async fn fetch_refresh_proofs(&self, retries: &mut HashMap<VtxoId, bark_runtime::Instant>) -> anyhow::Result<()> {
		let now = bark_runtime::Instant::now();
		retries.retain(|_, at| *at > now);
		let mut pending = Vec::new();
		for origin in self.inner.db.pending_refresh_origins().await? {
			if retries.contains_key(&origin.id) { continue; }
			if self.inner.db.get_wallet_vtxo(origin.id).await?.is_some() {
				pending.push(origin);
			}
		}
		if pending.is_empty() { return Ok(()); }
		let (srv, info) = bark_runtime::timeout(Duration::from_secs(5), self.require_server()).await??;
		let chain = bitcoin::constants::genesis_block(self.network().await?).block_hash();
		// Outputs of the same round share one chain lookup during this pass.
		let anchors: HashMap<_, _> = pending.iter().map(|o| (o.anchor.txid, OnceCell::new())).collect();
		let mut results = stream::iter(pending).map(|origin| {
			let funding = &anchors[&origin.anchor.txid];
			let srv = &srv;
			async move {
				let result = bark_runtime::timeout(Duration::from_secs(5),
					self.sync_refresh_origin(&origin, srv, info.server_pubkey, chain, funding),
				).await.map_err(anyhow::Error::from).and_then(|res| res);
				(origin.id, result)
			}
		}).buffer_unordered(4);
		while let Some((id, result)) = results.next().await {
			match result {
				Ok(true) => continue,
				Ok(false) => {},
				Err(e) => log::debug!("Refresh proof unavailable for {id}: {e:#}"),
			}
			retries.insert(id, bark_runtime::Instant::now() + Duration::from_secs(60));
		}
		Ok(())
	}

	/// False means the remote did not supply usable evidence and needs a later retry.
	async fn sync_refresh_origin(
		&self, origin: &Origin, srv: &ServerConnection, server: PublicKey, chain: BlockHash,
		funding: &OnceCell<Option<Transaction>>,
	) -> anyhow::Result<bool> {
		let Some(vtxo) = self.inner.db.get_full_vtxo(origin.id).await? else { return Ok(false) };
		if vtxo.chain_anchor() != origin.anchor || vtxo.unlock_hash() != Some(origin.unlock_hash)
			|| vtxo.server_pubkey() != server { return Ok(false); }
		let Some(funding) = funding.get_or_try_init(|| self.inner.chain.get_tx(&origin.anchor.txid)).await?
			else { return Ok(false) };
		let attestation = ark::attestations::RoundParticipationStatusAttestation::new(
			origin.unlock_hash, &self.mailbox_keypair(),
		);
		let mut client = srv.client.clone();
		let response = client.round_participation_status(protos::RoundParticipationStatusRequest {
			unlock_hash: origin.unlock_hash.to_byte_array().to_vec(), attestation: attestation.serialize(),
			refresh_proof_vtxo_id: Some(origin.id.to_bytes().to_vec()),
		}).await?.into_inner();
		let Some(bytes) = response.refresh_proof_v1 else { return Ok(false) };
		let result = (|| -> anyhow::Result<_> {
			anyhow::ensure!(bytes.len() <= ark::encode::MAX_VEC_SIZE, "oversized refresh proof");
			let proof: RefreshProofV1 = serde_json::from_slice(&bytes).context("invalid refresh proof encoding")?;
			let keys = proof.verify(chain, origin.id, &vtxo, funding)?;
			Ok((Verification::Verified(keys), Some(Evidence { funding: funding.clone(), proof })))
		})();
		let (verification, evidence) = match result {
			Ok(v) => v,
			Err(e) => {
				log::warn!("Invalid refresh proof for {}: {:#}", origin.id, e);
				(Verification::Invalid, None)
			}
		};
		self.inner.db.record_refresh_verification(origin, &verification, evidence.as_ref()).await?;
		Ok(evidence.is_some())
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use ark::vtxo::refresh::RefreshCosignerPolicy;
	use bitcoin::secp256k1::Keypair;

	#[test]
	fn only_verified_external_cosigners_count_toward_threshold() {
		let key = |n| Keypair::from_seckey_slice(&ark::SECP, &[n; 32]).unwrap().x_only_public_key().0;
		let ext1 = key(1);
		let ext2 = key(2);
		let policy = RefreshCosignerPolicy::new(2, vec![ext1, ext2]).unwrap();
		let evaluate = |v| Verdict::evaluate(Some(&policy), &v);
		let good = evaluate(Verification::Verified(BTreeSet::from([ext1, ext2, key(3)])));
		assert_eq!((good.safe(), good.trusted_count, good.required_count), (Some(true), 2, 2));
		let insufficient = evaluate(Verification::Verified(BTreeSet::from([ext1, key(3)])));
		assert_eq!((insufficient.safe(), insufficient.trusted_count), (Some(false), 1));
		let empty = evaluate(Verification::Verified(BTreeSet::new()));
		assert_eq!((empty.safe(), empty.trusted_count), (Some(false), 0));
		for pending in [Verification::Awaiting, Verification::Invalid] {
			let verdict = evaluate(pending);
			assert_eq!((verdict.safe(), verdict.trusted_count), (Some(false), 0));
		}
	}

	#[test]
	fn cached_verification_tracks_the_current_wallet_policy() {
		let key = |n| Keypair::from_seckey_slice(&ark::SECP, &[n; 32]).unwrap().x_only_public_key().0;
		let original = vec![key(1), key(2), key(3)];
		let verified = Verification::Verified(original.iter().copied().collect());
		let old_policy = RefreshCosignerPolicy::new(3, original.clone()).unwrap();
		let rotated = RefreshCosignerPolicy::new(3, vec![key(1), key(2), key(4)]).unwrap();

		let before = Verdict::evaluate(Some(&old_policy), &verified);
		assert_eq!((before.status, before.trusted_count, before.required_count), (Status::ThresholdMet, 3, 3));
		let after = Verdict::evaluate(Some(&rotated), &verified);
		assert_eq!((after.status, after.trusted_count, after.required_count), (Status::ThresholdUnmet, 2, 3));
		assert_eq!(before.verified_identities, after.verified_identities);
		assert_eq!(Verdict::evaluate(None, &verified).status, Status::PolicyOff);
		assert_eq!(Verdict::evaluate(Some(&old_policy), &Verification::Awaiting).status, Status::AwaitingProof);
		assert_eq!(Verdict::evaluate(Some(&old_policy), &Verification::Invalid).status, Status::InvalidProof);
	}
}
