use bitcoin::{Transaction, Txid};
use bitcoin::secp256k1::{schnorr, XOnlyPublicKey};

use ark::VtxoId;
use ark::attestations::RoundParticipationStatusAttestation;
use ark::encode::ProtocolEncoding;
use ark::mailbox::MailboxIdentifier;
use ark::rounds::RoundId;
use ark::tree::signed::UnlockHash;
use ark::vtxo::refresh::RefreshProofV1;
use bitcoin_ext::BlockHeight;

use crate::database::Tx;


impl<'t> Tx<'t> {
	/// Signed anchors whose publication committed before the BDK changeset.
	pub async fn pending_funding_wallet_updates(&self) -> anyhow::Result<Vec<Transaction>> {
		let rows = self.query("SELECT funding_tx FROM round WHERE funding_wallet_pending ORDER BY id", &[]).await?;
		rows.iter().map(|row| bitcoin::consensus::deserialize(row.get(0)).map_err(Into::into)).collect()
	}

	pub async fn finish_funding_wallet_update(&self, txid: Txid) -> anyhow::Result<()> {
		self.execute("UPDATE round SET funding_wallet_pending = FALSE WHERE funding_txid = $1",
			&[&txid.to_string()]).await?;
		Ok(())
	}

	pub async fn refresh_proof_v1(
		&self, round: RoundId, id: VtxoId, unlock: UnlockHash, attestation: RoundParticipationStatusAttestation,
	) -> anyhow::Result<Option<Vec<u8>>> {
		let row = self.query_opt("SELECT r.id, r.refresh_proof_v1, leaf.mailbox_id
			FROM round r JOIN round_refresh_leaf leaf ON leaf.round_id = r.id
			WHERE r.funding_txid = $1 AND leaf.vtxo_id = $2", &[&round.to_string(), &id.as_ref()]).await?;
		let Some(row) = row else { return Ok(None) };
		let mailbox = MailboxIdentifier::deserialize(row.get::<_, &[u8]>(2))?;
		if attestation.verify(unlock, mailbox).is_err() { return Ok(None); }
		let vtxo = self.get_user_vtxo_by_id(id).await?.vtxo;
		if vtxo.unlock_hash() != Some(unlock) || vtxo.chain_anchor().txid != round.as_round_txid() {
			return Ok(None);
		}
		let keys = RefreshProofV1::output_keys(&vtxo)?;
		let Some(header) = row.get::<_, Option<Vec<u8>>>(1) else { return Ok(None) };
		let mut proof: RefreshProofV1 = serde_json::from_slice(&header)?;
		let round_id: i64 = row.get(0);
		let keys: Vec<_> = keys.into_iter().map(|k| k.serialize().to_vec()).collect();
		let rows = self.query("SELECT output_key, signatures FROM round_refresh_receipt
			WHERE round_id = $1 AND output_key = ANY($2::BYTEA[])", &[&round_id, &keys]).await?;
		ensure!(rows.len() == keys.len(), "missing refresh output receipt");
		for row in rows {
			let key = XOnlyPublicKey::from_slice(row.get(0))?;
			let signatures: &[u8] = row.get(1);
			ensure!(signatures.len() == proof.signers.len() * 64, "invalid refresh output receipt count");
			for (signer, bytes) in proof.signers.iter_mut().zip(signatures.chunks_exact(64)) {
				signer.output_receipts.insert(key, schnorr::Signature::from_slice(bytes)?);
			}
		}
		Ok(Some(serde_json::to_vec(&proof)?))
	}

	/// Size the initial external nonce reservation for the currently due outputs.
	pub async fn count_due_round_outputs(&self, tip: BlockHeight, max_outputs: usize) -> anyhow::Result<usize> {
		let row = self.query_one("SELECT count(*) FROM (
			SELECT 1 FROM round_participation p JOIN round_part_output o ON o.participation_id = p.id
			WHERE p.round_id IS NULL AND (p.scheduled_height IS NULL OR p.scheduled_height <= $1)
			LIMIT $2
		) AS due", &[&(tip.to_u32() as i32), &i64::try_from(max_outputs)?]).await?;
		Ok(usize::try_from(row.get::<_, i64>(0))?)
	}
}
