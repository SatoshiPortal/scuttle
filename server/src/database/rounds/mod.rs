
mod model;
mod refresh;
pub use model::*;


use std::collections::{BTreeMap, HashMap};
use std::str::FromStr;

use anyhow::Context;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{PublicKey, XOnlyPublicKey};
use bitcoin::{Transaction, Txid};
use bitcoin::consensus::serialize;
use tokio_postgres::types::Type;
use tracing::{debug, info, trace};

use ark::{ServerVtxo, VtxoId};
use ark::cosigner::CosignerStrategy;
use ark::encode::ProtocolEncoding;
use ark::mailbox::MailboxIdentifier;
use ark::rounds::{RoundId, RoundSeq};
use ark::tree::signed::{CachedSignedVtxoTree, UnlockHash, UnlockPreimage};
use ark::vtxo::refresh::RefreshProofV1;
use bitcoin_ext::BlockHeight;

use crate::database::{query, tree, Tx};
use crate::round::InteractiveParticipation;


impl<'t> Tx<'t> {
	#[tracing::instrument(skip(self, signed_funding_tx, input_vtxos, signed_tree, interactive_participations, refresh_proof, output_mailboxes, owner_bindings))]
	pub async fn finish_round(
		&self,
		round_seq: RoundSeq,
		signed_funding_tx: &Transaction,
		mut refresh_proof: Option<RefreshProofV1>,
		input_vtxos: impl IntoIterator<Item = VtxoId>,
		signed_tree: &CachedSignedVtxoTree,
		output_mailboxes: &[Option<MailboxIdentifier>],
		interactive_participations: &HashMap<UnlockHash, InteractiveParticipation>,
		owner_bindings: &[(VtxoId, PublicKey)],
	) -> anyhow::Result<()> {
		let input_vtxos = input_vtxos.into_iter().collect::<Vec<_>>();
		self.guard_round_finish(&input_vtxos, signed_tree).await?;
		let funding_txid = signed_funding_tx.compute_txid();
		info!("Storing finished round with funding txid {}", funding_txid);

		// A receipt is shared by all leaves below its internal node. Store one
		// vector in signer order per output key, so wallet reads use an index.
		let mut receipts = BTreeMap::<XOnlyPublicKey, Vec<u8>>::new();
		if let Some(proof) = &mut refresh_proof {
			for signer in &mut proof.signers {
				for (key, sig) in std::mem::take(&mut signer.output_receipts) {
					receipts.entry(key).or_default().extend_from_slice(sig.as_ref());
				}
			}
			ensure!(receipts.values().all(|s| s.len() == proof.signers.len() * 64), "incomplete refresh receipts");
		}
		let header = refresh_proof.as_ref().map(serde_json::to_vec).transpose()?;

		// First, store the round itself.
		let stmt = self.prepare_typed(
			"INSERT INTO round (seq, funding_txid, funding_tx, signed_tree, expiry, refresh_proof_v1, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, NOW())
			RETURNING id;",
			&[Type::INT8, Type::TEXT, Type::BYTEA, Type::BYTEA, Type::INT4, Type::BYTEA],
		).await?;
		let row = self.query_one(
			&stmt,
			&[
				&(round_seq.inner() as i64),
				&funding_txid.to_string(),
				&serialize(signed_funding_tx),
				&signed_tree.spec.serialize(),
				&(signed_tree.spec.spec.expiry_height.to_u32() as i32),
				&header,
			]
		).await?;
		let round_id = row.get::<_, i64>("id");

		if !receipts.is_empty() {
			let (keys, signatures): (Vec<_>, Vec<_>) = receipts.into_iter()
				.map(|(k, sigs)| (k.serialize().to_vec(), sigs)).unzip();
			self.execute("INSERT INTO round_refresh_receipt (round_id, output_key, signatures)
				SELECT $1, k, s FROM UNNEST($2::BYTEA[], $3::BYTEA[]) AS receipt(k, s)",
				&[&round_id, &keys, &signatures]).await?;
		}

		if refresh_proof.is_some() {
			ensure!(output_mailboxes.len() == signed_tree.nb_leaves(), "missing round output mailbox mapping");
			let leaves = signed_tree.spec.spec.iter_vtxos().zip(signed_tree.unsigned_leaf_txs()).zip(output_mailboxes);
			let (ids, mailboxes): (Vec<_>, Vec<_>) = leaves.filter_map(|((leaf, tx), mailbox)| {
				let mailbox = (*mailbox)?;
				if leaf.cosign_pubkey.is_some() { return None; }
				let id = VtxoId::from(bitcoin::OutPoint::new(tx.compute_txid(), 0));
				Some((id.to_bytes().to_vec(), mailbox.serialize()))
			}).unzip();
			self.execute("INSERT INTO round_refresh_leaf (round_id, vtxo_id, mailbox_id)
				SELECT $1, v, m FROM UNNEST($2::BYTEA[], $3::BYTEA[]) AS leaf(v, m)",
				&[&round_id, &ids, &mailboxes]).await?;
		}

		// Store round participations for the interactive participants in a
		// deterministic order, clearing any stale pending delegated
		// participations (round_id IS NULL) in one sorted lock pass first.
		let mut sorted_interactive = interactive_participations.iter().collect::<Vec<_>>();
		sorted_interactive.sort_by_key(|(hash, _)| **hash);
		let all_interactive_inputs = sorted_interactive.iter()
			.flat_map(|(_, part)| part.inputs.iter().copied())
			.collect::<Vec<_>>();
		let existing = query::delete_pending_participations_for_inputs(self, &all_interactive_inputs).await?;
		if existing > 0 {
			debug!("Removed {} existing pending hark participations for interactive participants", existing);
		}
		for (unlock_hash, part) in sorted_interactive {
			query::store_round_participation(
				&self,
				*unlock_hash,
				part.unlock_preimage,
				&part.inputs,
				&part.outputs,
				None,
				part.user_agent.as_deref(),
				&CosignerStrategy::Unrestricted,
			).await.with_context(|| format!(
				"db rejected round participation for interactive participant (unlock_hash={}) \
				with inputs {:?}", unlock_hash, part.inputs,
			))?;
		}

		// update the hark round participations, both non-interactive and interactive
		let hark_unlock_hashes = signed_tree.spec.spec.vtxos.iter().map(|v| v.unlock_hash);
		query::set_round_id_for_participations(&self, hark_unlock_hashes, funding_txid).await?;

		// Insert new vtxos and virtual transactions.
		// Store the signed anchor together with every transaction that depends on it.
		let update = tree::VtxoTreeUpdate::new()
			.upsert_funding_tx(signed_funding_tx)
			.upsert_signed_tx(signed_tree.internal_node_txs().iter().cloned())
			.upsert_unsigned_tx(signed_tree.unsigned_leaf_txs().iter().map(Transaction::compute_txid))
			.insert_oor_spent_vtxos(signed_tree.internal_vtxos())
			.insert_unclaimed_vtxos(signed_tree.output_vtxos().map(ServerVtxo::from))
			.mark_vtxos_round_spent(input_vtxos.into_iter().map(|id| (id, round_id)))
			.bind_owner_mailboxes(owner_bindings.iter().copied())?;
		tree::execute_vtxo_tree_update(&self, update).await?;

		// register the funding output vtxos directly into the frontier
		self.add_funding_vtxos_to_frontier(funding_txid, None).await?;

		Ok(())
	}

	pub async fn is_round_tx(&self, txid: Txid) -> anyhow::Result<bool> {
		let statement = self.prepare("SELECT 1 FROM round WHERE funding_txid = $1 LIMIT 1;").await?;
		let rows = self.query(&statement, &[&txid.to_string()]).await?;
		Ok(!rows.is_empty())
	}

	pub async fn get_round(&self, id: RoundId) -> anyhow::Result<Option<StoredRound>> {
		let statement = self.prepare("
			SELECT id, seq, funding_txid, funding_tx, signed_tree,
				expiry, swept_at, created_at
			FROM round
			WHERE funding_txid = $1;
		").await?;

		let rows = self.query(&statement, &[&id.to_string()]).await?;
		let round = match rows.get(0) {
			Some(row) => Some(StoredRound::try_from(row.clone()).expect("corrupt db")),
			_ => None
		};

		Ok(round)
	}

	pub async fn mark_round_swept(&self, id: RoundId) -> anyhow::Result<()> {
		let statement = self.prepare("
			UPDATE round SET swept_at = NOW(), updated_at = NOW() WHERE funding_txid = $1;
		").await?;

		self.execute(&statement, &[&id.to_string()]).await?;

		Ok(())
	}

	/// Get all round IDs of rounds that expired before or on `height`
	/// and that have not been swept
	pub async fn get_expired_round_ids(&self, height: BlockHeight) -> anyhow::Result<Vec<RoundId>> {
		let statement = self.prepare("
			SELECT funding_txid FROM round WHERE expiry <= $1 AND swept_at IS NULL;
		").await?;

		let rows = self.query(&statement, &[&(height.to_u32() as i32)]).await?;
		Ok(rows
			.into_iter()
			.map(|row| RoundId::from_str(row.get("funding_txid")).expect("corrupt db"))
			.collect::<Vec<_>>()
		)
	}

	pub async fn get_last_round_id(&self) -> anyhow::Result<Option<RoundId>> {
		let stmt = self.prepare("SELECT funding_txid FROM round ORDER BY id DESC LIMIT 1").await?;
		Ok(self.query_opt(&stmt, &[]).await?.map(|r|
			RoundId::from_str(&r.get::<_, &str>("funding_txid")).expect("corrupt db: funding txid")
		))
	}

	/// Whether any participation exists with this unlock hash, without
	/// loading or completing the row.
	pub async fn unlock_hash_exists(
		&self,
		unlock_hash: UnlockHash,
	) -> anyhow::Result<bool> {
		let row = self.query_opt(
			"SELECT 1 FROM round_participation WHERE unlock_hash = $1",
			&[&unlock_hash.to_string()],
		).await?;
		Ok(row.is_some())
	}

	pub async fn get_round_participation_by_unlock_hash(
		&self,
		unlock_hash: UnlockHash,
	) -> anyhow::Result<Option<StoredRoundParticipation>> {
		let part_opt = self.query_opt(
			"SELECT id, unlock_hash, unlock_preimage, round_id, forfeited_at, created_at, \
				scheduled_height, user_agent, cosigner_strategy \
			FROM round_participation \
			WHERE unlock_hash = $1",
			&[&unlock_hash.to_string()],
		).await?;

		let part_row = match part_opt {
			Some(r) => r,
			None => return Ok(None),
		};

		Ok(Some(query::complete_round_participation(&self, part_row).await?))
	}

	/// Get all round participations not yet assigned to a round and
	/// due at the given chain tip.
	#[tracing::instrument(skip(self))]
	pub async fn get_all_pending_round_participations(
		&self,
		chain_tip: BlockHeight,
	) -> anyhow::Result<Vec<StoredRoundParticipation>> {
		let parts = self.query(
			"SELECT id, unlock_hash, unlock_preimage, round_id, forfeited_at, created_at, \
				scheduled_height, user_agent, cosigner_strategy \
			FROM round_participation \
			WHERE round_id IS NULL \
				AND (scheduled_height IS NULL OR scheduled_height <= $1)",
			&[&(chain_tip.to_u32() as i32)],
		).await?;

		let mut ret = Vec::with_capacity(parts.len());
		for row in parts {
			ret.push(query::complete_round_participation(&self, row).await?);
		}

		Ok(ret)
	}

	/// Try register a new hArk round participation
	///
	/// Will check that the input vtxos are spendable.
	#[tracing::instrument(
		skip(self, unlock_preimage, outputs),
		fields(
			chain_tip = chain_tip.to_u32(),
			nb_inputs = inputs.len(),
		)
	)]
	pub async fn try_store_round_participation(
		&self,
		chain_tip: BlockHeight,
		unlock_preimage: UnlockPreimage,
		inputs: &[VtxoId],
		outputs: impl IntoIterator<Item = &StoredRoundOutput>,
		scheduled_height: Option<BlockHeight>,
		user_agent: Option<&str>,
		cosigner_strategy: &CosignerStrategy,
	) -> anyhow::Result<()> {
		let unlock_hash = UnlockHash::hash(&unlock_preimage);
		trace!("Storing round participation for unlock hash {} and inputs {:?}",
			unlock_hash, inputs,
		);

		self.guard_spend_changes(inputs).await?;

		// check that all inputs are free
		for vtxo in query::get_vtxos_by_id(&self, inputs).await? {
			vtxo.check_spendable(chain_tip)?;
		}

		// Drop any earlier pending delegated refresh on the same inputs: a new
		// request for these vtxos supersedes the old one.
		let dropped = query::delete_pending_participations_for_inputs(&self, inputs).await?;
		if dropped > 0 {
			trace!("Dropped {} stale delegated round participation(s) for inputs {:?}", dropped, inputs);
		}

		query::store_round_participation(
			&self, unlock_hash, unlock_preimage, inputs, outputs, scheduled_height, user_agent,
			cosigner_strategy,
		).await?;

		Ok(())
	}

	pub async fn set_forfeit_transactions(
		&self,
		unlock_hash: UnlockHash,
		vtxo_ids: &[VtxoId],
		forfeits: &[Transaction],
		txids: &[Txid],
	) -> anyhow::Result<()> {
		ensure!(
			vtxo_ids.len() == forfeits.len() && vtxo_ids.len() == txids.len(),
			"set_forfeit_transactions: mismatched slice lengths: \
				vtxo_ids={}, forfeits={}, txids={}",
			vtxo_ids.len(), forfeits.len(), txids.len(),
		);
		if vtxo_ids.is_empty() {
			return Ok(());
		}

		self.guard_forfeit_commit(vtxo_ids, unlock_hash).await?;

		let vtxo_id_strs = vtxo_ids.iter().map(|id| id.to_string()).collect::<Vec<_>>();
		let serialized = forfeits.iter().map(|ff| serialize(ff)).collect::<Vec<_>>();
		let txid_strs = txids.iter().map(|t| t.to_string()).collect::<Vec<_>>();

		let stmt = self.prepare_typed(
			"UPDATE round_part_input SET signed_forfeit_tx = u.signed_tx \
			FROM round_participation, UNNEST($2::text[], $3::bytea[]) AS u(vtxo_id, signed_tx) \
			WHERE round_part_input.participation_id = round_participation.id \
				AND round_participation.unlock_hash = $1 \
				AND round_participation.round_id IS NOT NULL \
				AND round_part_input.vtxo_id = u.vtxo_id",
			&[Type::TEXT, Type::TEXT_ARRAY, Type::BYTEA_ARRAY]
		).await.context("error preparing participation query")?;

		let rows_affected = self.execute(&stmt, &[
			&unlock_hash.to_string(),
			&vtxo_id_strs,
			&serialized,
		]).await.context("error executing participation query")?;

		if rows_affected as usize != vtxo_ids.len() {
			return badarg!("round participation inputs not fully matched for \
				unlock_hash {}: expected {} updates, got {}",
				unlock_hash, vtxo_ids.len(), rows_affected,
			);
		}

		// Same state guard as do_round_forfeit_updates (tree.rs): only
		// touch vtxos that finish_round already transitioned to 'spent'
		// with spent_in_round set, that did not exit onchain, and whose
		// oor_spent_txid is unset or already equals this txid. The OR-equal
		// arm keeps retries with the same forfeit batch idempotent; the
		// rest catches vtxos in an unexpected state instead of silently
		// overwriting oor_spent_txid the way the previous unconditional
		// UPDATE would have.
		let stmt = self.prepare_typed(
			"UPDATE vtxo SET oor_spent_txid = u.txid, updated_at = NOW()
			FROM UNNEST($1::text[], $2::text[]) AS u(vtxo_id, txid)
			WHERE vtxo.vtxo_id = u.vtxo_id
				AND vtxo.spend_state = 'spent'
				AND vtxo.spent_in_round IS NOT NULL
				AND ((vtxo.confirmed_height IS NULL AND vtxo.oor_spent_txid IS NULL)
					OR vtxo.oor_spent_txid = u.txid)",
			&[Type::TEXT_ARRAY, Type::TEXT_ARRAY],
		).await.context("error preparing vtxo query")?;
		let rows_affected = self.execute(&stmt, &[
			&vtxo_id_strs,
			&txid_strs,
		]).await.context("error executing vtxo query")?;
		if rows_affected as usize != vtxo_ids.len() {
			let diag_stmt = self.prepare_typed(
				"SELECT u.vtxo_id, v.confirmed_height
				FROM UNNEST($1::text[], $2::text[]) AS u(vtxo_id, txid)
				LEFT JOIN vtxo v ON v.vtxo_id = u.vtxo_id
				WHERE v.vtxo_id IS NULL
					OR v.spend_state != 'spent'
					OR v.spent_in_round IS NULL
					OR NOT ((v.confirmed_height IS NULL AND v.oor_spent_txid IS NULL)
						OR v.oor_spent_txid = u.txid)
				LIMIT 1",
				&[Type::TEXT_ARRAY, Type::TEXT_ARRAY],
			).await.context("error preparing vtxo diagnostic query")?;
			let bad = self.query_one(&diag_stmt, &[&vtxo_id_strs, &txid_strs]).await
				.context("error finding bad vtxo")?;
			let vtxo_id: &str = bad.get("vtxo_id");
			if bad.get::<_, Option<i32>>("confirmed_height").is_some() {
				return badarg!("vtxo {} has exited onchain", vtxo_id);
			}
			return badarg!("vtxo not round-spent or already forfeited differently: {}", vtxo_id);
		}

		Ok(())
	}

	pub async fn mark_participation_forfeited(
		&self,
		unlock_hash: UnlockHash,
	) -> anyhow::Result<()> {
		let stmt = self.prepare_typed(
			"UPDATE round_participation SET forfeited_at = NOW() \
			WHERE unlock_hash = $1 AND forfeited_at IS NULL",
			&[Type::TEXT],
		).await?;
		self.execute(&stmt, &[&unlock_hash.to_string()]).await?;
		Ok(())
	}

	pub async fn remove_pending_round_participation(
		&self,
		unlock_hash: UnlockHash,
	) -> anyhow::Result<bool> {
		let stmt = self.prepare_typed(
			"WITH deleted AS (
				DELETE FROM round_participation WHERE unlock_hash = $1 AND round_id IS NULL
				RETURNING id
			),
			_inputs AS (
				DELETE FROM round_part_input
				WHERE participation_id IN (SELECT id FROM deleted)
			),
			_outputs AS (
				DELETE FROM round_part_output
				WHERE participation_id IN (SELECT id FROM deleted)
			)
			SELECT id FROM deleted",
			&[Type::TEXT]
		).await?;
		let rows_affected = self.execute(&stmt, &[&unlock_hash.to_string()]).await?;

		Ok(rows_affected > 0)
	}
}
