//! The watchman side of expiry payouts. When a tree expires, the watchman
//! decides who owns each of its VTXOs, then pays the owners from the tree
//! root in one transaction. A fee bump never changes the owner outputs.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use bdk_wallet::chain::ChainPosition;
use bdk_wallet::error::CreateTxError;
use bdk_wallet::LocalOutput;
use bitcoin::{psbt, sighash, Amount, FeeRate, OutPoint, ScriptBuf, Sequence, Transaction, Txid, Weight};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use ark::{ServerVtxo, ServerVtxoPolicy, VtxoPolicy};
use ark::fees::ExpiryPayoutFees;
use ark::vtxo::policy::signing::VtxoSigner;
use bitcoin_ext::bdk::KEYCHAIN;
use bitcoin_ext::{BlockRef, TxStatus};

use crate::bitcoind as bcd;
use crate::database::{BlockTable, SpendState};
use crate::database::expiry_payout::decision::verify_expiry_tip;
use crate::database::expiry_payout::payout::PendingExpiryPayout;
use crate::wallet::PersistedWallet;

use super::{saturating_add_feerates, Watchman};

/// Returned when an operator-only expired root (zero owner outputs) cannot cover
/// its own mining fee at the current feerate. Watchman never sponsors operator
/// sweeps from its own wallet; it silently defers until the feerate drops.
#[derive(Debug)]
struct UneconomicalOperatorSweep;

impl std::fmt::Display for UneconomicalOperatorSweep {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.write_str("operator-only expiry sweep cannot cover its own fee")
	}
}

impl std::error::Error for UneconomicalOperatorSweep {}

impl Watchman {
	/// Run the sweep pass. In payout mode it runs as a background task, so
	/// that a long pass does not delay the reactions. A pass that is asked
	/// for while one runs starts when that one ends.
	pub(super) async fn run_sweeps(self: &Arc<Self>, tasks: &mut JoinSet<()>, pending: &mut bool) {
		if self.db.expiry_payouts() {
			self.enqueue_expiry_sweep(tasks, pending);
		} else {
			self.process_sweeps_logged().await;
		}
	}

	pub(super) fn enqueue_expiry_sweep(self: &Arc<Self>, tasks: &mut JoinSet<()>, pending: &mut bool) {
		if tasks.is_empty() {
			let watchman = Arc::clone(self);
			tasks.spawn(async move { watchman.process_sweeps_logged().await; });
		} else {
			*pending = true;
		}
	}

	/// Broadcast a claim transaction. In payout mode the claim inputs stay
	/// locked through the broadcast, so an expiry decision cannot take them
	/// at the same time. A ranged sweep index is advanced only after the
	/// claim inputs pass their locks.
	pub(super) async fn broadcast_claim(
		&self, vtxos: &[ServerVtxo], tx: &Transaction, sweep_index: Option<u32>,
	) -> anyhow::Result<()> {
		if !self.db.expiry_payouts() {
			if let Some(index) = sweep_index {
				self.db.write(async |t| t.advance_sweep_index(index).await).await?;
			}
			bcd::broadcast_tx(&self.bitcoind, tx).await?;
			return Ok(());
		}
		self.db.write(async |t| {
			t.lock_watchman_claim_inputs(vtxos).await?;
			if let Some(index) = sweep_index {
				t.advance_sweep_index(index).await?;
			}
			tokio::time::timeout(Duration::from_secs(10), bcd::broadcast_tx(&self.bitcoind, tx))
				.await.context("timed out broadcasting watchman claim")??;
			Ok(())
		}).await
	}

	/// The sweep pass of a server in payout mode: claim the outputs that
	/// belong to the server, decide the expired trees and pay their owners.
	pub(super) async fn process_expiry_sweeps(&self) -> anyhow::Result<()> {
		// A co-signed board whose funding did not confirm by its expiry can
		// never be paid. A failure here must not stop the payouts.
		if let Some(view) = self.db.read(async |t| t.get_highest_block(BlockTable::Watchmand).await).await? {
			if let Err(error) = self.db.write(async |t| t.drop_unconfirmed_board_roots(view.height).await).await {
				warn!(error = %format_args!("{error:#}"), "Unconfirmed board roots remain on the frontier");
			}
		}
		// Decided payouts need no frontier scan, so publish them first.
		let last_payout_tip = self.db.read(async |t| t.get_highest_block(BlockTable::Watchmand).await).await?;
		self.process_expiry_payouts().await?;
		// Forfeited offboard outputs and pool VTXOs belong to the server.
		// The upstream claim sweeps them, and the server pays its fee.
		let sweeps = self.scan_frontier().await?.sweeps;
		let ids = sweeps.iter().filter(|v| matches!(v.policy(), ServerVtxoPolicy::ServerOwned
			| ServerVtxoPolicy::User(VtxoPolicy::Pubkey(_))))
			.map(|v| v.id()).collect::<Vec<_>>();
		let states = self.db.read(async |t| t.get_vtxo_spend_states(&ids).await).await?;
		let mut claims = Vec::new();
		let mut decision_sweeps = Vec::new();
		for vtxo in sweeps {
			let state = states.get(&vtxo.id()).copied();
			let owned = match (vtxo.policy(), state) {
				(
					ServerVtxoPolicy::ServerOwned,
					Some(SpendState::OffboardForfeit | SpendState::OffboardConnector),
				) => true,
				(ServerVtxoPolicy::User(VtxoPolicy::Pubkey(policy)), Some(SpendState::Pool)) => {
					policy.user_pubkey == vtxo.server_pubkey() || self.db.read(async |t|
						t.fetch_ephemeral_tweak(policy.user_pubkey).await
					).await?.is_some()
				},
				_ => false,
			};
			if owned {
				claims.push(vtxo);
			} else {
				decision_sweeps.push(vtxo);
			}
		}
		if !claims.is_empty() {
			let spends = self.measure_mempool_spends(claims.iter().map(|v| v.id()).collect()).await;
			self.process_claims(claims, &spends).await?;
		}
		self.expiry_decision_pass(decision_sweeps, last_payout_tip).await?;
		self.process_expiry_payouts().await?;
		Ok(())
	}

	/// Build the payout transaction: the owner outputs and at most one excess
	/// output. If the expired roots cover the mining fee, remaining reclaimed
	/// operator liquidity goes to `drain_spk`. If watchman inputs must sponsor
	/// the fee shortfall, all sponsor change returns to `watchman_wallet`.
	async fn build_expiry_payout(
		&self, wallet: &mut PersistedWallet, group: &PendingExpiryPayout,
		view: BlockRef, target: FeeRate, prior: Option<&Transaction>, drain_spk: &ScriptBuf,
	) -> anyhow::Result<(Transaction, Amount, ScriptBuf)> {
		let roots = group.inputs.iter().map(|root| root.point()).collect::<BTreeSet<_>>();
		let tip_height = wallet.latest_checkpoint().height();
		let prior_sponsors = prior.into_iter().flat_map(|tx| &tx.input)
			.filter(|input| !roots.contains(&input.previous_output))
			.filter_map(|input| {
				let owned = wallet.list_output().find(|out| out.outpoint == input.previous_output)?;
				if !is_mature_sponsor(wallet, &owned, tip_height)
					|| sponsor_spent_elsewhere(wallet, input.previous_output, &group.attempt_txids)
				{
					return None;
				}
				Some(u64::try_from(bitcoin::consensus::serialize(&input.witness).len()).map(|len| (
					input.previous_output, owned.txout, Weight::from_wu(len), input.sequence,
				)))
			}).collect::<Result<Vec<_>, _>>()?;
		let unspendable = wallet.payout_unspendable_outputs();
		let reserved = roots.iter().copied()
			.chain(prior_sponsors.iter().map(|(point, ..)| *point))
			.chain(unspendable.iter().copied()).collect::<BTreeSet<_>>();
		let mut available_sponsors = wallet.list_unspent()
			.filter(|out| is_mature_sponsor(wallet, out, tip_height) && !reserved.contains(&out.outpoint))
			.map(|out| (out.outpoint, out.txout.value)).collect::<Vec<_>>();
		// Pick the smallest confirmed watchman UTXOs first so fee sponsorship
		// touches as little operational capital as possible.
		available_sponsors.sort_by(|a, b| a.1.cmp(&b.1));
		let mut clauses = Vec::with_capacity(group.inputs.len());
		let base_overhead_wu = foreign_payout_weight_pad(group.payouts.len());
		for (idx, root) in group.inputs.iter().enumerate() {
			let clause = if *root.policy() == ServerVtxoPolicy::ServerOwned {
				None
			} else {
				Some(self.signer.find_signable_clause(root).await
					.with_context(|| format!("no expiry clause for {}", root.id()))?)
			};
			let sequence = clause.as_ref().and_then(|clause| clause.sequence())
				.unwrap_or(Sequence::ZERO);
			let witness_size = clause.as_ref().map(|clause| clause.witness_size(root))
				.unwrap_or(66);
			let extra_wu = if idx == 0 { base_overhead_wu } else { 0 };
			clauses.push((clause, Weight::from_wu(u64::try_from(witness_size)?.saturating_add(extra_wu)), sequence));
		}
		// Try funding purely from the expired roots first so reclaimed operator
		// liquidity goes to `drain_spk`. If the roots cannot cover the fee (or
		// prior sponsor inputs are carried over), return all change to watchman.
		let mut sponsored = !prior_sponsors.is_empty();
		let mut watchman_change: Option<ScriptBuf> = None;
		let mut forced_sponsors = Vec::new();
		let (mut psbt, change_spk) = loop {
			let active_drain = if sponsored {
				watchman_change.get_or_insert_with(|| {
					wallet.next_unused_address(KEYCHAIN).script_pubkey()
				}).clone()
			} else {
				drain_spk.clone()
			};
			let mut builder = wallet.build_tx();
			builder.version(2)
				.nlocktime(view.height.to_locktime().context("invalid payout lock height")?)
				.set_exact_sequence(Sequence::ZERO)
				.only_witness_utxo()
				.unspendable(unspendable.clone())
				.drain_to(active_drain.clone())
				.fee_rate(target)
				.manually_selected_only();
			for (root, (_, weight, sequence)) in group.inputs.iter().zip(&clauses) {
				builder.add_foreign_utxo_with_sequence(root.point(), psbt::Input {
					witness_utxo: Some(root.txout()), ..Default::default()
				}, *weight, *sequence).context("adding the expired tree to the payout")?;
			}
			for (outpoint, txout, weight, sequence) in &prior_sponsors {
				builder.add_foreign_utxo_with_sequence(*outpoint, psbt::Input {
					witness_utxo: Some(txout.clone()), ..Default::default()
				}, *weight, *sequence).context("reusing confirmed watchman fee input")?;
			}
			for point in &forced_sponsors {
				builder.add_utxo(*point).context("adding watchman payout sponsor")?;
			}
			builder.set_recipients(group.payouts.iter()
				.map(|out| (out.script_pubkey.clone(), out.value)).collect());
			match builder.finish() {
				Ok(psbt) => break (psbt, active_drain),
				Err(CreateTxError::CoinSelection(missing)) => {
					// Never spend watchman funds to sponsor an operator-only sweep
					// whose expired root cannot cover its own mining fee.
					if group.payouts.is_empty() {
						return Err(UneconomicalOperatorSweep.into());
					}
					let shortfall = missing.needed.checked_sub(missing.available).unwrap_or(Amount::ZERO);
					let Some(point) = next_sponsor_utxo(
						&available_sponsors, &forced_sponsors, shortfall, self.config.min_cpfp_amount,
					) else {
						return Err(CreateTxError::CoinSelection(missing))
							.context("funding expiry payout");
					};
					sponsored = true;
					forced_sponsors.push(point);
				},
				Err(error) => return Err(error).context("funding expiry payout"),
			}
		};
		wallet.sign_known_inputs(&mut psbt)?;
		let prevouts = psbt.inputs.iter().map(|input| input.witness_utxo.clone()
			.context("payout PSBT lacks a witness prevout"))
			.collect::<anyhow::Result<Vec<_>>>()?;
		let mut tx = psbt.unsigned_tx.clone();
		for (index, input) in tx.input.iter_mut().enumerate() {
			if !group.inputs.iter().any(|root| root.point() == input.previous_output) {
				input.witness = psbt.inputs[index].final_script_witness.clone()
					.context("watchman fee input was not finalized")?;
			}
		}
		let prevouts_ref = sighash::Prevouts::All(&prevouts);
		let mut cache = sighash::SighashCache::new(&mut tx);
		for (root, (clause, _, _)) in group.inputs.iter().zip(&clauses) {
			let index = cache.transaction().input.iter().position(|input|
				input.previous_output == root.point())
				.context("expired tree disappeared from payout")?;
			let witness = if let Some(clause) = clause {
				self.signer.sign_input_with_clause(root, clause, index, &mut cache, &prevouts_ref).await?
			} else {
				self.signer.sign_input_with_keyspend(root, index, &mut cache, &prevouts_ref).await?
			};
			*cache.witness_mut(index).context("missing payout witness slot")? = witness;
		}
		let fee = psbt.fee().context("calculating expiry payout fee")?;
		ensure!(fee >= target.fee_wu(tx.weight()).context("payout fee overflow")?,
			"payout fee falls below target");
		Ok((tx, fee, change_spk))
	}

	/// Publish or fee bump the transaction of each decided payout.
	async fn process_expiry_payouts(&self) -> anyhow::Result<()> {
		let groups = self.db.read(async |t| t.pending_expiry_payouts().await).await?;
		for group in groups {
			// A block can arrive while a payout is built, so each payout reads
			// the current watchman tip.
			let Some(view) = self.db.read(async |t| t.get_highest_block(BlockTable::Watchmand).await).await? else { break; };
			let id = group.id;
			if let Err(error) = self.process_expiry_payout(view, group).await {
				if error.downcast_ref::<UneconomicalOperatorSweep>().is_some() {
					debug!(expiry_payout_id = id, "Deferring uneconomical operator-only expiry sweep");
				} else {
					warn!(expiry_payout_id = id, error = %format_args!("{error:#}"), "Expiry payout remains pending");
				}
			}
		}
		Ok(())
	}

	async fn process_expiry_payout(&self, view: BlockRef, group: PendingExpiryPayout) -> anyhow::Result<()> {
		let target = self.fee_estimator.regular();
		let mut bump_target = target;
		let mut bump = false;
		let mut in_mempool = false;
		let mut replaced_fee = Amount::ZERO;
		if let Some((latest, latest_fee)) = &group.latest {
			let latest_txid = latest.compute_txid();
			let status = bcd::tx_status(&self.bitcoind, latest_txid).await?;
			replaced_fee = *latest_fee;
			let mut replaced_rate = latest_fee.div_by_weight_ceil(latest.weight())
				.unwrap_or(FeeRate::ZERO);
			if matches!(status, TxStatus::Mempool) {
				in_mempool = true;
				if let Some(spend) = self.measure_mempool_tx(latest_txid).await? {
					let pkg_fee = spend.fee + spend.descendants_fee;
					let pkg_vsize = spend.vsize + spend.descendants_vsize;
					replaced_fee = pkg_fee.max(*latest_fee);
					if let Some(pkg_rate) = Weight::from_vb(pkg_vsize)
						.and_then(|w| pkg_fee.div_by_weight_ceil(w))
					{
						replaced_rate = replaced_rate.max(pkg_rate);
					}
					bump = spend.fee_rate < target;
				} else {
					bump = replaced_rate < target;
				}
			} else {
				bump = replaced_rate < target;
			}
			if matches!(status, TxStatus::Mempool) && !bump {
				// An earlier mempool snapshot can evict the wallet's copy in
				// the gap between storing and broadcasting the payout. Core's
				// mempool is authoritative; restore its fee-input reservation.
				let mut wallet = self.watchman_wallet.lock().await;
				let graph = wallet.tx_graph();
				let evicted = graph.get_last_evicted(latest_txid);
				let last_seen = graph.get_tx_node(latest_txid).and_then(|node| node.last_seen);
				if graph.get_tx(latest_txid).is_none() || evicted.is_some_and(|at| last_seen.is_none_or(|seen| seen <= at)) {
					for root in &group.inputs { wallet.insert_txout(root.point(), root.txout()); }
					let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
					let seen_at = evicted.map_or(now, |at| now.max(at.saturating_add(1)));
					wallet.apply_unconfirmed_txs([(latest.clone(), seen_at)]);
					wallet.persist().await?;
				}
			}
			if matches!(status, TxStatus::Confirmed(_)) || (matches!(status, TxStatus::Mempool) && !bump) {
				self.db.write(async |t| t.mark_expiry_payout_broadcast(group.id).await).await?;
				return Ok(());
			}
			if bump {
				bump_target = target.max(saturating_add_feerates(
					replaced_rate, self.config.incremental_relay_fee));
			}
		}
		verify_expiry_tip(view, &self.bitcoind).await?;
		let mut wallet = self.watchman_wallet.lock().await;
		let roots = group.inputs.iter().map(|root| root.point()).collect::<BTreeSet<_>>();
		let mut prior_seen = None;
		if let Some((latest, latest_fee)) = &group.latest {
			let latest_txid = latest.compute_txid();
			let tip_height = wallet.latest_checkpoint().height();
			// Check sponsor usability BEFORE restoring an unpersisted `latest`
			// so restoring it cannot shadow a newer conflicting canonical tx.
			if !bump && latest.input.iter()
				.filter(|input| !roots.contains(&input.previous_output))
				.any(|input| prior_sponsor_unusable(&wallet, input.previous_output, &group.attempt_txids, tip_height))
			{
				// Prior sponsor was spent elsewhere, unconfirmed, or dropped by a reorg
				// while the prior attempt is out of mempool; rebuild with fresh confirmed
				// watchman inputs and raise the fee so `store_expiry_attempt` accepts it.
				let latest_rate = latest_fee.div_by_weight_ceil(latest.weight())
					.unwrap_or(FeeRate::ZERO);
				bump_target = target.max(saturating_add_feerates(
					latest_rate, self.config.incremental_relay_fee));
				bump = true;
			}
			// A crash can store an attempt without the wallet changes that follow it.
			// When we will re-broadcast `latest` as-is (`!bump`), restore with
			// `seen_at = 0` so it reserves its inputs without overriding any newer tx.
			if !bump && wallet.tx_graph().get_tx(latest_txid).is_none() {
				for root in &group.inputs { wallet.insert_txout(root.point(), root.txout()); }
				wallet.apply_unconfirmed_txs([(latest.clone(), 0)]);
				wallet.persist().await?;
			}
			prior_seen = wallet.tx_graph().get_tx_node(latest_txid).and_then(|node| node.last_seen);
		}
		let max_fee = self.config.expiry_payout_max_fee_rate;
		let (payout, fee, sweep_index, change_spk) = if let (Some((latest, fee)), false) = (&group.latest, bump) {
			(latest.clone(), *fee, None, None)
		} else {
			let (skipped, index, drain) = self.db.read(async |t| self.destination.script(t, &group.payouts).await).await?;
			let prior = group.latest.as_ref().map(|(tx, _)| tx);
			let (mut payout, mut fee, mut change_spk) = self.build_expiry_payout(
				&mut wallet, &group, view, bump_target, prior, &drain).await?;
			// Enforce BIP125 Rules 3 & 4 (for mempool replacements) and strict
			// fee increase for `store_expiry_attempt` when weight shrank.
			if let Some((_, prior_fee)) = &group.latest {
				let min_bump = if in_mempool {
					self.config.incremental_relay_fee.fee_wu(payout.weight())
						.unwrap_or(Amount::from_sat(1))
						.max(Amount::from_sat(1))
				} else {
					Amount::from_sat(1)
				};
				let min_fee = replaced_fee.max(*prior_fee)
					.checked_add(min_bump)
					.unwrap_or(Amount::MAX_MONEY);
				if fee < min_fee {
					let min_rate = min_fee.div_by_weight_ceil(payout.weight())
						.context("replacement feerate overflow")?;
					let raised = bump_target.max(min_rate);
					(payout, fee, change_spk) = self.build_expiry_payout(
						&mut wallet, &group, view, raised, prior, &drain).await?;
				}
			}
			let checks = bcd::test_mempool_accept(&self.bitcoind, &[&payout]).await
				.context("preflighting expiry payout")?;
			ensure!(checks.len() == 1 && checks[0].allowed,
				"Core preflight rejected expiry payout: {:?}",
				checks.first().and_then(|check| check.reject_reason.as_deref()));
			let sweep_index = index.filter(|_| payout.output.iter().any(|out| out.script_pubkey == drain))
				.or(skipped);
			(payout, fee, sweep_index, Some(change_spk))
		};
		let payout_txid = payout.compute_txid();
		let is_new_attempt = group.latest.as_ref().is_none_or(|(tx, _)| tx.compute_txid() != payout_txid);
		let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
		let seen_at = next_payout_seen_at(
			now,
			prior_seen,
			wallet.tx_graph().get_last_evicted(payout_txid),
		);
		let db_res = self.db.write(async |t| {
			if let Some(index) = sweep_index {
				t.advance_sweep_index(index).await?;
			}
			t.store_expiry_attempt(view, group.id, &payout, fee, change_spk.as_ref(), max_fee).await?;
			for root in &group.inputs { wallet.insert_txout(root.point(), root.txout()); }
			wallet.apply_unconfirmed_txs([(payout.clone(), seen_at)]);
			if let Some(change) = wallet.staged() {
				t.store_changeset(wallet.kind(), change).await?;
			}
			Ok(())
		}).await;
		if let Err(error) = db_res {
			// Undo unpersisted in-memory tx reservation if a new attempt's DB write rolled back.
			let _ = wallet.take_staged();
			if is_new_attempt {
				wallet.apply_evicted_txs([(payout_txid, seen_at.saturating_add(1))]);
				let _ = wallet.take_staged();
			}
			return Err(error);
		}
		let _ = wallet.take_staged();
		crate::telemetry::set_wallet_balance(wallet.kind(), wallet.balance());
		drop(wallet);
		verify_expiry_tip(view, &self.bitcoind).await?;
		if !matches!(bcd::tx_status(&self.bitcoind, payout.compute_txid()).await?, TxStatus::Confirmed(_)) {
			bcd::broadcast_tx(&self.bitcoind, &payout).await?;
		}
		self.db.write(async |t| t.mark_expiry_payout_broadcast(group.id).await).await?;
		Ok(())
	}

	/// Decide the payout of each expired root and send pending payouts on a new tip.
	async fn expiry_decision_pass(
		&self, mut roots: Vec<ServerVtxo>, mut last_payout_tip: Option<BlockRef>,
	) -> anyhow::Result<()> {
		// An exposed user VTXO follows its own claim and refund rules.
		roots.retain(|root| !matches!(root.policy(), ServerVtxoPolicy::User(_)));
		roots.sort_by_key(|root| root.expiry_height());
		for root in roots {
			let id = root.id();
			if let Err(error) = self.decide_expiry_root(root).await {
				warn!(root = %id, error = %format_args!("{error:#}"), "Expiry payout decision failed");
			}
			let tip = self.db.read(async |t| t.get_highest_block(BlockTable::Watchmand).await).await?;
			if tip.is_some() && tip != last_payout_tip {
				self.process_expiry_payouts().await?;
				last_payout_tip = tip;
			}
		}
		Ok(())
	}

	/// Decide one root: one expiry payout and one payout transaction. Each
	/// root reads the current watchman tip, so a new block does not stop a
	/// long pass.
	///
	/// Each owner pays the payout weight at the regular feerate of this
	/// moment, the feerate that the payout transaction is built with.
	async fn decide_expiry_root(&self, root: ServerVtxo) -> anyhow::Result<()> {
		let Some(view) = self.db.read(async |tx| tx.get_highest_block(BlockTable::Watchmand).await).await? else {
			return Ok(());
		};
		verify_expiry_tip(view, &self.bitcoind).await?;
		let Some(plan) = self.db.read(async |tx| tx.plan_expiry_root(view, root.clone()).await).await? else {
			return Ok(());
		};
		let fee_rate = self.fee_estimator.regular();
		let owner_fee = ExpiryPayoutFees { weight_vb: self.config.expiry_payout_weight_vb }
			.calculate(fee_rate).context("expiry payout fee overflow")?;
		let id = self.db.write(async |tx| tx.commit_expiry_root(view, plan, owner_fee).await).await?;
		info!(expiry_payout_id = id, root = %root.id(), fee_rate_sat_per_kwu = fee_rate.to_sat_per_kwu(),
			owner_fee_sat = owner_fee.to_sat(), "Expiry payout decision committed");
		Ok(())
	}
}

/// Extra weight units that BDK omits when funding foreign segwit inputs:
/// +2 wu for the segwit marker and flag (BDK weighs the base tx with 0 inputs)
/// and +8 wu when adding the excess output expands the vout VarInt from 252 to 253.
fn foreign_payout_weight_pad(owner_outputs: usize) -> u64 {
	2 + if owner_outputs == 252 { 8 } else { 0 }
}

/// Returns a monotonic `last_seen` timestamp strictly newer than both any prior
/// attempt and any prior eviction so BDK canonicalization never tie-breaks on txid.
fn next_payout_seen_at(now: u64, prior_seen: Option<u64>, last_evicted: Option<u64>) -> u64 {
	let floor = match (prior_seen, last_evicted) {
		(Some(a), Some(b)) => Some(a.max(b)),
		(a, b) => a.or(b),
	};
	floor.map_or(now, |prev| now.max(prev.saturating_add(1)))
}

/// Pick the next confirmed watchman UTXO to sponsor a fee shortfall: prefer the
/// smallest unused UTXO that covers `shortfall` on its own (plus 500 sat headroom
/// for input/change overhead), otherwise fall back to the largest unused UTXO.
/// Prefers leaving at least `min_cpfp_reserve` in remaining confirmed UTXOs when
/// possible, but falls back without the reserve constraint so owner payouts are
/// never stalled on a funded wallet.
/// Expects `available_sponsors` to be sorted ascending by value.
fn next_sponsor_utxo(
	available_sponsors: &[(OutPoint, Amount)],
	forced_sponsors: &[OutPoint],
	shortfall: Amount,
	min_cpfp_reserve: Amount,
) -> Option<OutPoint> {
	let target = shortfall.checked_add(Amount::from_sat(500)).unwrap_or(Amount::MAX_MONEY);
	let pick = |predicate: &dyn Fn(&OutPoint, Amount) -> bool| {
		available_sponsors.iter()
			.find(|(point, value)| predicate(point, *value) && *value >= target)
			.or_else(|| available_sponsors.iter().rev().find(|(point, value)| predicate(point, *value)))
			.map(|(point, _)| *point)
	};
	if min_cpfp_reserve > Amount::ZERO && available_sponsors.len() > 1 {
		let unused_total = available_sponsors.iter()
			.filter(|(p, _)| !forced_sponsors.contains(p))
			.fold(0u64, |acc, (_, v)| acc.saturating_add(v.to_sat()));
		if let Some(point) = pick(&|point, value| {
			!forced_sponsors.contains(point)
				&& unused_total.saturating_sub(value.to_sat()) >= min_cpfp_reserve.to_sat()
		}) {
			return Some(point);
		}
	}
	pick(&|point, _| !forced_sponsors.contains(point))
}

const COINBASE_MATURITY: u32 = 100;

/// Whether `out` is a confirmed, unlocked, and (if coinbase) mature watchman UTXO.
fn is_mature_sponsor(wallet: &PersistedWallet, out: &LocalOutput, tip_height: u32) -> bool {
	if wallet.is_outpoint_locked(out.outpoint) {
		return false;
	}
	let ChainPosition::Confirmed { anchor, .. } = out.chain_position else {
		return false;
	};
	if wallet.tx_graph().get_tx(out.outpoint.txid).is_some_and(|tx| tx.is_coinbase()) {
		let confs = tip_height.saturating_sub(anchor.block_id.height).saturating_add(1);
		if confs < COINBASE_MATURITY {
			return false;
		}
	}
	true
}

/// Whether a prior sponsor input can no longer fund a payout attempt: it was
/// spent by another canonical tx outside this payout's attempts, locked,
/// disappeared from the wallet, or unconfirmed/immature.
fn prior_sponsor_unusable(
	wallet: &PersistedWallet,
	outpoint: OutPoint,
	ignore_txids: &BTreeSet<Txid>,
	tip_height: u32,
) -> bool {
	let usable = wallet.list_output()
		.find(|out| out.outpoint == outpoint)
		.is_some_and(|out| is_mature_sponsor(wallet, &out, tip_height));
	!usable || sponsor_spent_elsewhere(wallet, outpoint, ignore_txids)
}

/// Whether `outpoint` is already spent by another canonical transaction in `wallet`
/// outside `ignore_txids`.
fn sponsor_spent_elsewhere(
	wallet: &PersistedWallet,
	outpoint: OutPoint,
	ignore_txids: &BTreeSet<Txid>,
) -> bool {
	wallet.transactions().any(|tx| {
		!ignore_txids.contains(&tx.tx_node.txid)
			&& tx.tx_node.tx.input.iter().any(|input| input.previous_output == outpoint)
	})
}

#[cfg(test)]
mod tests {
	use super::*;
	use bdk_wallet::KeychainKind;
	use bitcoin::hashes::Hash;
	use bitcoin::secp256k1::Keypair;
	use bitcoin::{Network, ScriptBuf, TxIn, TxOut, Witness};

	#[test]
	fn foreign_payout_weight_pad_covers_even_feerates_and_252_owners() {
		let kp = Keypair::from_seckey_slice(&crate::SECP, &[7u8; 32]).unwrap();
		let p2tr_spk = ScriptBuf::new_p2tr(&crate::SECP, kp.x_only_public_key().0, None);
		let root_outpoint = OutPoint::new(Txid::from_byte_array([1u8; 32]), 0);
		// Mainnet height (~900_000) TimelockSignClause witness size is 141 wu (odd).
		let mainnet_witness_wu = 141u64;
		let drain_wu = 4 * (8 + 1 + p2tr_spk.len() as u64);

		for owner_count in [1usize, 5, 252] {
			let pad = foreign_payout_weight_pad(owner_count);
			let base_tx = Transaction {
				version: bitcoin::transaction::Version::TWO,
				lock_time: bitcoin::absolute::LockTime::from_height(900_000).unwrap(),
				input: vec![],
				output: (0..owner_count).map(|_| TxOut {
					value: Amount::from_sat(10_000),
					script_pubkey: p2tr_spk.clone(),
				}).collect(),
			};
			// Replicate BDK 3.2.0 fee formula: tx.weight() (0 inputs) + (165 + sat_wu) + drain_wu.
			let bdk_input_wu = TxIn::default().segwit_weight().to_wu() + mainnet_witness_wu + pad;

			// Build exact signed tx with 1 segwit root input + owner_count outputs + 1 drain output.
			let mut signed_tx = base_tx.clone();
			let mut witness = Witness::new();
			// Construct a 141-byte serialized witness matching TimelockSignClause at height 900_000.
			witness.push([0u8; 64]);
			witness.push([0u8; 40]);
			witness.push([0u8; 33]);
			assert_eq!(bitcoin::consensus::serialize(&witness).len() as u64, mainnet_witness_wu);
			signed_tx.input.push(TxIn {
				previous_output: root_outpoint,
				script_sig: ScriptBuf::new(),
				sequence: Sequence::ZERO,
				witness,
			});
			signed_tx.output.push(TxOut {
				value: Amount::from_sat(5_000),
				script_pubkey: p2tr_spk.clone(),
			});

			for sat_per_vb in [1u32, 2, 3, 4, 6, 8, 10, 25, 100] {
				let rate = FeeRate::from_sat_per_vb_u32(sat_per_vb);
				let bdk_fee = rate * base_tx.weight()
					+ rate * Weight::from_wu(bdk_input_wu)
					+ rate * Weight::from_wu(drain_wu);
				let required_fee = rate.fee_wu(signed_tx.weight()).unwrap();
				assert!(
					bdk_fee >= required_fee,
					"owners={owner_count} rate={sat_per_vb} sat/vB: bdk_fee={bdk_fee} < required={required_fee}",
				);
			}
		}
	}

	#[test]
	fn next_payout_seen_at_is_strictly_monotonic() {
		assert_eq!(next_payout_seen_at(1_000, None, None), 1_000);
		assert_eq!(next_payout_seen_at(1_000, Some(1_000), None), 1_001);
		assert_eq!(next_payout_seen_at(1_000, Some(1_005), Some(1_002)), 1_006);
		assert_eq!(next_payout_seen_at(1_000, Some(999), Some(1_000)), 1_001);
		assert_eq!(next_payout_seen_at(1_010, Some(1_000), Some(1_005)), 1_010);
	}

	#[test]
	fn sponsored_payout_returns_change_to_watchman_not_external_drain() {
		let xpriv = bitcoin::bip32::Xpriv::new_master(Network::Regtest, &[42u8; 32]).unwrap();
		let desc = format!("tr({xpriv}/0/*)");
		let mut wallet = bdk_wallet::Wallet::create_single(desc)
			.network(Network::Regtest)
			.create_wallet_no_persist()
			.unwrap();
		let own_addr = wallet.reveal_next_address(KeychainKind::External).address;
		let funding_tx = Transaction {
			version: bitcoin::transaction::Version::TWO,
			lock_time: bitcoin::absolute::LockTime::ZERO,
			input: vec![TxIn::default()],
			output: vec![TxOut {
				value: Amount::from_sat(50_000_000),
				script_pubkey: own_addr.script_pubkey(),
			}],
		};
		let block = bitcoin::BlockHash::from_byte_array([9u8; 32]);
		let anchor = bdk_wallet::chain::ConfirmationBlockTime {
			block_id: bdk_wallet::chain::BlockId { height: 100, hash: block },
			confirmation_time: 1_700_000_000,
		};
		wallet.apply_unconfirmed_txs([(funding_tx.clone(), 1_700_000_000)]);
		let mut update = bdk_wallet::chain::TxUpdate::default();
		update.anchors.insert((anchor, funding_tx.compute_txid()));
		wallet.apply_update(bdk_wallet::Update {
			tx_update: update,
			..Default::default()
		}).unwrap();

		let external_kp = Keypair::from_seckey_slice(&crate::SECP, &[99u8; 32]).unwrap();
		let external_drain = ScriptBuf::new_p2tr(&crate::SECP, external_kp.x_only_public_key().0, None);
		let watchman_change = wallet.next_unused_address(KeychainKind::External).script_pubkey();
		assert_ne!(watchman_change, external_drain);
		assert!(wallet.is_mine(watchman_change.clone()));
		assert!(!wallet.is_mine(external_drain));
	}

	#[test]
	fn next_sponsor_utxo_prefers_smallest_sufficient_then_largest() {
		let op = |vout| OutPoint::new(Txid::from_byte_array([3u8; 32]), vout);
		let sponsors = vec![
			(op(0), Amount::from_sat(1_000)),
			(op(1), Amount::from_sat(10_000)),
			(op(2), Amount::from_sat(50_000_000)),
		];
		// Small shortfall picks the 10k UTXO rather than locking up the 50M UTXO.
		assert_eq!(next_sponsor_utxo(&sponsors, &[], Amount::from_sat(1_000), Amount::ZERO), Some(op(1)));
		// Very small shortfall (400 sat + 500 headroom <= 1000) picks the 1k UTXO.
		assert_eq!(next_sponsor_utxo(&sponsors, &[], Amount::from_sat(400), Amount::ZERO), Some(op(0)));
		// Huge shortfall larger than every single UTXO picks the largest unused UTXO first.
		assert_eq!(next_sponsor_utxo(&sponsors, &[], Amount::from_sat(60_000_000), Amount::ZERO), Some(op(2)));
		assert_eq!(next_sponsor_utxo(&sponsors, &[op(2)], Amount::from_sat(60_000_000), Amount::ZERO), Some(op(1)));
		assert_eq!(next_sponsor_utxo(&sponsors, &[op(0), op(1), op(2)], Amount::from_sat(100), Amount::ZERO), None);
		// With a CPFP reserve of 200k, the 50M UTXO is preferred to stay in reserve
		// while smaller UTXOs exist, and used as fallback once nothing else remains.
		assert_eq!(next_sponsor_utxo(&sponsors, &[], Amount::from_sat(60_000_000), Amount::from_sat(200_000)), Some(op(1)));
		assert_eq!(next_sponsor_utxo(&sponsors, &[op(1), op(0)], Amount::from_sat(1_000), Amount::from_sat(200_000)), Some(op(2)));
		// A dust UTXO alongside a large UTXO never bricks owner sponsorship.
		let mixed = vec![(op(0), Amount::from_sat(500)), (op(1), Amount::from_sat(50_000_000))];
		assert_eq!(next_sponsor_utxo(&mixed, &[op(0)], Amount::from_sat(1_500), Amount::from_sat(10_000)), Some(op(1)));
		// A single-UTXO wallet is still allowed to sponsor owner payouts.
		assert_eq!(next_sponsor_utxo(&[sponsors[2]], &[], Amount::from_sat(1_000), Amount::from_sat(200_000)), Some(op(2)));
	}
}
