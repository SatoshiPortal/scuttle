//! Expiry payouts.
//!
//! A server in expiry payout mode records an owner mailbox key `M` for every
//! VTXO it co-signs. When the tree of a VTXO expires, the server pays the
//! VTXO to `tr(M)`, minus a payout fee. The wallet sends its mailbox in every
//! request that makes a VTXO, checks the owner mailbox of every VTXO that it
//! receives, and records the payout that the server reports for an expired
//! VTXO.
//!
//! The wallet is in expiry payout mode when it negotiated
//! [server_rpc::pver::PROTOCOL_VERSION_SCUTTLE_EXPIRY_PAYOUT] with the server.
//! In any other mode, the functions here do nothing.

use std::collections::{HashMap, HashSet};
use std::str::FromStr;

use anyhow::Context;
use bitcoin::{Amount, OutPoint, ScriptBuf, SignedAmount, Transaction};
use bitcoin_ext::{BlockHeight, TxStatus};
use bitcoin::secp256k1::Keypair;
use log::warn;
use serde::{Deserialize, Serialize};

use ark::{ProtocolEncoding, Vtxo, VtxoId, VtxoPolicy};
use ark::address::VtxoDelivery;
use ark::attestations::LightningSendIntent;
use ark::fees::{DEFAULT_EXPIRY_PAYOUT_WEIGHT_VB, ExpiryPayoutFees};
use ark::lightning::Bolt11InvoiceExt;
use ark::mailbox::BlindedMailboxIdentifier;
use ark::vtxo::Full;
use server_rpc::protos::{self, VtxoSpendState};

use crate::Wallet;
use crate::actions::WalletAction;
use crate::actions::lightning::{pay, receive};
use crate::actions::offboard::{self, Offboard};
use crate::daemon::tip_watcher::TipSource;
use crate::movement::MovementStatus;
use crate::movement::update::MovementUpdate;
use crate::round::RoundParticipation;
use crate::vtxo::{VtxoLockHolder, VtxoState, VtxoStateKind, WalletVtxo};
use crate::vtxo::selection::InputSelection;

/// The state of the expiry payout of a VTXO, as the server reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExpiryPayoutState {
	/// The payout transaction is less than six blocks deep.
	Pending,
	/// The payout transaction is at least six blocks deep.
	Paid,
	/// The payout fee is not less than the VTXO amount, so the server pays
	/// nothing.
	Forfeited,
}

impl ExpiryPayoutState {
	pub fn as_str(self) -> &'static str {
		match self {
			Self::Pending => "pending",
			Self::Paid => "paid",
			Self::Forfeited => "forfeited",
		}
	}

	/// The wallet state of a VTXO that has an expiry payout. The server no
	/// longer accepts the VTXO, so it is spent, unless the wallet exited it.
	pub(crate) fn vtxo_state(current: &VtxoState) -> VtxoState {
		match current {
			VtxoState::Exited => VtxoState::Exited,
			_ => VtxoState::Spent,
		}
	}
}

impl FromStr for ExpiryPayoutState {
	type Err = anyhow::Error;

	fn from_str(s: &str) -> Result<Self, Self::Err> {
		match s {
			"pending" => Ok(Self::Pending),
			"paid" => Ok(Self::Paid),
			"forfeited" => Ok(Self::Forfeited),
			_ => bail!("unknown expiry payout state: {}", s),
		}
	}
}

/// The expiry payout of a VTXO, as the server reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpiryPayout {
	pub status: ExpiryPayoutState,
	/// The amount of the VTXO.
	pub gross: Amount,
	/// The payout fee.
	pub fee: Amount,
	/// The amount paid on-chain, zero for a forfeited VTXO.
	pub payout: Amount,
	/// The payout address of this wallet, `tr(M)` of its mailbox key `M`.
	pub address: bitcoin::Address,
}

/// The status of a VTXO from a server in expiry payout mode.
pub(crate) struct ServerVtxoStatus {
	pub state: VtxoSpendState,
	/// Whether the owner mailbox of the VTXO is the mailbox of this wallet.
	pub own_mailbox: bool,
	pub payout: Option<ExpiryPayoutState>,
}

impl ServerVtxoStatus {
	/// Whether the VTXO is spent on the server.
	pub(crate) fn is_spent(&self) -> bool {
		self.payout.is_some() || self.state == VtxoSpendState::Spent
	}
}

/// The inputs of a round that one expired tree output held, and the payout that
/// the server reports for them.
#[derive(Default)]
struct RootPayout {
	expiry: BlockHeight,
	gross: Amount,
	payout: Amount,
	/// The amount of the inputs that the server reports no payout for.
	unpaid: Amount,
}

impl RootPayout {
	/// The server charges an owner one fee for each root and does not pay a
	/// remainder below dust. The inputs it pays nothing for are then worth
	/// less than the fee and dust together.
	fn unpaid_is_uneconomical(&self, fee: Amount, dust: Amount) -> bool {
		self.unpaid < fee + dust
	}
}

impl Wallet {
	/// The fee that this wallet expects for one root paid by `tx`: at the
	/// feerate that `tx` paid the miners or at the wallet's own estimate,
	/// whichever is higher. The feerate of the server's decision is not on
	/// the chain.
	async fn expected_payout_fee(&self, tx: &Transaction) -> anyhow::Result<Amount> {
		let mut fee = Amount::ZERO;
		for input in &tx.input {
			let prev = input.previous_output;
			let parent = self.chain().get_tx(&prev.txid).await?.context("missing payout prevout")?;
			let value = parent.output.get(prev.vout as usize).context("missing payout input")?.value;
			fee = fee.checked_add(value).context("payout input overflow")?;
		}
		for output in &tx.output {
			fee = fee.checked_sub(output.value).context("payout fee underflow")?;
		}
		let mined = fee.div_by_weight_ceil(tx.weight()).context("payout feerate overflow")?;
		let rate = mined.max(self.chain().fee_rates().await.regular);
		ExpiryPayoutFees { weight_vb: DEFAULT_EXPIRY_PAYOUT_WEIGHT_VB }
			.calculate(rate).context("payout fee overflow")
	}

	/// The last confirmed output on the path from the chain anchor to `vtxo`.
	/// If a part of the tree is on chain, an expiry payout spends this output
	/// instead of the chain anchor.
	async fn confirmed_path_output(&self, vtxo: &Vtxo<Full>) -> anyhow::Result<OutPoint> {
		let mut point = vtxo.chain_anchor();
		for item in vtxo.transactions() {
			let txid = item.tx.compute_txid();
			if self.chain().refresh_tx_status(txid).await?.confirmed_height().is_none() {
				break;
			}
			point = OutPoint::new(txid, item.output_idx as u32);
		}
		Ok(point)
	}

	/// Whether the chain shows that every input of a round was paid out at its
	/// expiry, with six confirmations. Only then can the wallet drop a round
	/// whose forfeits may have gone out.
	///
	/// Fails if the chain contradicts a final receipt of the server.
	pub(crate) async fn verify_round_settled_by_expiry_payouts(
		&self, participation: &RoundParticipation,
	) -> anyhow::Result<bool> {
		let inputs = &participation.inputs;
		let Some(start) = inputs.iter().map(|v| v.expiry_height()).min() else { return Ok(false) };
		// Read the tip before the path of each input. A path transaction as
		// deep as a payout has to be is then found confirmed.
		let tip = TipSource::tip_ref(self.chain().as_ref()).await?.height;
		if inputs.iter().any(|v| v.expiry_height() > tip) {
			return Ok(false);
		}
		let ids = inputs.iter().map(|v| v.id()).collect::<Vec<_>>();
		if !self.check_expiry_payout(&ids).await? {
			return Ok(false);
		}
		let mut roots = HashMap::<OutPoint, RootPayout>::new();
		for input in inputs {
			if self.get_vtxo_by_id(input.id()).await?.state != VtxoState::Spent {
				return Ok(false);
			}
			let Some(receipt) = self.expiry_payout(input.id()).await? else { return Ok(false) };
			if receipt.status == ExpiryPayoutState::Pending {
				return Ok(false);
			}
			ensure!(receipt.gross == input.amount()
				&& receipt.fee.checked_add(receipt.payout) == Some(receipt.gross)
				&& (receipt.payout == Amount::ZERO) == (receipt.status == ExpiryPayoutState::Forfeited),
				"the expiry payout receipt of VTXO {} is inconsistent", input.id(),
			);
			let root = roots.entry(self.confirmed_path_output(input).await?).or_default();
			root.expiry = root.expiry.max(input.expiry_height());
			root.gross = root.gross.checked_add(receipt.gross).context("payout gross overflow")?;
			root.payout = root.payout.checked_add(receipt.payout).context("payout overflow")?;
			if receipt.payout == Amount::ZERO {
				root.unpaid = root.unpaid.checked_add(receipt.gross).context("payout gross overflow")?;
			}
		}
		// The scan below reads every block since the expiry on bitcoind.
		for point in roots.keys() {
			if !self.chain().outpoint_spent_confirmed(*point).await? {
				return Ok(false);
			}
		}

		#[allow(deprecated)]
		let spends = self.chain().txs_spending_inputs(roots.keys().copied(), start).await?;
		let script = self.payout_script();
		let mut payments = HashMap::new();
		for (point, root) in roots {
			let Some(&(txid, TxStatus::Confirmed(block))) = spends.get(&point) else { return Ok(false) };
			// The server counts six confirmations the same way.
			if block.height < root.expiry || tip.to_u32().saturating_sub(block.height.to_u32()) < 5
				|| self.chain().refresh_tx_status(txid).await? != TxStatus::Confirmed(block)
			{
				return Ok(false);
			}
			if !payments.contains_key(&txid) {
				let tx = self.chain().get_tx(&txid).await?.context("missing payout transaction")?;
				let paid = tx.output.iter().filter(|o| o.script_pubkey == script)
					.try_fold(Amount::ZERO, |sum, o| sum.checked_add(o.value)).context("payout overflow")?;
				payments.insert(txid, (self.expected_payout_fee(&tx).await?, paid));
			}
			// Roots can share a transaction, so count each payout output once.
			let (fee, paid) = payments.get_mut(&txid).context("missing payout")?;
			*paid = paid.checked_sub(root.payout).with_context(|| format!(
				"transaction {txid} pays this wallet less than the {} reported for {point}", root.payout,
			))?;
			ensure!(root.unpaid_is_uneconomical(*fee, script.minimal_non_dust()),
				"the server paid nothing for {} of {point}, more than the expected fee of {fee}", root.unpaid,
			);
			if root.payout > Amount::ZERO && root.gross - root.payout > *fee {
				warn!("The expiry payout of {point} in {txid} charged {}, more than the expected fee of {fee}",
					root.gross - root.payout);
			}
		}
		Ok(true)
	}

	/// Whether the wallet is connected to a server in expiry payout mode.
	///
	/// This does not connect: it is `false` while the wallet has no
	/// connection.
	pub(crate) async fn expiry_payouts(&self) -> bool {
		match self.server_cell().get() {
			Some(srv) => srv.expiry_payouts().await,
			None => false,
		}
	}

	/// Leave VTXOs at or past their expiry out of a payment on a server in
	/// expiry payout mode. The server pays such a VTXO to its owner and
	/// refuses a payment that spends it, so selecting one only makes the
	/// payment fail. A refresh does not use this selection and can still
	/// take an expired VTXO before the server decides its payout.
	pub(crate) async fn skip_expired_inputs(&self, selection: InputSelection) -> anyhow::Result<InputSelection> {
		if !self.expiry_payouts().await {
			return Ok(selection);
		}
		Ok(selection.expires_after(self.inner.chain.tip().await?))
	}

	/// The payout script `tr(M)` of this wallet's mailbox key `M`. A server in
	/// expiry payout mode pays the expired VTXOs of this wallet to it.
	pub fn payout_script(&self) -> ScriptBuf {
		ark::expiry_payout::payout_script(self.mailbox_keypair().public_key())
	}

	/// Set the blinded owner mailbox of every arkoor output for a server in
	/// expiry payout mode.
	///
	/// An output to `recipient` gets the blinded mailbox of the address.
	/// Any other output must have a key of this wallet, and gets the mailbox
	/// of this wallet blinded with that key.
	pub(crate) async fn bind_output_mailboxes(
		&self,
		parts: &mut [protos::ArkoorCosignRequest],
		recipient: Option<&ark::Address>,
	) -> anyhow::Result<()> {
		let (srv, ark_info) = self.require_server().await?;
		if !srv.expiry_payouts().await {
			return Ok(());
		}

		for part in parts.iter_mut() {
			for output in part.outputs.iter_mut().chain(part.isolated_outputs.iter_mut()) {
				let policy = VtxoPolicy::deserialize(&output.policy)?;
				let recipient_mailbox = match recipient {
					Some(address) if *address.policy() == policy => server_mailbox(address),
					_ => None,
				};
				let blinded_id = match recipient_mailbox {
					Some(blinded_id) => blinded_id,
					None => {
						let (_, keypair) = self.pubkey_keypair(&policy.user_pubkey().context("payout output needs an owner key")?).await?
							.context("arkoor output to another wallet has no recipient mailbox")?;
						self.mailbox_identifier().to_blinded(ark_info.mailbox_pubkey, &keypair)?
					},
				};
				output.blinded_mailbox_id = blinded_id.as_ref().to_vec();
			}
		}
		Ok(())
	}

	/// Whether `address` belongs to this wallet: its key, and for a server in
	/// expiry payout mode also its mailbox.
	pub(crate) async fn is_own_address(&self, address: &ark::Address) -> anyhow::Result<bool> {
		let Some(pubkey) = address.policy().user_pubkey() else { return Ok(false); };
		let Some((_, keypair)) = self.pubkey_keypair(&pubkey).await? else {
			return Ok(false);
		};
		let (srv, ark_info) = self.require_server().await?;
		if !srv.expiry_payouts().await {
			return Ok(true);
		}

		let blinded_id = self.mailbox_identifier().to_blinded(ark_info.mailbox_pubkey, &keypair)?;
		Ok(server_mailbox(address) == Some(blinded_id))
	}

	/// Sign a Lightning payment request for a server in expiry payout mode.
	///
	/// That server pays an invoice only for a request that the owner of the
	/// HTLC VTXOs signs. The nonce of the send makes the request unique, and a
	/// retry sends the same request again.
	pub(crate) async fn sign_lightning_payment(
		&self,
		send: &pay::LightningSend,
		htlcs: &pay::Htlcs,
		req: &mut protos::InitiateLightningPaymentRequest,
	) -> anyhow::Result<()> {
		let nonce = send.intent_nonce.context("the Lightning send has no request nonce")?;
		let (_, keypair) = self.pubkey_keypair(&send.htlc_key).await?
			.context("the HTLC key of the Lightning send is not in this wallet")?;
		let ark_info = self.require_ark_info().await?;

		let intent = LightningSendIntent::new(
			nonce, ark_info.server_pubkey, ark_info.network, &send.invoice, send.payment_amount,
			&htlcs.vtxo_ids, Some(htlcs.mailbox_id), req.retry_for_secs,
		);
		req.intent_nonce = Some(nonce.to_vec());
		req.source_owner_signature = intent.sign(&keypair).serialize().to_vec();
		Ok(())
	}

	/// Resolve the user keypair used to sign a VTXO status attestation without
	/// requiring Lightning preimages (which seed-recovered wallets do not hold).
	async fn status_attestation_key<P>(&self, vtxo: &Vtxo<P>) -> anyhow::Result<Option<Keypair>> {
		let Some(pubkey) = vtxo.policy().user_pubkey() else {
			return Ok(None);
		};
		Ok(self.pubkey_keypair(&pubkey).await?.map(|(_, kp)| kp))
	}

	/// The expiry payout that the server decided for a VTXO of this wallet,
	/// or `None` if it decided none.
	///
	/// This is what the server reports. Confirm the payout on-chain at the
	/// payout address before you count it as received.
	pub async fn expiry_payout(&self, vtxo_id: VtxoId) -> anyhow::Result<Option<ExpiryPayout>> {
		let vtxo = self.get_vtxo_by_id(vtxo_id).await?;
		let key = self.status_attestation_key(&vtxo.vtxo).await?
			.with_context(|| format!("missing signing key for VTXO {vtxo_id}"))?;
		let (mut statuses, _) = self.fetch_vtxo_statuses(&[(vtxo_id, &key)]).await?;
		let status = statuses.remove(&vtxo_id)
			.with_context(|| format!("the server returned no status for VTXO {vtxo_id}"))?;
		let Some(payout) = status.expiry_payout else {
			return Ok(None);
		};
		ensure!(status.owner_mailbox == self.mailbox_keypair().public_key().serialize(),
			"the expiry payout of VTXO {vtxo_id} goes to another mailbox",
		);

		let network = self.network().await?;
		Ok(Some(ExpiryPayout {
			status: expiry_payout_state(&payout)?,
			gross: Amount::from_sat(payout.gross_sat),
			fee: Amount::from_sat(payout.fee_sat),
			payout: Amount::from_sat(payout.payout_sat),
			address: bitcoin::Address::from_script(&self.payout_script(), network)?,
		}))
	}

	/// The status of each VTXO in `queries` from a server in expiry payout
	/// mode. A VTXO without a usable answer is absent from the result.
	async fn fetch_server_vtxo_statuses(
		&self,
		queries: &[(VtxoId, &Keypair)],
	) -> anyhow::Result<(HashMap<VtxoId, ServerVtxoStatus>, HashSet<VtxoId>)> {
		let mailbox = self.mailbox_keypair().public_key().serialize();
		let mut ret = HashMap::with_capacity(queries.len());
		let (statuses, answered) = self.fetch_vtxo_statuses(queries).await?;
		for (id, status) in statuses {
			let state = VtxoSpendState::try_from(status.spend_state);
			let payout = status.expiry_payout.as_ref().map(expiry_payout_state).transpose();
			let (Ok(state), Ok(payout)) = (state, payout) else {
				warn!("Server returned an unusable status for vtxo {id}; this wallet may need updating");
				continue;
			};
			let own_mailbox = status.owner_mailbox == mailbox;
			ret.insert(id, ServerVtxoStatus { state, own_mailbox, payout });
		}
		Ok((ret, answered))
	}

	/// The status of a VTXO whose owner mailbox must be this wallet's.
	async fn fetch_own_vtxo_status(
		&self,
		vtxo_id: VtxoId,
		keypair: &Keypair,
	) -> anyhow::Result<ServerVtxoStatus> {
		let (mut statuses, _) = self.fetch_server_vtxo_statuses(&[(vtxo_id, keypair)]).await?;
		let status = statuses.remove(&vtxo_id)
			.with_context(|| format!("the server returned no status for VTXO {vtxo_id}"))?;
		ensure!(status.own_mailbox, "the owner mailbox of VTXO {vtxo_id} is another mailbox");
		Ok(status)
	}

	/// The status of each VTXO received by arkoor. A VTXO without a usable
	/// answer is absent from the returned map.
	///
	/// The caller inspects `status.own_mailbox` so a foreign-mailbox VTXO in a
	/// batch can be rejected without stalling legitimate sibling VTXOs.
	pub(crate) async fn fetch_received_vtxo_statuses(
		&self,
		vtxos: &[&Vtxo<Full>],
	) -> anyhow::Result<HashMap<VtxoId, ServerVtxoStatus>> {
		if vtxos.is_empty() {
			return Ok(HashMap::new());
		}
		let mut keys = Vec::with_capacity(vtxos.len());
		for vtxo in vtxos {
			keys.push((vtxo.id(), self.get_vtxo_key(*vtxo).await?));
		}
		let queries = keys.iter().map(|(id, key)| (*id, key)).collect::<Vec<_>>();
		let (statuses, answered) = self.fetch_server_vtxo_statuses(&queries).await?;
		for (id, _) in &keys {
			ensure!(answered.contains(id), "the server returned no status for VTXO {id}");
		}
		Ok(statuses)
	}

	/// [Wallet::fetch_vtxo_spend_state], which on a server in expiry payout
	/// mode also refuses a VTXO whose owner mailbox is not this wallet's.
	pub(crate) async fn fetch_own_vtxo_spend_state(
		&self,
		vtxo_id: VtxoId,
		keypair: &Keypair,
	) -> anyhow::Result<VtxoSpendState> {
		let (srv, _) = self.require_server().await?;
		if !srv.expiry_payouts().await {
			return self.fetch_vtxo_spend_state(vtxo_id, keypair).await;
		}
		Ok(self.fetch_own_vtxo_status(vtxo_id, keypair).await?.state)
	}

	/// [Wallet::fetch_vtxo_spend_states], which on a server in expiry payout
	/// mode also returns the VTXOs whose owner mailbox is not this wallet's.
	/// Those VTXOs are not in the spend states.
	pub(crate) async fn fetch_own_vtxo_spend_states(
		&self,
		queries: &[(VtxoId, &Keypair)],
	) -> anyhow::Result<(HashMap<VtxoId, VtxoSpendState>, Vec<VtxoId>, HashSet<VtxoId>)> {
		let (srv, _) = self.require_server().await?;
		if !srv.expiry_payouts().await {
			let (states, answered) = self.fetch_vtxo_spend_states(queries).await?;
			return Ok((states, Vec::new(), answered));
		}

		let mut states = HashMap::with_capacity(queries.len());
		let mut foreign = Vec::new();
		let (statuses, answered) = self.fetch_server_vtxo_statuses(queries).await?;
		for (id, status) in statuses {
			if status.own_mailbox {
				states.insert(id, status.state);
			} else {
				foreign.push(id);
			}
		}
		Ok((states, foreign, answered))
	}

	/// Ask the server whether it decided an expiry payout for any of these
	/// stored VTXOs, and mark each VTXO that it did as spent. A VTXO whose
	/// owner mailbox is this wallet's also gets its payout state.
	///
	/// Returns whether the server decided a payout for any of the VTXOs.
	pub(crate) async fn check_expiry_payout(&self, vtxo_ids: &[VtxoId]) -> anyhow::Result<bool> {
		if vtxo_ids.is_empty() {
			return Ok(false);
		}
		let (srv, _) = self.require_server().await?;
		if !srv.expiry_payouts().await {
			return Ok(false);
		}
		self.apply_expiry_payouts(self.inner.db.get_wallet_vtxos(vtxo_ids).await?, false).await.map(|(decided, _)| decided)
	}

	/// Query server statuses for `vtxos` and apply expiry payouts locally.
	/// When `mark_spent_without_payout` is true, also marks any `Unspent`
	/// (`Spendable`/`Locked`) VTXO reported `Spent` by the server as `Spent`.
	/// Returns `(any_payout_decided, any_marked_spent)`.
	async fn apply_expiry_payouts(
		&self,
		vtxos: Vec<WalletVtxo>,
		mark_spent_without_payout: bool,
	) -> anyhow::Result<(bool, bool)> {
		let mut keys = Vec::with_capacity(vtxos.len());
		let mut states_by_id = HashMap::with_capacity(vtxos.len());
		for vtxo in vtxos {
			let id = vtxo.id();
			match self.status_attestation_key(&vtxo.vtxo).await? {
				Some(key) => {
					states_by_id.insert(id, vtxo.state.kind());
					keys.push((id, key));
				},
				None => {
					warn!("Skipping expiry payout status check for VTXO {id}: key not found in wallet");
				},
			}
		}
		if keys.is_empty() {
			return Ok((false, false));
		}
		let queries = keys.iter().map(|(id, key)| (*id, key)).collect::<Vec<_>>();
		let (statuses, answered) = self.fetch_server_vtxo_statuses(&queries).await?;
		ensure!(
			queries.iter().all(|(id, _)| answered.contains(id)),
			"the server answered only {} of {} expiry payout status queries",
			answered.len(), queries.len(),
		);

		let mut decided = false;
		let mut any_spent = false;
		for (id, _) in keys {
			let Some(status) = statuses.get(&id) else { continue };
			if let Some(payout) = status.payout {
				if status.own_mailbox {
					self.inner.db.set_vtxo_expiry_payout_state(id, payout).await?;
				} else {
					self.mark_vtxos_as_spent([id]).await?;
				}
				decided = true;
				any_spent = true;
			} else if mark_spent_without_payout
				&& status.state == VtxoSpendState::Spent
				&& states_by_id.get(&id).is_some_and(|k| VtxoStateKind::UNSPENT_STATES.contains(k))
			{
				self.mark_vtxos_as_spent([id]).await?;
				any_spent = true;
			}
		}
		Ok((decided, any_spent))
	}

	/// [Wallet::check_expiry_payout], and whether every one of these VTXOs is
	/// spent after it. An action that holds them has nothing left to do.
	async fn check_expiry_payout_all_spent(&self, vtxo_ids: &[VtxoId]) -> anyhow::Result<bool> {
		if !self.check_expiry_payout(vtxo_ids).await? {
			return Ok(false);
		}
		Ok(self.inner.db.get_wallet_vtxos(vtxo_ids).await?.iter().all(|v| v.state.kind() == VtxoStateKind::Spent))
	}

	/// [Wallet::check_expiry_payout] for VTXOs that the wallet just stored as
	/// spent. An error is only logged.
	pub(crate) async fn record_expiry_payouts(&self, vtxo_ids: impl IntoIterator<Item = VtxoId>) {
		let vtxo_ids = vtxo_ids.into_iter().collect::<Vec<_>>();
		if let Err(e) = self.check_expiry_payout(&vtxo_ids).await {
			warn!("Could not check {} spent VTXOs for an expiry payout: {:#}", vtxo_ids.len(), e);
		}
	}

	/// Check the expired VTXOs that this wallet still holds and the VTXOs
	/// with a pending payout for an expiry payout. Also release the round
	/// outputs that the server reports bound to this wallet's mailbox.
	///
	/// Does nothing unless the server is in expiry payout mode.
	pub async fn sync_expiry_payouts(&self) -> anyhow::Result<()> {
		let (srv, _) = self.require_server().await?;
		if !srv.expiry_payouts().await {
			return Ok(());
		}

		let tip = self.chain().tip().await?;
		let mut candidates = Vec::new();
		// A locked round output and a held expired VTXO are unspent, and a
		// VTXO with a pending payout can be in any state. A wallet keeps
		// its spent VTXOs, so reading all of them here grows with its age.
		let unspent = self.inner.db.get_vtxos_by_state(VtxoStateKind::UNSPENT_STATES).await?;
		let unspent_ids = unspent.iter().map(|v| v.id()).collect::<HashSet<_>>();
		for vtxo in unspent {
			if vtxo.state == (VtxoState::Locked { holder: Some(VtxoLockHolder::RoundPayoutCheck) }) {
				if let Err(e) = self.release_round_output(&vtxo.vtxo).await {
					warn!("Round output {} stays locked until the server reports its owner \
						mailbox: {:#}", vtxo.id(), e);
				}
			}
			if vtxo.expiry_height() <= tip
				|| vtxo.expiry_payout_state == Some(ExpiryPayoutState::Pending)
			{
				candidates.push(vtxo);
			}
		}
		candidates.extend(
			self.inner.db.get_vtxos_with_pending_expiry_payout().await?.into_iter()
				.filter(|v| !unspent_ids.contains(&v.id())),
		);
		if !candidates.is_empty() {
			// Do not mark plain server-spent inputs of a pending round as Spent
			// before the round itself syncs, or RoundState::sync can misread a
			// partial subset as dropped inputs and cancel a finished round.
			let pending_round_inputs: HashSet<VtxoId> = self.pending_round_states().await?
				.into_iter()
				.flat_map(|s| {
					s.state().participation().inputs.iter().map(|v| v.id()).collect::<Vec<_>>()
				})
				.collect();
			let (round_candidates, other_candidates): (Vec<_>, Vec<_>) = candidates
				.into_iter()
				.partition(|v| pending_round_inputs.contains(&v.id()));
			if !round_candidates.is_empty() {
				self.apply_expiry_payouts(round_candidates, false).await?;
			}
			if !other_candidates.is_empty() {
				self.apply_expiry_payouts(other_candidates, true).await?;
			}
		}
		Ok(())
	}

	/// [Wallet::sync_expiry_payouts] as a step of [Wallet::sync] or of a
	/// daemon pass, which do not connect to the server. An error is only
	/// logged.
	pub(crate) async fn sync_expiry_payouts_if_connected(&self) {
		if !self.expiry_payouts().await {
			return;
		}
		if let Err(e) = self.sync_expiry_payouts().await {
			warn!("Error checking expired VTXOs for an expiry payout: {:#}", e);
		}
	}

	/// Check that every output of a round participation has a key of this
	/// wallet. A server in expiry payout mode records this wallet's mailbox
	/// as the owner mailbox of every output.
	pub(crate) async fn check_round_output_keys(
		&self,
		participation: &RoundParticipation,
	) -> anyhow::Result<()> {
		let (srv, _) = self.require_server().await?;
		if !srv.expiry_payouts().await {
			return Ok(());
		}
		for output in &participation.outputs {
			let key = output.policy.user_pubkey().context("round payout needs an owner key")?;
			ensure!(self.pubkey_keypair(&key).await?.is_some(),
				"keypair {} not found for requested round output", key);
		}
		Ok(())
	}

	/// Whether the server decided an expiry payout for an input of a round
	/// participation. The server then cancels the participation and accepts
	/// no forfeit for it.
	pub(crate) async fn has_expiry_payout_input(
		&self,
		participation: &RoundParticipation,
	) -> anyhow::Result<bool> {
		for input in &participation.inputs {
			if let Some(vtxo) = self.inner.db.get_wallet_vtxo(input.id()).await? {
				if vtxo.expiry_payout_state.is_some() {
					return Ok(true);
				}
			}
		}
		Ok(false)
	}

	/// Store the outputs of a finished round. With a server in expiry payout
	/// mode, they stay locked until the server reports them bound to this
	/// wallet's mailbox, see [Wallet::release_round_outputs].
	pub(crate) async fn store_round_outputs(&self, outputs: &[Vtxo<Full>]) -> anyhow::Result<()> {
		if self.expiry_payouts().await {
			self.store_locked_vtxos(outputs, Some(VtxoLockHolder::RoundPayoutCheck)).await
		} else {
			self.store_spendable_vtxos(outputs).await
		}
	}

	/// Release the round outputs that the server reports bound to this
	/// wallet's mailbox. [Wallet::sync_expiry_payouts] tries again for the
	/// others.
	pub(crate) async fn release_round_outputs(&self, outputs: &[Vtxo<Full>]) {
		if !self.expiry_payouts().await {
			return;
		}
		for output in outputs {
			if let Err(e) = self.release_round_output(output).await {
				warn!("Round output {} stays locked until the server reports its owner \
					mailbox: {:#}", output.id(), e);
			}
		}
	}

	async fn release_round_output<P>(&self, output: &Vtxo<P>) -> anyhow::Result<()> {
		let id = output.id();
		let key = self.status_attestation_key(output).await?
			.with_context(|| format!("missing signing key for round output {id}"))?;
		let (mut statuses, answered) = self.fetch_server_vtxo_statuses(&[(id, &key)]).await?;
		ensure!(answered.contains(&id), "the server returned no status for round output {id}");
		let status = statuses.remove(&id)
			.with_context(|| format!("the server returned an unusable status for round output {id}"))?;
		ensure!(status.own_mailbox, "the server reports round output {id} bound to another mailbox");
		if let Some(payout) = status.payout {
			self.inner.db.set_vtxo_expiry_payout_state(id, payout).await?;
			return Ok(());
		}
		ensure!(status.state == VtxoSpendState::Spendable,
			"the server does not report the round output spendable");
		self.unlock_vtxos([id], Some(VtxoLockHolder::RoundPayoutCheck)).await
	}

	/// Whether a server in expiry payout mode refunds an arkoor to its sender
	/// on-chain. It does when an output expires before its registration.
	pub(crate) async fn is_refunded_arkoor(&self, outputs: &[Vtxo<Full>]) -> anyhow::Result<bool> {
		if !self.expiry_payouts().await {
			return Ok(false);
		}
		let tip = self.inner.chain.tip().await?;
		Ok(outputs.iter().any(|v| v.expiry_height() <= tip))
	}

	/// Whether the server paid out a VTXO of an offboard that is not
	/// broadcast yet. The server refuses the forfeit of such a VTXO, so the
	/// offboard cannot complete.
	pub(crate) async fn is_paid_out_offboard(&self, offboard: &Offboard) -> anyhow::Result<bool> {
		match offboard.progress {
			offboard::Progress::ArkoorRegistrationRequired { .. }
				| offboard::Progress::ReadyForOffboard { prior_txid: Some(_), .. }
				| offboard::Progress::OffboardTxPrepared { .. }
			=> self.check_expiry_payout(&offboard.pending_balance_vtxo_ids()).await,
			_ => Ok(false),
		}
	}

	/// Finish a Lightning send whose HTLC VTXOs the server paid out. Such
	/// HTLCs cannot be revoked, and the payout goes to the payout address
	/// of this wallet.
	///
	/// Returns whether the send is finished.
	pub(crate) async fn finish_paid_out_lightning_send(
		&self,
		htlcs: &pay::Htlcs,
	) -> anyhow::Result<bool> {
		if !self.check_expiry_payout_all_spent(&htlcs.vtxo_ids).await? {
			return Ok(false);
		}
		self.inner.movements.finish_movement_with_update(
			htlcs.movement_id,
			MovementStatus::Failed,
			MovementUpdate::new().effective_balance(SignedAmount::ZERO).fee(Amount::ZERO),
		).await?;
		Ok(true)
	}

	/// Finish a local Lightning receive whose HTLC grants expired. The grant
	/// payout goes to the wallet that requested the invoice, even when the
	/// claim was meant for another wallet.
	///
	/// Returns whether the receive is finished. An error is only logged.
	pub(crate) async fn finish_paid_out_lightning_receive(
		&self,
		recv: &receive::LightningReceive,
	) -> bool {
		let receive::Progress::PreimageRevealed(htlcs) = &recv.progress else {
			return false;
		};
		let res = async {
			let vtxos = self.inner.db.get_wallet_vtxos(&htlcs.vtxo_ids).await?;
			let (srv, _) = self.require_server().await?;
			if !srv.expiry_payouts().await {
				return Ok(false);
			}
			let is_external = match &recv.claim_destination {
				Some(destination) => !self.is_own_address(destination).await?,
				None => false,
			};
			let (decided, _) = self.apply_expiry_payouts(vtxos.clone(), false).await?;
			let all_spent_after_payout = decided && self.inner.db.get_wallet_vtxos(&htlcs.vtxo_ids).await?
				.iter().all(|v| v.state.kind() == VtxoStateKind::Spent);
			if !all_spent_after_payout {
				// If a local receive's hold invoice was cancelled on CLN before
				// settlement, watchman reclaims the expired grant to the operator
				// (`Spent` with `payout == None`). Close the local checkpoint as
				// Failed instead of parking forever in PreimageRevealed.
				if !is_external && !vtxos.is_empty() {
					let tip = self.chain().tip().await?;
					if vtxos.iter().all(|v| v.expiry_height() <= tip) {
						let (reclaimed_payout, any_spent) = self.apply_expiry_payouts(vtxos, true).await?;
						if !reclaimed_payout && any_spent
							&& self.inner.db.get_wallet_vtxos(&htlcs.vtxo_ids).await?
								.iter().all(|v| v.state.kind() == VtxoStateKind::Spent)
						{
							self.inner.movements.finish_movement_with_update(
								htlcs.movement_id,
								MovementStatus::Failed,
								MovementUpdate::new()
									.effective_balance(SignedAmount::ZERO)
									.fee(Amount::ZERO),
							).await?;
							return Ok(true);
						}
					}
				}
				return Ok(false);
			}
			if is_external {
				return Ok(false);
			}
			// The settled record goes first, see claim_lightning_receive_htlcs.
			let amount = recv.invoice.get_payment_amount(None)
				.context("the invoice of the receive has no amount")?;
			self.inner.db.record_settled_lightning_receive(
				recv.payment_hash, recv.payment_preimage, &recv.invoice, amount,
			).await?;
			self.inner.movements.finish_movement_with_update(
				htlcs.movement_id,
				MovementStatus::Successful,
				MovementUpdate::new().effective_balance(SignedAmount::ZERO),
			).await?;
			anyhow::Ok(true)
		}.await;
		res.unwrap_or_else(|e| {
			warn!("Could not check lightning receive {} for an expiry payout: {:#}",
				recv.payment_hash, e,
			);
			false
		})
	}
}

/// Whether the server refused an operation because an input or output was
/// already decided for an expiry payout.
pub(crate) fn is_decided_for_payout(error: &anyhow::Error) -> bool {
	error.chain().any(|cause| {
		cause.downcast_ref::<tonic::Status>().is_some_and(|status| {
			status.code() == tonic::Code::InvalidArgument
				&& status.metadata().get("expiry-payout-reason")
					.and_then(|value| value.to_str().ok()) == Some("decided_for_payout")
		})
	})
}

/// The blinded mailbox of an address with exactly one server mailbox delivery.
fn server_mailbox(address: &ark::Address) -> Option<BlindedMailboxIdentifier> {
	match address.delivery() {
		[VtxoDelivery::ServerMailbox { blinded_id }] => Some(*blinded_id),
		_ => None,
	}
}

fn expiry_payout_state(payout: &protos::ExpiryPayout) -> anyhow::Result<ExpiryPayoutState> {
	match protos::ExpiryPayoutState::try_from(payout.state) {
		Ok(protos::ExpiryPayoutState::Pending) => Ok(ExpiryPayoutState::Pending),
		Ok(protos::ExpiryPayoutState::Paid) => Ok(ExpiryPayoutState::Paid),
		Ok(protos::ExpiryPayoutState::Forfeited) => Ok(ExpiryPayoutState::Forfeited),
		_ => bail!("unknown expiry payout state {}", payout.state),
	}
}

#[cfg(all(test, feature = "sqlite"))]
mod test {
	use super::RootPayout;
	use bitcoin::Amount;
	use ark::test_util::VTXO_VECTORS;

	use crate::Wallet;
	use crate::vtxo::{VtxoLockHolder, VtxoState};

	/// The server can keep a root of a wallet only if the fee leaves less
	/// than dust of it.
	#[test]
	fn unpaid_inputs_must_be_below_the_fee_and_dust() {
		let sat = Amount::from_sat;
		let unpaid = |amount| RootPayout { gross: amount, unpaid: amount, ..Default::default() };
		assert!(unpaid(Amount::ZERO).unpaid_is_uneconomical(Amount::ZERO, sat(330)));
		assert!(unpaid(sat(1_729)).unpaid_is_uneconomical(sat(1_400), sat(330)));
		assert!(!unpaid(sat(1_730)).unpaid_is_uneconomical(sat(1_400), sat(330)));
	}

	/// A round output that waits for the server to report its owner mailbox
	/// counts as pending in a round, so the balance does not drop meanwhile.
	#[tokio::test]
	async fn round_output_awaiting_its_owner_counts_as_pending_in_round() {
		let (wallet, _conn) = Wallet::offline_for_test().await;
		let output = VTXO_VECTORS.round1_vtxo.clone();
		let held = VtxoState::Locked { holder: Some(VtxoLockHolder::RoundPayoutCheck) };
		wallet.store_vtxos([&output], &held).await.unwrap();

		let balance = wallet.balance().await.unwrap();
		assert_eq!(balance.pending_in_round, output.amount());
		assert_eq!(balance.total(), output.amount());
	}
}
