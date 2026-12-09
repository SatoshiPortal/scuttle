//! Watches the payment rails of sales and moves sales to their next state.
//!
//! A sale is paid by the first rail that delivers its full amount. The
//! watcher keeps checking the other rails, so a second payment is recorded
//! as excess instead of being missed:
//!
//! - A Lightning payment is checked until barkd reports it delivered or
//!   gone, however long posd was down. Its invoice expires with the sale, so
//!   a delivered payment was made in time and pays an expired sale too.
//! - An on-chain address is checked often while its sale is live, and
//!   rarely after, until the watch window ends, for late and extra payments.
//!   An `in-progress` sale stays live until its payment confirms or leaves
//!   the mempool, however long that takes.

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use bitcoin::{Address, Amount};
use futures::StreamExt;

use crate::App;
use crate::database::{PgTimestamp, Rail, SaleState, WatchedPayment};
use crate::rails::forward::ForwardStatus;


/// Live sales' on-chain addresses are checked every this many ticks.
const LIVE_ONCHAIN_EVERY_TICKS: u64 = 5;
/// Final sales' on-chain addresses are checked every this many ticks.
const FINAL_ONCHAIN_EVERY_TICKS: u64 = 150;
/// How many payments are checked at once.
const CONCURRENT_CHECKS: usize = 8;

/// What a check found for one payment rail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
	/// Delivered to the owner. For on-chain, confirmed.
	pub received: Amount,
	/// Seen but not delivered. Only on-chain reports this.
	pub pending: Amount,
	/// Whether the rail is done: delivered, or certain never to pay.
	pub settled: bool,
	pub txids: Option<Vec<String>>,
}

/// Which payments a pass checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pass {
	pub live_onchain: bool,
}

impl Pass {
	fn live(tick: u64) -> Pass {
		Pass {
			live_onchain: tick % LIVE_ONCHAIN_EVERY_TICKS == 0,
		}
	}
}

pub async fn run(app: Arc<App>) {
	tokio::join!(
		run_live(app.clone()),
		run_final_onchain(app),
	);
}

async fn run_live(app: Arc<App>) {
	let mut tick = 0u64;
	loop {
		if let Err(e) = run_once(&app, Pass::live(tick)).await {
			tracing::warn!("watcher pass failed: {:#}", e);
		}
		tick = tick.wrapping_add(1);
		tokio::time::sleep(app.cfg.sales.poll_interval()).await;
	}
}

/// Scans historical final on-chain sales (paid, expired, canceled within the
/// watch window) on an independent schedule so it never delays live sales.
async fn run_final_onchain(app: Arc<App>) {
	let interval = Duration::from_millis(
		app.cfg.sales.poll_interval_ms.saturating_mul(FINAL_ONCHAIN_EVERY_TICKS),
	);
	loop {
		if let Err(e) = run_final_onchain_once(&app).await {
			tracing::warn!("final on-chain watcher pass failed: {:#}", e);
		}
		tokio::time::sleep(interval).await;
	}
}

async fn run_final_onchain_once(app: &Arc<App>) -> anyhow::Result<()> {
	app.chain.ensure_synced().await?;
	let conn = app.db.conn().await?;
	let rows = conn.query("
		SELECT p.id AS payment_id, s.id AS sale_id, s.public_id, p.rail, p.payment_hash,
			p.onchain_address, p.received_sat, p.pending_sat
		FROM sale_payment p
		JOIN sale s ON s.id = p.sale_id
		WHERE p.rail = 'onchain' AND s.state IN ('paid', 'expired', 'canceled')
			AND NOT (s.state = 'paid' AND s.paid_rail = 'onchain'
				AND s.paid_at > NOW() - INTERVAL '1 hour')
			AND s.expires_at > NOW() - make_interval(secs => $1)
		ORDER BY p.id
	", &[&(app.cfg.sales.watch_secs as f64)]).await?;
	drop(conn);
	let payments = rows.iter().map(WatchedPayment::from_row).collect::<Vec<_>>();
	let results = futures::stream::iter(payments)
		.map(|p| async move {
			let _lock = app.sale_lock(p.sale_id).lock_owned().await;
			let result = match observe(app, &p).await {
				Ok(Seen::Change(obs)) => {
					// Never let a downward confirmed regression on a >1h final
					// sale wipe stored txids, double-count pending_sat, or churn
					// updated_at.
					if (obs.received.to_sat() as i64) < p.received_sat {
						Ok(false)
					} else {
						record(app, &p, &obs, false).await
					}
				},
				Ok(Seen::Arriving | Seen::Nothing) => Ok(false),
				Err(e) => Err(e),
			};
			(p, result)
		})
		.buffer_unordered(CONCURRENT_CHECKS)
		.collect::<Vec<_>>().await;
	let mut changed_ids = Vec::new();
	for (p, result) in results {
		match result {
			Ok(true) => changed_ids.push(p.sale_id),
			Ok(false) => {},
			Err(e) => tracing::warn!(
				"check of final sale {} ({}) failed: {:#}", p.sale_public_id, p.rail.as_str(), e,
			),
		}
	}
	app.notify_sales_changed(&changed_ids);
	Ok(())
}

/// One pass: Lightning payments always, on-chain ones as `pass` says, then
/// expiry.
///
/// An on-chain sale expires only on a pass that checked its on-chain address
/// (`pass.live_onchain`); Lightning-only sales expire on every pass. A sale
/// expires only if every check of it worked, only when already past expiry
/// before this pass observed it, and only while no Lightning payment of it is
/// on its way: a payment made just before expiry must be seen before the sale ends.
pub async fn run_once(app: &Arc<App>, mut pass: Pass) -> anyhow::Result<()> {
	if pass.live_onchain {
		if let Err(e) = app.chain.ensure_synced().await {
			tracing::warn!(
				"chain source not synced, skipping on-chain checks and on-chain sale expiry: {:#}", e,
			);
			pass.live_onchain = false;
		}
	}
	let (observed_at, payments) = watched_payments(app, pass).await?;
	// Terminal sales come first in the list, so a backlog of Lightning
	// address invoices does not hold them up.
	let results = futures::stream::iter(payments)
		.map(|p| async move {
			let _lock = app.sale_lock(p.sale_id).lock_owned().await;
			let result = match observe(app, &p).await {
				Ok(Seen::Change(obs)) => record(app, &p, &obs, true).await.map(|changed| (changed, false)),
				Ok(Seen::Arriving) => Ok((false, true)),
				Ok(Seen::Nothing) => Ok((false, false)),
				Err(e) => Err(e),
			};
			(p, result)
		})
		.buffer_unordered(CONCURRENT_CHECKS)
		.collect::<Vec<_>>().await;
	let mut changed_ids = Vec::new();
	let mut held = Vec::new();
	for (p, result) in results {
		match result {
			Ok((c, arriving)) => {
				if c {
					changed_ids.push(p.sale_id);
				}
				if arriving {
					held.push(p.sale_id);
				}
			},
			Err(e) => {
				tracing::warn!("check of sale {} ({}) failed: {:#}", p.sale_public_id, p.rail.as_str(), e);
				held.push(p.sale_id);
			},
		}
	}
	changed_ids.extend(expire(app, &held, observed_at, pass.live_onchain).await?);
	app.notify_sales_changed(&changed_ids);
	Ok(())
}

async fn watched_payments(app: &App, pass: Pass) -> anyhow::Result<(PgTimestamp, Vec<WatchedPayment>)> {
	let conn = app.db.conn().await?;
	let observed_at: PgTimestamp = conn.query_one("SELECT NOW()", &[]).await?.get(0);
	let rows = conn.query("
		SELECT p.id AS payment_id, s.id AS sale_id, s.public_id, p.rail, p.payment_hash,
			p.onchain_address, p.received_sat, p.pending_sat
		FROM sale_payment p
		JOIN sale s ON s.id = p.sale_id
		WHERE (p.rail = 'lightning' AND p.settled_at IS NULL
				AND s.expires_at > NOW() - make_interval(secs => $1))
			OR (p.rail = 'onchain' AND $2 AND (
				s.state IN ('open', 'in-progress')
				OR (s.state = 'paid' AND s.paid_rail = 'onchain'
					AND s.paid_at > NOW() - INTERVAL '1 hour')
			))
		ORDER BY s.device_id IS NULL, p.id
	", &[&(app.cfg.sales.watch_secs as f64), &pass.live_onchain]).await?;
	Ok((observed_at, rows.iter().map(WatchedPayment::from_row).collect()))
}

/// What a check of one rail found.
enum Seen {
	/// Nothing new.
	Nothing,
	/// A Lightning payment is on its way to the owner, so its sale must not
	/// expire.
	Arriving,
	/// A change to record.
	Change(Observation),
}

/// Checks one rail.
async fn observe(app: &App, p: &WatchedPayment) -> anyhow::Result<Seen> {
	match p.rail {
		Rail::Lightning => {
			let hash = p.payment_hash.as_deref().context("Lightning payment without hash")?;
			Ok(match app.forwarder.status(hash).await? {
				ForwardStatus::AwaitingPayment => Seen::Nothing,
				ForwardStatus::Arriving => Seen::Arriving,
				ForwardStatus::Delivered(amount) => Seen::Change(Observation {
					received: amount, pending: Amount::ZERO, settled: true, txids: None,
				}),
				// Canceled or expired unpaid: stop checking it.
				ForwardStatus::Gone => Seen::Change(Observation {
					received: Amount::ZERO, pending: Amount::ZERO, settled: true, txids: None,
				}),
			})
		},
		Rail::Onchain => {
			let address = p.onchain_address.as_deref().context("on-chain payment without address")?;
			let address = Address::from_str(address)?.require_network(app.cfg.network)?;
			let funds = app.chain.funds(&address).await?;
			let unchanged = funds.confirmed.to_sat() as i64 == p.received_sat
				&& funds.pending.to_sat() as i64 == p.pending_sat;
			if unchanged {
				return Ok(Seen::Nothing);
			}
			Ok(Seen::Change(Observation {
				received: funds.confirmed,
				pending: funds.pending,
				// An address stays watched for late or extra payments until
				// its watch window ends.
				settled: false,
				txids: Some(app.chain.txids(&address).await?),
			}))
		},
	}
}

/// The state a sale moves to after an observation, if it changes.
pub fn next_state(
	state: SaleState,
	paid_rail: Option<Rail>,
	amount_sat: i64,
	rail: Rail,
	obs: &Observation,
	expired: bool,
	allow_rollback: bool,
) -> Option<SaleState> {
	let received = obs.received.to_sat() as i64;
	let pending = obs.pending.to_sat() as i64;
	match rail {
		Rail::Lightning => {
			// The invoice expired with the sale, so a payment it delivers
			// was made in time.
			let payable = state.is_live() || state == SaleState::Expired;
			(payable && obs.settled && received >= amount_sat).then_some(SaleState::Paid)
		},
		Rail::Onchain => {
			if state == SaleState::Paid {
				// A 1-block reorg can unconfirm an on-chain payment that marked
				// the sale paid. Roll back truthfully only within the live
				// shallow window, never during the 7-day final sweep.
				if !allow_rollback || paid_rail != Some(Rail::Onchain) || received >= amount_sat {
					return None;
				}
				return Some(if received + pending >= amount_sat {
					SaleState::InProgress
				} else if expired {
					SaleState::Expired
				} else {
					SaleState::Open
				});
			}
			if !state.is_live() {
				return None;
			}
			if received >= amount_sat {
				Some(SaleState::Paid)
			} else if received + pending >= amount_sat {
				(state == SaleState::Open).then_some(SaleState::InProgress)
			} else if state == SaleState::InProgress {
				// The mempool payment went away.
				Some(if expired { SaleState::Expired } else { SaleState::Open })
			} else {
				None
			}
		},
	}
}

/// Stores an observation and moves the sale on. Returns whether a sale
/// changed state.
async fn record(
	app: &Arc<App>,
	p: &WatchedPayment,
	obs: &Observation,
	allow_rollback: bool,
) -> anyhow::Result<bool> {
	let mut conn = app.db.conn().await?;
	let tx = conn.transaction().await?;

	// Lock the sale, so two payments cannot both mark it paid.
	let row = tx.query_one(
		"SELECT state, paid_rail, amount_sat, expires_at < NOW() AS expired FROM sale WHERE id = $1 FOR UPDATE",
		&[&p.sale_id],
	).await?;
	let state: SaleState = row.get("state");
	let paid_rail: Option<Rail> = row.get("paid_rail");
	let amount_sat: i64 = row.get("amount_sat");
	let expired: bool = row.get("expired");

	tx.execute("
		UPDATE sale_payment SET
			received_sat = CASE WHEN $6 THEN $2 ELSE GREATEST(received_sat, $2) END,
			pending_sat = CASE WHEN $6 OR $2 >= received_sat THEN $3 ELSE pending_sat END,
			settled_at = CASE WHEN $4 THEN coalesce(settled_at, NOW()) ELSE settled_at END,
			txids = CASE WHEN $6 OR $2 >= received_sat THEN coalesce($5, txids) ELSE txids END
		WHERE id = $1
	", &[
		&p.payment_id, &(obs.received.to_sat() as i64), &(obs.pending.to_sat() as i64),
		&obs.settled, &obs.txids, &allow_rollback,
	]).await?;
	tx.execute("
		UPDATE sale SET received_sat = (
			SELECT coalesce(sum(received_sat), 0) FROM sale_payment WHERE sale_id = $1
		), updated_at = NOW() WHERE id = $1
	", &[&p.sale_id]).await?;

	let mut next = next_state(state, paid_rail, amount_sat, p.rail, obs, expired, allow_rollback);
	// If an on-chain payment reorged out after Lightning already delivered the
	// full amount on the same sale, keep it paid under Lightning.
	let mut promote_lightning = false;
	if state == SaleState::Paid && paid_rail == Some(Rail::Onchain) && next.is_some() {
		let ln_paid: bool = tx.query_one(
			"SELECT coalesce(sum(received_sat), 0) >= $2 FROM sale_payment WHERE sale_id = $1 AND rail = 'lightning'",
			&[&p.sale_id, &amount_sat],
		).await?.get(0);
		if ln_paid {
			next = None;
			promote_lightning = true;
		}
	}
	if !promote_lightning && next == Some(SaleState::Open) {
		// Once the forwarding Lightning invoice was canceled or expired,
		// reopening the sale would present a dead Lightning QR; expire it so
		// staff start a fresh sale instead.
		let ln_settled: bool = tx.query_one(
			"SELECT EXISTS(SELECT 1 FROM sale_payment WHERE sale_id = $1 AND rail = 'lightning' AND settled_at IS NOT NULL)",
			&[&p.sale_id],
		).await?.get(0);
		if ln_settled {
			next = Some(SaleState::Expired);
		}
	}
	if !promote_lightning
		&& next.is_none()
		&& state == SaleState::Open
		&& p.rail == Rail::Lightning
		&& obs.settled
		&& obs.received == Amount::ZERO
	{
		// A Lightning-only sale whose invoice is gone (canceled or expired
		// unpaid in barkd) can never be paid; expire it immediately.
		let has_onchain: bool = tx.query_one(
			"SELECT EXISTS(SELECT 1 FROM sale_payment WHERE sale_id = $1 AND rail = 'onchain')",
			&[&p.sale_id],
		).await?.get(0);
		if !has_onchain {
			next = Some(SaleState::Expired);
		}
	}
	if promote_lightning {
		tx.execute("UPDATE sale SET paid_rail = 'lightning' WHERE id = $1", &[&p.sale_id]).await?;
	} else if let Some(next) = next {
		let paid = next == SaleState::Paid;
		let cleared = state == SaleState::Paid && !paid;
		tx.execute("
			UPDATE sale SET state = $2,
				paid_rail = CASE WHEN $3 THEN $4 WHEN $5 THEN NULL ELSE paid_rail END,
				paid_at = CASE WHEN $3 THEN NOW() WHEN $5 THEN NULL ELSE paid_at END
			WHERE id = $1
		", &[&p.sale_id, &next, &paid, &p.rail, &cleared]).await?;
	}
	tx.commit().await?;

	if next == Some(SaleState::Paid) {
		tracing::info!("sale {} paid by {}", p.sale_public_id, p.rail.as_str());
		if p.rail != Rail::Lightning {
			let app = app.clone();
			let sale_id = p.sale_id;
			tokio::spawn(async move {
				cancel_forward_invoice(&app, sale_id).await;
			});
		}
	} else if let Some(rolled_back) = next.filter(|&n| state == SaleState::Paid && n != SaleState::Paid) {
		tracing::warn!(
			"sale {} rolled back from paid to {} after on-chain reorg",
			p.sale_public_id, rolled_back,
		);
	}
	Ok(next.is_some() || promote_lightning)
}

/// Cancels the forwarding invoice of a sale paid by another rail, so a
/// second payment is less likely. It is best effort: a payment already in
/// flight still completes and counts as excess.
async fn cancel_forward_invoice(app: &App, sale_id: i64) {
	let payments = match unsettled_payments(app, sale_id).await {
		Ok(p) => p,
		Err(e) => {
			tracing::warn!("failed to load the invoice of sale {}: {:#}", sale_id, e);
			return;
		},
	};
	for p in payments.iter().filter(|p| p.rail == Rail::Lightning) {
		let Some(hash) = &p.payment_hash else { continue };
		match app.forwarder.cancel(hash).await {
			Ok(()) => if let Err(e) = settle_canceled(app, p.payment_id).await {
				tracing::warn!("failed to record the canceled invoice {}: {:#}", hash, e);
			},
			Err(e) => tracing::info!("forwarding invoice {} stays open: {:#}", hash, e),
		}
	}
}

/// The payments of a sale the watcher still checks.
pub async fn unsettled_payments(app: &App, sale_id: i64) -> anyhow::Result<Vec<WatchedPayment>> {
	let conn = app.db.conn().await?;
	let rows = conn.query("
		SELECT p.id AS payment_id, s.id AS sale_id, s.public_id, p.rail, p.payment_hash,
			p.onchain_address, p.received_sat, p.pending_sat
		FROM sale_payment p JOIN sale s ON s.id = p.sale_id
		WHERE p.sale_id = $1 AND p.settled_at IS NULL
		ORDER BY p.id
	", &[&sale_id]).await?;
	Ok(rows.iter().map(WatchedPayment::from_row).collect())
}

/// Records that barkd canceled an invoice: it can no longer pay, so the
/// watcher stops checking it.
pub async fn settle_canceled(app: &App, payment_id: i64) -> anyhow::Result<()> {
	let conn = app.db.conn().await?;
	conn.execute(
		"UPDATE sale_payment SET settled_at = NOW() WHERE id = $1 AND settled_at IS NULL", &[&payment_id],
	).await?;
	Ok(())
}

/// Checks one payment now and records what it finds. Caller must already
/// hold `app.sale_lock(p.sale_id)`. Returns whether the sale changed state.
pub async fn check_now_locked(app: &Arc<App>, p: &WatchedPayment) -> anyhow::Result<bool> {
	match observe(app, p).await? {
		Seen::Change(obs) => record(app, p, &obs, true).await,
		Seen::Nothing | Seen::Arriving => Ok(false),
	}
}

/// Records an already-observed payment state. Caller must already hold
/// `app.sale_lock(p.sale_id)`. Returns whether the sale changed state.
pub async fn record_locked(app: &Arc<App>, p: &WatchedPayment, obs: &Observation) -> anyhow::Result<bool> {
	record(app, p, obs, true).await
}

/// Expires open sales that were already past their expiry at `observed_at`,
/// except `held` ones: a check of one of their rails failed, or a Lightning
/// payment of theirs is on its way. An `in-progress` sale stays open for its
/// mempool payment. When `include_onchain` is false, only Lightning-only sales
/// are expired so on-chain sales are still observed before expiring.
async fn expire(
	app: &App,
	held: &[i64],
	observed_at: PgTimestamp,
	include_onchain: bool,
) -> anyhow::Result<Vec<i64>> {
	let conn = app.db.conn().await?;
	let rows = conn.query("
		UPDATE sale SET state = 'expired', updated_at = NOW()
		WHERE state = 'open' AND expires_at < $2 AND NOT (id = ANY($1))
			AND ($3 OR NOT EXISTS (
				SELECT 1 FROM sale_payment p WHERE p.sale_id = sale.id AND p.rail = 'onchain'
			))
		RETURNING id
	", &[&held, &observed_at, &include_onchain]).await?;
	Ok(rows.iter().map(|r| r.get(0)).collect())
}

#[cfg(test)]
mod test {
	use super::*;

	fn obs(received: u64, pending: u64, settled: bool) -> Observation {
		Observation {
			received: Amount::from_sat(received),
			pending: Amount::from_sat(pending),
			settled,
			txids: None,
		}
	}

	#[test]
	fn state_transitions() {
		use SaleState::*;
		// Lightning pays on delivery of the full amount.
		assert_eq!(next_state(Open, None, 1000, Rail::Lightning, &obs(1000, 0, true), false, true), Some(Paid));
		assert_eq!(next_state(Open, None, 1000, Rail::Lightning, &obs(1200, 0, true), false, true), Some(Paid));
		assert_eq!(next_state(Open, None, 1000, Rail::Lightning, &obs(0, 0, true), false, true), None);
		// Its invoice expired with the sale, so a delivery seen after expiry,
		// as after a posd outage, still pays it.
		assert_eq!(next_state(Expired, None, 1000, Rail::Lightning, &obs(1000, 0, true), true, true), Some(Paid));
		// Paid and canceled sales stay so: the payment counts as excess.
		assert_eq!(next_state(Paid, Some(Rail::Lightning), 1000, Rail::Lightning, &obs(1000, 0, true), false, true), None);
		assert_eq!(next_state(Canceled, None, 1000, Rail::Lightning, &obs(1000, 0, true), false, true), None);
		// A late on-chain payment to an expired sale counts as excess.
		assert_eq!(next_state(Expired, None, 1000, Rail::Onchain, &obs(1000, 0, false), true, true), None);

		// On-chain: mempool, then 1 confirmation.
		assert_eq!(next_state(Open, None, 1000, Rail::Onchain, &obs(0, 1000, false), false, true), Some(InProgress));
		assert_eq!(next_state(InProgress, None, 1000, Rail::Onchain, &obs(0, 1000, false), true, true), None);
		assert_eq!(next_state(InProgress, None, 1000, Rail::Onchain, &obs(1000, 0, false), true, true), Some(Paid));
		// Underpaid on-chain stays open.
		assert_eq!(next_state(Open, None, 1000, Rail::Onchain, &obs(0, 500, false), false, true), None);
		// The mempool payment disappears.
		assert_eq!(next_state(InProgress, None, 1000, Rail::Onchain, &obs(0, 0, false), false, true), Some(Open));
		assert_eq!(next_state(InProgress, None, 1000, Rail::Onchain, &obs(0, 0, false), true, true), Some(Expired));

		// On-chain 1-conf reorgs roll back on-chain paid sales truthfully within the live window.
		assert_eq!(next_state(Paid, Some(Rail::Onchain), 1000, Rail::Onchain, &obs(0, 1000, false), false, true), Some(InProgress));
		assert_eq!(next_state(Paid, Some(Rail::Onchain), 1000, Rail::Onchain, &obs(0, 1000, false), true, true), Some(InProgress));
		assert_eq!(next_state(Paid, Some(Rail::Onchain), 1000, Rail::Onchain, &obs(0, 0, false), false, true), Some(Open));
		assert_eq!(next_state(Paid, Some(Rail::Onchain), 1000, Rail::Onchain, &obs(0, 0, false), true, true), Some(Expired));
		assert_eq!(next_state(Paid, Some(Rail::Onchain), 1000, Rail::Onchain, &obs(1000, 0, false), true, true), None);
		// Final on-chain sweep (allow_rollback = false) never rolls back confirmed Paid sales.
		assert_eq!(next_state(Paid, Some(Rail::Onchain), 1000, Rail::Onchain, &obs(0, 0, false), true, false), None);
		assert_eq!(next_state(Paid, Some(Rail::Onchain), 1000, Rail::Onchain, &obs(0, 1000, false), false, false), None);
		// An on-chain reorg never rolls back a sale paid by Lightning.
		assert_eq!(next_state(Paid, Some(Rail::Lightning), 1000, Rail::Onchain, &obs(0, 0, false), true, true), None);
	}
}
