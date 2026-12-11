//! Creating sales, and how a sale looks to the API.

use std::collections::HashMap;
use std::str::FromStr;

use anyhow::Context;
use bitcoin::{Amount, Denomination};
use jiff::Timestamp;
use serde::Serialize;
use tokio_postgres::GenericClient;

use ark::fees::LightningReceiveFees;

use crate::App;
use crate::database::{PgTimestamp, Rail, SALE_SELECT, Sale, SaleState, Store};
use crate::error::{ApiError, ApiResult, bad_request, conflict, not_found};
use crate::money::{Decimal, MAX_SAT};
use crate::rails::onchain::StoreDescriptor;
use crate::token;


pub const MAX_MEMO_CHARS: usize = 200;
/// BOLT 11 invoice descriptions are capped at 639 UTF-8 bytes.
pub const MAX_MEMO_BYTES: usize = 639;
/// Maximum rows returned by a single CSV export.
const MAX_CSV_ROWS: i64 = 50_000;

/// The most open terminal sales a store may have at once.
pub const MAX_OPEN_TERMINAL_PER_STORE: i64 = 25;

/// The most new on-chain addresses a store may watch in a rolling hour.
/// Past this, new sales fall back to Lightning-only so a store cannot
/// flood bitcoind's watch-only wallet by creating and canceling sales.
const MAX_ONCHAIN_ADDRESSES_PER_STORE_HOUR: i64 = 100;

/// The most derivation indexes a sale skips past addresses that are in use,
/// before it goes without an on-chain address.
const MAX_ADDRESS_SKIPS: usize = 50;

/// Terminal sales being created, counted toward [`MAX_OPEN_TERMINAL_PER_STORE`]
/// so concurrent requests cannot race past the cap before DB insert.
#[derive(Default)]
pub struct TerminalPending {
	check: tokio::sync::Mutex<()>,
	count: std::sync::Mutex<HashMap<i64, i64>>,
}

/// A reserved open terminal sale slot, released when the request ends.
pub struct TerminalSlot<'a> {
	pending: &'a TerminalPending,
	store_id: i64,
}

impl TerminalPending {
	/// Reserves a slot under [`MAX_OPEN_TERMINAL_PER_STORE`], or returns `429`.
	pub async fn reserve<'a>(&'a self, app: &App, store_id: i64) -> ApiResult<TerminalSlot<'a>> {
		let _check = self.check.lock().await;
		let open: i64 = app.db.conn().await?.query_one("
			SELECT count(*) FROM sale
			WHERE store_id = $1 AND device_id IS NOT NULL AND state = 'open' AND expires_at > NOW()
		", &[&store_id]).await?.get(0);
		let mut count = self.count.lock().expect("not poisoned");
		let inflight = count.get(&store_id).copied().unwrap_or(0);
		if open + inflight >= MAX_OPEN_TERMINAL_PER_STORE {
			return Err(ApiError::TooManyRequests(
				"too many open sales for this store, cancel or wait for one to expire".into(),
			));
		}
		*count.entry(store_id).or_default() += 1;
		Ok(TerminalSlot { pending: self, store_id })
	}
}

impl Drop for TerminalSlot<'_> {
	fn drop(&mut self) {
		let mut count = self.pending.count.lock().expect("not poisoned");
		if let Some(n) = count.get_mut(&self.store_id) {
			*n -= 1;
			if *n == 0 {
				count.remove(&self.store_id);
			}
		}
	}
}

/// The smallest amount barkd makes a Lightning invoice for under the Ark
/// server's Lightning receive fee: it refuses one that leaves nothing after
/// the fee. `None` if no amount does.
pub fn min_lightning_amount(fees: &LightningReceiveFees) -> Option<Amount> {
	// What is left after the fee never shrinks as the amount grows, so a
	// binary search finds the smallest amount above its own fee.
	let pays = |sat: u64| fees.calculate(Amount::from_sat(sat)).is_some_and(|fee| fee.to_sat() < sat);
	if !pays(MAX_SAT) {
		return None;
	}
	let (mut low, mut high) = (0, MAX_SAT);
	while high - low > 1 {
		let mid = low + (high - low) / 2;
		if pays(mid) { high = mid } else { low = mid }
	}
	Some(Amount::from_sat(high))
}

/// The smallest amount of a sale: every sale has a Lightning invoice.
pub async fn min_sale_amount(app: &App) -> ApiResult<Amount> {
	let fees = app.ark.ark_info().await.fees.lightning_receive;
	min_lightning_amount(&fees)
		.ok_or_else(|| ApiError::Upstream(anyhow::anyhow!("the Ark server's Lightning receive fee leaves nothing")))
}

/// The amount a sale is created for.
#[derive(Debug, Clone)]
pub enum SaleAmount {
	Fiat(Decimal),
	Sat(Amount),
}

/// A terminal's name for a sale it asks for, with the request as sent, so a
/// repeated request returns the same sale.
pub struct SaleRequest {
	pub key: String,
	pub fingerprint: String,
}

/// The sale a device already made for `request`, if any. A key reused for a
/// different request is refused.
pub async fn sale_for_request(
	conn: &impl GenericClient,
	device_id: i64,
	request: &SaleRequest,
) -> ApiResult<Option<Sale>> {
	let row = conn.query_opt(
		"SELECT id, request_fingerprint FROM sale WHERE device_id = $1 AND request_key = $2",
		&[&device_id, &request.key],
	).await?;
	let Some(row) = row else { return Ok(None) };
	if row.get::<_, Option<String>>("request_fingerprint").as_deref() != Some(&request.fingerprint) {
		return Err(conflict("this Idempotency-Key was used for a different sale"));
	}
	Ok(Some(get_sale_by_id(conn, row.get("id")).await?))
}

/// The sale as the API shows it.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct SaleView {
	/// Random, so that sales cannot be enumerated.
	#[schema(example = "f1a01eb4e3e74b15220ac2be24fc38e0")]
	pub id: String,
	#[schema(value_type = String, format = DateTime)]
	pub created_at: Timestamp,
	/// When an `open` sale expires. An `in-progress` sale stays so past it
	/// until its payment confirms.
	#[schema(value_type = String, format = DateTime)]
	pub expires_at: Timestamp,
	pub state: SaleState,
	#[schema(example = 35000)]
	pub amount_sat: i64,
	/// The amount keyed in, as a decimal in `currency`. `null` for a sale
	/// keyed in sats.
	#[schema(example = "12.50")]
	pub fiat_amount: Option<String>,
	#[schema(example = "CRC")]
	pub currency: Option<String>,
	/// The price of one bitcoin in `currency` the sale used.
	#[schema(example = "62500000.00")]
	pub btc_price: Option<String>,
	#[schema(example = "2 coffees")]
	pub memo: Option<String>,
	/// Both rails in one BIP 321 URI. Terminals show one rail at a time.
	#[schema(example = "bitcoin:bc1p…?amount=0.00035&lightning=lnbc…")]
	pub payment_request: String,
	/// The forwarding invoice.
	#[schema(example = "lnbc…")]
	pub lightning_invoice: String,
	/// `null` below the store's `onchain_min_sat`.
	#[schema(example = "bc1p…")]
	pub onchain_address: Option<String>,
	#[schema(value_type = Option<String>, format = DateTime)]
	pub paid_at: Option<Timestamp>,
	pub paid_rail: Option<Rail>,
	/// Higher than `amount_sat` when the payer overpaid or paid both rails.
	pub received_sat: i64,
	/// `null` for a Lightning address payment.
	#[schema(example = "Front till")]
	pub device_name: Option<String>,
}

impl From<Sale> for SaleView {
	fn from(s: Sale) -> SaleView {
		let payment_request = payment_request(
			s.onchain_address.as_deref(),
			Amount::from_sat(s.amount_sat as u64),
			&s.lightning_invoice,
		);
		SaleView {
			id: s.public_id,
			created_at: s.created_at,
			expires_at: s.expires_at,
			state: s.state,
			amount_sat: s.amount_sat,
			fiat_amount: s.fiat_amount,
			currency: s.currency,
			btc_price: s.btc_price,
			memo: s.memo,
			payment_request,
			lightning_invoice: s.lightning_invoice,
			onchain_address: s.onchain_address,
			paid_at: s.paid_at,
			paid_rail: s.paid_rail,
			received_sat: s.received_sat,
			device_name: s.device_name,
		}
	}
}

/// The BIP 321 URI of a sale. The address and amount are only present when
/// the sale offers on-chain.
pub fn payment_request(onchain_address: Option<&str>, amount: Amount, lightning: &str) -> String {
	match onchain_address {
		Some(address) => format!("bitcoin:{}?amount={}&lightning={}", address, btc_amount(amount), lightning),
		None => format!("bitcoin:?lightning={}", lightning),
	}
}

/// A BIP 321 amount: bitcoin, without trailing zeros.
fn btc_amount(amount: Amount) -> String {
	let s = amount.to_string_in(Denomination::Bitcoin);
	if s.contains('.') {
		s.trim_end_matches('0').trim_end_matches('.').to_string()
	} else {
		s
	}
}

/// Creates a sale with all the rails it offers. With a `request` from a
/// device, a sale the device already made for it is returned instead. A
/// fiat amount is in `currency` when given, which must be the store's: a
/// terminal that shows another currency gets a conflict, not a sale in a
/// currency it did not show.
pub async fn create_sale(
	app: &App,
	store: &Store,
	device_id: Option<i64>,
	amount: SaleAmount,
	currency: Option<&str>,
	memo: Option<String>,
	lightning_only: bool,
	request: Option<&SaleRequest>,
) -> ApiResult<Sale> {
	let request = match (device_id, request) {
		(Some(device), Some(request)) => {
			let conn = app.db.conn().await?;
			if let Some(sale) = sale_for_request(&*conn, device, request).await? {
				return Ok(sale);
			}
			Some((device, request))
		},
		_ => None,
	};

	let memo = memo.map(|m| m.trim().to_string()).filter(|m| !m.is_empty());
	if memo.as_ref().is_some_and(|m| m.chars().count() > MAX_MEMO_CHARS || m.len() > MAX_MEMO_BYTES) {
		return Err(bad_request(format!(
			"the memo is longer than {} characters or {} bytes", MAX_MEMO_CHARS, MAX_MEMO_BYTES,
		)));
	}

	let (amount_sat, fiat) = match amount {
		SaleAmount::Sat(sat) => (sat, None),
		SaleAmount::Fiat(fiat) => {
			if currency.is_some_and(|c| c != store.currency) {
				return Err(conflict(format!("the store's currency is {}", store.currency)));
			}
			let decimals = app.price.decimals(&store.currency)
				.ok_or_else(|| bad_request(format!("the price source no longer quotes {}", store.currency)))?;
			if fiat.scale() > decimals {
				return Err(bad_request(format!(
					"{} has {} decimal places", store.currency, decimals,
				)));
			}
			let fiat = fiat.round(decimals);
			let quote = app.price.quote(&store.currency).await.map_err(ApiError::Upstream)?;
			let sat = fiat.fiat_to_sat(&quote.btc_price)
				.ok_or_else(|| bad_request("the amount is too large"))?;
			(sat, Some((fiat, quote.btc_price)))
		},
	};
	let min = min_sale_amount(app).await?;
	if amount_sat < min {
		return Err(bad_request(format!("the amount must be at least {} sat", min.to_sat())));
	}
	if amount_sat.to_sat() > MAX_SAT {
		return Err(bad_request("the amount is more than 21 million bitcoin"));
	}

	let ark_address = ark::Address::from_str(&store.ark_address)
		.context("store has an invalid Ark address")?;
	let _terminal_slot = if device_id.is_some() {
		Some(app.terminal_pending.reserve(app, store.id).await?)
	} else {
		None
	};
	let expiry = app.cfg.sales.expiry();
	let description = Some(memo.clone().unwrap_or_else(|| store.name.clone()));

	// The invoice is created first: it needs the network, and an invoice left
	// over from a failed insert just expires.
	let forward = app.forwarder.create_invoice(amount_sat, &ark_address, description, expiry)
		.await.map_err(ApiError::Upstream)?;

	// Reserve the on-chain address outside any DB transaction so chain RPCs
	// never pin a pooled Postgres connection. The descriptor lock stays held
	// across the brief insert below so two stores sharing a descriptor cannot
	// claim the same address concurrently.
	let (onchain, next_onchain_index, _desc_lock) = if !lightning_only && amount_sat.to_sat() >= store.onchain_min_sat as u64 {
		onchain_address(app, store).await?
	} else {
		(None, None, None)
	};

	let mut conn = app.db.conn().await?;
	let tx = conn.transaction().await?;

	let public_id = token::random_hex(16);
	// A repeat of the same request that raced this one may have inserted
	// first: then nothing is inserted, and its sale is the answer. The
	// invoice made above just expires.
	let row = tx.query_opt("
		INSERT INTO sale (public_id, store_id, device_id, amount_sat, fiat_amount, currency,
			btc_price, memo, expires_at, request_key, request_fingerprint)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW() + make_interval(secs => $9), $10, $11)
		ON CONFLICT (device_id, request_key) WHERE request_key IS NOT NULL DO NOTHING
		RETURNING id
	", &[
		&public_id, &store.id, &device_id, &(amount_sat.to_sat() as i64),
		&fiat.as_ref().map(|(f, _)| f.to_string()),
		&fiat.as_ref().map(|_| store.currency.clone()),
		&fiat.as_ref().map(|(_, p)| p.to_string()),
		&memo, &(expiry.as_secs() as f64),
		&request.map(|(_, r)| r.key.clone()), &request.map(|(_, r)| r.fingerprint.clone()),
	]).await?;
	let Some(row) = row else {
		// The insert waited for the other request to commit, so its sale is
		// visible here. Rolling back leaves next_onchain_index untouched.
		let (device, request) = request.context("a sale insert conflicted without a request key")?;
		let sale = sale_for_request(&tx, device, request).await?
			.context("the conflicting sale is gone")?;
		tx.rollback().await?;
		return Ok(sale);
	};
	let sale_id = row.get::<_, i64>("id");

	if let Some(next_idx) = next_onchain_index {
		tx.execute("
			UPDATE store SET next_onchain_index = GREATEST(next_onchain_index, $2), updated_at = NOW()
			WHERE id = $1
		", &[&store.id, &next_idx]).await?;
	}
	tx.execute("
		INSERT INTO sale_payment (sale_id, rail, payment_hash, invoice)
		VALUES ($1, 'lightning', $2, $3)
	", &[&sale_id, &forward.payment_hash().to_string(), &forward.to_string()]).await?;
	if let Some((index, address)) = &onchain {
		tx.execute("
			INSERT INTO sale_payment (sale_id, rail, onchain_index, onchain_address)
			VALUES ($1, 'onchain', $2, $3)
		", &[&sale_id, index, &address.to_string()]).await?;
	}

	let sale = get_sale_by_id(&tx, sale_id).await?;
	tx.commit().await?;
	Ok(sale)
}

/// Reserves the next derivation index of the store's descriptor whose
/// address is unused: not on another sale, of any store, and without
/// history on chain, which a wallet's own receives would leave. `None`
/// when too many are in use.
async fn onchain_address(
	app: &App,
	store: &Store,
) -> ApiResult<(
	Option<(i64, bitcoin::Address)>,
	Option<i64>,
	Option<tokio::sync::OwnedMutexGuard<()>>,
)> {
	let desc = StoreDescriptor::parse(&store.onchain_descriptor)
		.context("store has an invalid descriptor")?;
	// Canonicalize by index-0 address so two stores using differently formatted
	// strings for the same descriptor still serialize cleanly.
	let lock_key = desc.address(0, app.cfg.network)?.to_string();
	let desc_lock = app.descriptor_lock(&lock_key).lock_owned().await;

	let (recent_onchain, mut index): (i64, i64) = {
		let conn = app.db.conn().await?;
		let recent: i64 = conn.query_one("
			SELECT count(*) FROM sale_payment p
			JOIN sale s ON s.id = p.sale_id
			WHERE s.store_id = $1 AND p.rail = 'onchain'
				AND s.created_at > NOW() - INTERVAL '1 hour'
		", &[&store.id]).await?.get(0);
		let next_idx: i64 = conn.query_one(
			"SELECT next_onchain_index FROM store WHERE id = $1",
			&[&store.id],
		).await?.get(0);
		(recent, next_idx)
	};
	if recent_onchain >= MAX_ONCHAIN_ADDRESSES_PER_STORE_HOUR {
		tracing::warn!(
			"store {} reached the hourly on-chain address limit ({}); the sale is Lightning only",
			store.id, MAX_ONCHAIN_ADDRESSES_PER_STORE_HOUR,
		);
		return Ok((None, None, None));
	}
	if let Err(e) = app.chain.ensure_synced().await {
		tracing::warn!("chain source not synced; the sale is Lightning only: {:#}", e);
		return Ok((None, None, None));
	}
	for _ in 0..MAX_ADDRESS_SKIPS {
		let index_u32 = u32::try_from(index).context("on-chain index overflow")?;
		let address = desc.address(index_u32, app.cfg.network)?;

		let on_sale = {
			let conn = app.db.conn().await?;
			conn.query_opt(
				"SELECT 1 FROM sale_payment WHERE onchain_address = $1", &[&address.to_string()],
			).await?.is_some()
		};
		if on_sale {
			tracing::info!("store {} skips index {}: the address is on another sale", store.id, index);
			index += 1;
			continue;
		}
		if !app.chain.watch_synced(&address).await.map_err(ApiError::Upstream)? {
			tracing::info!("store {} skips index {}: the address has history", store.id, index);
			index += 1;
			continue;
		}
		return Ok((Some((index, address)), Some(index + 1), Some(desc_lock)));
	}
	let conn = app.db.conn().await?;
	conn.execute("
		UPDATE store SET next_onchain_index = GREATEST(next_onchain_index, $2), updated_at = NOW()
		WHERE id = $1
	", &[&store.id, &index]).await?;
	tracing::warn!("store {} has no unused address in {} indexes: the sale is Lightning only",
		store.id, MAX_ADDRESS_SKIPS);
	Ok((None, None, None))
}

pub async fn get_sale_by_id(conn: &impl GenericClient, id: i64) -> anyhow::Result<Sale> {
	let row = conn.query_one(&format!("{} WHERE s.id = $1", SALE_SELECT), &[&id]).await?;
	Ok(Sale::from_row(&row))
}

/// A sale of `store` by its public id.
pub async fn get_sale(conn: &impl GenericClient, store_id: i64, public_id: &str) -> ApiResult<Sale> {
	let row = conn.query_opt(
		&format!("{} WHERE s.store_id = $1 AND s.public_id = $2", SALE_SELECT),
		&[&store_id, &public_id],
	).await?;
	row.map(|r| Sale::from_row(&r)).ok_or_else(|| not_found("no such sale"))
}

/// Sales of `store`, newest first, older than the sale `before`.
pub async fn list_sales(
	conn: &impl GenericClient,
	store_id: i64,
	before: Option<&str>,
	limit: i64,
) -> ApiResult<Vec<Sale>> {
	let limit = limit.clamp(1, 100);
	let rows = conn.query(&format!("{}
		WHERE s.store_id = $1 AND ($2::TEXT IS NULL OR s.id < (
			SELECT id FROM sale WHERE public_id = $2 AND store_id = $1))
		ORDER BY s.id DESC LIMIT $3
	", SALE_SELECT), &[&store_id, &before, &limit]).await?;
	Ok(rows.iter().map(Sale::from_row).collect())
}

/// Sales of `store` created in `[from, to)`, oldest first, as CSV.
pub async fn sales_csv(
	conn: &impl GenericClient,
	store_id: i64,
	from: Option<Timestamp>,
	to: Option<Timestamp>,
) -> ApiResult<String> {
	let from = from.map(PgTimestamp);
	let to = to.map(PgTimestamp);
	let limit = MAX_CSV_ROWS + 1;
	let rows = conn.query("
		SELECT s.public_id, s.created_at, s.paid_at, s.state, s.paid_rail,
			s.amount_sat, s.received_sat, s.fiat_amount, s.currency, s.btc_price,
			s.memo, d.name AS device_name
		FROM sale s
		LEFT JOIN device d ON d.id = s.device_id
		WHERE s.store_id = $1 AND ($2::TIMESTAMPTZ IS NULL OR s.created_at >= $2)
			AND ($3::TIMESTAMPTZ IS NULL OR s.created_at < $3)
		ORDER BY s.id
		LIMIT $4
	", &[&store_id, &from, &to, &limit]).await?;
	if rows.len() as i64 > MAX_CSV_ROWS {
		return Err(bad_request(format!(
			"export exceeds {} sales; narrow the from/to date range", MAX_CSV_ROWS,
		)));
	}
	let mut out = String::from(
		"id,created_at,paid_at,state,paid_rail,amount_sat,received_sat,fiat_amount,currency,btc_price,memo,device_name\n",
	);
	for row in rows {
		let public_id: String = row.get("public_id");
		let created_at = row.get::<_, PgTimestamp>("created_at").0;
		let paid_at = row.get::<_, Option<PgTimestamp>>("paid_at").map(|t| t.0);
		let state: SaleState = row.get("state");
		let paid_rail: Option<Rail> = row.get("paid_rail");
		let amount_sat: i64 = row.get("amount_sat");
		let received_sat: i64 = row.get("received_sat");
		let fiat_amount: Option<String> = row.get("fiat_amount");
		let currency: Option<String> = row.get("currency");
		let btc_price: Option<String> = row.get("btc_price");
		let memo: Option<String> = row.get("memo");
		let device_name: Option<String> = row.get("device_name");
		let fields = [
			public_id,
			created_at.to_string(),
			paid_at.map(|t| t.to_string()).unwrap_or_default(),
			state.as_str().to_string(),
			paid_rail.map(|r| r.as_str().to_string()).unwrap_or_default(),
			amount_sat.to_string(),
			received_sat.to_string(),
			fiat_amount.unwrap_or_default(),
			currency.unwrap_or_default(),
			btc_price.unwrap_or_default(),
			memo.unwrap_or_default(),
			device_name.unwrap_or_default(),
		];
		out.push_str(&fields.iter().map(|f| csv_field(f)).collect::<Vec<_>>().join(","));
		out.push('\n');
	}
	Ok(out)
}

/// Quotes a CSV field when needed. A leading formula character is escaped,
/// so a memo cannot run as a spreadsheet formula.
fn csv_field(s: &str) -> String {
	let s = if s.starts_with(['=', '+', '-', '@']) { format!("'{}", s) } else { s.to_string() };
	if s.contains([',', '"', '\n', '\r']) {
		format!("\"{}\"", s.replace('"', "\"\""))
	} else {
		s
	}
}

#[cfg(test)]
mod test {
	use ark::fees::PpmFeeRate;

	#[test]
	fn min_lightning_amount_leaves_something_after_the_fee() {
		let fees = |base: u64, ppm: u64| LightningReceiveFees { base_fee: Amount::from_sat(base), ppm: PpmFeeRate(ppm) };
		assert_eq!(min_lightning_amount(&fees(0, 0)), Some(Amount::from_sat(1)));
		// 0.2% of 1 sat rounds up to 1 sat, which leaves nothing.
		assert_eq!(min_lightning_amount(&fees(0, 2_000)), Some(Amount::from_sat(2)));
		assert_eq!(min_lightning_amount(&fees(100, 0)), Some(Amount::from_sat(101)));
		assert_eq!(min_lightning_amount(&fees(100, 10_000)), Some(Amount::from_sat(103)));
		assert_eq!(min_lightning_amount(&fees(0, 1_000_000)), None);
		// At 99.9% the fee leaves a whole sat only from 8,000 sats on.
		assert_eq!(min_lightning_amount(&fees(7, 999_000)), Some(Amount::from_sat(8_000)));
		for (base, ppm) in [(0, 2_000), (100, 0), (100, 10_000), (7, 999_000)] {
			let fees = fees(base, ppm);
			let min = min_lightning_amount(&fees).unwrap();
			assert!(min > fees.calculate(min).unwrap());
			assert!(min - Amount::ONE_SAT <= fees.calculate(min - Amount::ONE_SAT).unwrap());
		}
	}
	use super::*;

	#[test]
	fn builds_payment_requests() {
		assert_eq!(
			payment_request(Some("bc1qaddr"), Amount::from_sat(35_000), "lnbc1a"),
			"bitcoin:bc1qaddr?amount=0.00035&lightning=lnbc1a",
		);
		assert_eq!(
			payment_request(None, Amount::from_sat(1_000), "lnbc1a"),
			"bitcoin:?lightning=lnbc1a",
		);
		assert_eq!(btc_amount(Amount::from_sat(100_000_000)), "1");
		assert_eq!(btc_amount(Amount::from_sat(1)), "0.00000001");
	}

	#[test]
	fn escapes_csv() {
		assert_eq!(csv_field("plain"), "plain");
		assert_eq!(csv_field("a,b"), "\"a,b\"");
		assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
		assert_eq!(csv_field("=SUM(A1)"), "'=SUM(A1)");
	}
}
