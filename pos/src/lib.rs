//! posd, a point-of-sale and Lightning address service for Ark wallets.
//!
//! posd pairs terminals to a store, creates sales and watches two payment
//! rails. Both pay the store owner's wallet directly: posd never holds the
//! bitcoin and terminals cannot send.
//!
//! - Lightning: a forwarding invoice from a private barkd. A wallet on the
//!   same Ark server pays it too: the server settles that payment without
//!   Lightning, at its intra-Ark fees.
//! - On-chain: an address from the owner's public descriptor.

pub mod api;
pub mod ark_server;
pub mod brand;
pub mod config;
pub mod database;
pub mod error;
pub mod login;
pub mod money;
pub mod price;
pub mod rails;
pub mod registration;
pub mod sales;
pub mod token;
pub mod watcher;

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex, Weak};

use anyhow::Context;
use tokio::sync::{broadcast, watch};

use crate::ark_server::ArkServer;
use crate::config::Config;
use crate::database::Db;
use crate::login::LoginKey;
use crate::price::PriceFeed;
use crate::rails::forward::Forwarder;
use crate::rails::onchain::Chain;

/// Ensure rustls has a process-wide default crypto provider (`ring`) before
/// opening any TLS client (tonic or reqwest).
pub fn install_crypto_provider() {
	let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Lightweight per-key async mutex table backed by `Weak` references.
struct KeyedLocks<K>(Mutex<HashMap<K, Weak<tokio::sync::Mutex<()>>>>);

impl<K> Default for KeyedLocks<K> {
	fn default() -> Self {
		Self(Mutex::new(HashMap::new()))
	}
}

impl<K: Eq + Hash> KeyedLocks<K> {
	fn get(&self, key: K) -> Arc<tokio::sync::Mutex<()>> {
		let mut locks = self.0.lock().expect("not poisoned");
		if locks.len() > 256 {
			locks.retain(|_, v| v.strong_count() > 0);
		}
		if let Some(lock) = locks.get(&key).and_then(Weak::upgrade) {
			return lock;
		}
		let lock = Arc::new(tokio::sync::Mutex::new(()));
		locks.insert(key, Arc::downgrade(&lock));
		lock
	}
}

pub struct App {
	pub cfg: Config,
	pub db: Db,
	pub price: PriceFeed,
	pub forwarder: Forwarder,
	pub ark: ArkServer,
	pub chain: Chain,
	/// Authenticates owner login challenges.
	pub login_key: LoginKey,
	/// Emits the `sale.id` whenever a sale changes state, to wake matching long-polls.
	pub sale_changes: broadcast::Sender<i64>,
	/// Set to `true` on SIGINT/SIGTERM so active long-polls return immediately.
	pub shutdown: watch::Sender<bool>,
	/// Per-sale async locks serializing `observe + record` across watcher loops and `cancel_sale`.
	sale_locks: KeyedLocks<i64>,
	/// Per-descriptor async locks serializing on-chain address reservation without holding a DB tx.
	descriptor_locks: KeyedLocks<String>,
	/// Lightning address invoices being made, which count toward the caps.
	pub lnurl_pending: api::lnurl::Pending,
	/// Terminal sales being made, which count toward the per-store open cap.
	pub terminal_pending: sales::TerminalPending,
	/// What the terminal knows of each brand, by key, the neutral one too.
	/// Worked out once, as it looks at the brands' files.
	pub brands: std::collections::BTreeMap<String, brand::BrandInfo>,
}

impl App {
	pub async fn new(cfg: Config) -> anyhow::Result<Arc<App>> {
		cfg.validate()?;
		let db = Db::connect(&cfg.postgres).await?;
		let has_onchain_sales: bool = if cfg.bitcoind.is_some() {
			let conn = db.conn().await?;
			conn.query_one(
				"SELECT EXISTS(SELECT 1 FROM sale_payment WHERE onchain_address IS NOT NULL)",
				&[],
			).await?.get(0)
		} else {
			false
		};
		let ark = ArkServer::connect(&cfg).await?;
		let info = ark.ark_info().await;
		if info.network != cfg.network {
			anyhow::bail!("the Ark server runs on {}, not {}", info.network, cfg.network);
		}
		let login_key = db.login_key().await.context("failed to load the login key")?;
		let app = App {
			login_key,
			price: PriceFeed::new(cfg.price.clone())?,
			forwarder: Forwarder::new(&cfg.barkd)?,
			chain: Chain::connect(&cfg, has_onchain_sales).await
				.context("failed to set up the chain source")?,
			sale_changes: broadcast::channel(1024).0,
			shutdown: watch::channel(false).0,
			sale_locks: KeyedLocks::default(),
			descriptor_locks: KeyedLocks::default(),
			lnurl_pending: Default::default(),
			terminal_pending: Default::default(),
			brands: brand::BrandInfo::all(&cfg),
			db,
			ark,
			cfg,
		};
		Ok(Arc::new(app))
	}

	pub fn notify_sale_change(&self, sale_id: i64) {
		let _ = self.sale_changes.send(sale_id);
	}

	pub fn notify_sales_changed(&self, sale_ids: &[i64]) {
		for &id in sale_ids {
			let _ = self.sale_changes.send(id);
		}
	}

	pub(crate) fn sale_lock(&self, sale_id: i64) -> Arc<tokio::sync::Mutex<()>> {
		self.sale_locks.get(sale_id)
	}

	pub(crate) fn descriptor_lock(&self, key: &str) -> Arc<tokio::sync::Mutex<()>> {
		self.descriptor_locks.get(key.to_string())
	}
}
