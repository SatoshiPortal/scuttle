//! Reserve standalone cosignerd sessions during admission and freeze their signing set.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use bitcoin::{Amount, BlockHash, Network, ScriptBuf, TxOut};
use bitcoin::hashes::{sha256, Hash, HashEngine};
use bitcoin::secp256k1::{rand, schnorr, Keypair, PublicKey, XOnlyPublicKey};
use rand::seq::SliceRandom;
use parking_lot::Mutex;
use bytes::Bytes;
use reqwest::{Client, Method, Url};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use snot_protocol::coordinator::{CoordinatorSignature, HEADER};
use snot_protocol::crypto::{Hex32, tagged_engine};
use snot_protocol::protocol::{CosignResponse, SessionLimits};
use snot_protocol::sighash::{SigSpec, SighashType, Tweak};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use ark::VtxoRequest;
use ark::musig::{self, AggregatedNonce, PartialSignature, PublicNonce};
use ark::tree::{Tree, signed::{UnsignedVtxoTree, VtxoLeafSpec}};
use ark::vtxo::refresh::{RefreshProofV1, RefreshSignerEvidence};
use crate::secret::Secret;

mod request;
use request::signing_request;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Config {
	pub minimum: u16,
	/// Alert if a deferred input expires within this many blocks.
	pub expiry_warning_blocks: Option<bitcoin_ext::BlockDelta>,
	pub signers: Vec<Endpoint>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Endpoint {
	pub identity: PublicKey,
	pub url: String,
}

impl Config {
	pub fn validate(&self, network: Network) -> Result<()> {
		ensure!(self.minimum > 0 && usize::from(self.minimum) <= self.signers.len(), "invalid refresh cosigner minimum");
		let mut ids = HashSet::new();
		let mut domains = HashSet::new();
		for signer in &self.signers {
			ensure!(ids.insert(signer.identity.x_only_public_key().0), "duplicate refresh cosigner identity");
			let (url, domain) = signer.location(network)?;
			ensure!(domains.insert(domain), "duplicate cosigner endpoint {}", url);
		}
		Ok(())
	}
}

impl Endpoint {
	fn location(&self, network: Network) -> Result<(Url, String)> {
		let url = Url::parse(&self.url)?;
		let host = url.host_str().context("missing cosigner host")?;
		let loopback = host.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| ip.is_loopback());
		ensure!(url.scheme() == "https" || (network == Network::Regtest && url.scheme() == "http" && loopback),
			"cosigner endpoint requires HTTPS");
		ensure!(url.username().is_empty() && url.password().is_none() && url.path() == "/" &&
			url.query().is_none() && url.fragment().is_none(), "expected a cosigner origin");
		let domain = snot_protocol::domain::normalize(&format!("{}:{}", host, url.port_or_known_default().context("missing port")?))?;
		Ok((url, domain))
	}
}

struct Peer {
	identity: PublicKey,
	url: Url,
	domain: String,
	limits: parking_lot::Mutex<Option<(Instant, SessionLimits)>>,
}

/// Extra buffer beyond `sign_time` when checking if a reserved session has enough
/// lifetime left to complete signing before expiring on the cosigner.
const SIGNING_SAFETY_MARGIN: Duration = Duration::from_secs(2);

pub struct Pool {
	reservation_slots: Semaphore,
	cleanup_slots: Arc<Semaphore>,
	client: Client,
	key: Secret<musig::secpm::Keypair>,
	chain: BlockHash,
	peers: Vec<Arc<Peer>>,
	identities: HashSet<XOnlyPublicKey>,
	minimum: usize,
	node_limit: usize,
	sign_time: Duration,
	last_attempt_nodes: AtomicUsize,
	fixed_sig_bytes: usize,
}

#[derive(Serialize)]
struct CreateSession {
	nb_nonces: usize,
	refresh_v1: Attempt,
}

#[derive(Clone, Copy, Serialize)]
struct Attempt {
	genesis_hash: Hex32,
	attempt_id: Hex32,
}

#[derive(Deserialize)]
struct SessionCreated {
	session_pubkey: PublicKey,
	nonces: Vec<PublicNonce>,
	refresh_v1: Commitment,
}

#[derive(Deserialize)]
struct Commitment {
	nonce_digest: Hex32,
	identity_signature: schnorr::Signature,
	session_signature: schnorr::Signature,
}

struct SessionGuard {
	pool: Option<Arc<Pool>>,
	peer: Arc<Peer>,
	session: PublicKey,
	valid_until: Instant,
}

impl SessionGuard {
	fn disarm(&mut self) {
		self.pool = None;
	}
}

impl Drop for SessionGuard {
	fn drop(&mut self) {
		let Some(pool) = self.pool.take() else { return; };
		if Instant::now() >= self.valid_until {
			return;
		}
		let Ok(handle) = tokio::runtime::Handle::try_current() else { return; };
		let Ok(permit) = pool.cleanup_slots.clone().try_acquire_owned() else {
			tracing::debug!(
				identity = %self.peer.identity, session = %self.session,
				"Skipping cosigner session cleanup: cleanup queue full",
			);
			return;
		};
		let peer = self.peer.clone();
		let session = self.session;
		handle.spawn(async move {
			let _permit = permit;
			pool.abort_session(&peer, session).await;
		});
	}
}

pub struct Session {
	peer: Arc<Peer>,
	ready_at: Instant,
	valid_until: Instant,
	max_body: usize,
	guard: SessionGuard,
	pub evidence: RefreshSignerEvidence,
	pub nonces: Vec<PublicNonce>,
}

#[derive(Default)]
pub(super) struct Reservations {
	requested: usize,
	jobs: JoinSet<()>,
	ready: Arc<Mutex<Vec<Session>>>,
}

impl Reservations {
	pub(super) async fn shutdown_jobs(&mut self) {
		self.jobs.shutdown().await;
	}
}

impl Drop for Reservations {
	fn drop(&mut self) {
		self.jobs.abort_all();
		self.ready.lock().clear();
	}
}
pub(super) type Signatures = JoinSet<(PublicKey, Result<(Session, Vec<PartialSignature>)>)>;

/// Reserve the configured identities for external signers, even while a peer is offline.
pub(super) fn check_participant_keys(pool: Option<&Pool>, output: &VtxoRequest, cosign: Option<PublicKey>) -> Result<()> {
	let Some(pool) = pool else { return Ok(()); };
	for key in output.policy.user_pubkey().into_iter().chain(cosign) {
		ensure!(!pool.identities.contains(&key.x_only_public_key().0),
			"participant key conflicts with a configured refresh cosigner");
	}
	Ok(())
}

impl Pool {
	pub fn new(cfg: &Config, network: Network, coordinator: Keypair, server_keys: &[PublicKey],
		nb_round_nonces: usize, sign_time: Duration, admission: Duration) -> Result<Arc<Self>> {
		cfg.validate(network)?;
		ensure!(!sign_time.is_zero() && !admission.is_zero(), "protected rounds need positive admission and signing deadlines");
		let mut peers = Vec::new();
		for signer in &cfg.signers {
			ensure!(!server_keys.iter().chain([&coordinator.public_key()]).any(|k|
				k.x_only_public_key().0 == signer.identity.x_only_public_key().0), "captain key cannot be a trusted cosigner");
			let (url, domain) = signer.location(network)?;
			peers.push(Arc::new(Peer { identity: signer.identity, url, domain, limits: Default::default() }));
		}
		let depth = u32::try_from(nb_round_nonces)?;
		let leaves = 4usize.checked_pow(depth).context("unsupported refresh tree size")?.max(2);
		let node_limit = (leaves - 1).div_ceil(3);
		// Obtain the fixed JSON cost from the actual protocol serializer once, at startup.
		let nonce = musig::nonce_pair(&coordinator).1;
		let fixed_sig_bytes = fixed_signature_size(musig::nonce_agg(&[&nonce]))?;
		// Use a per-attempt HTTP timeout strictly shorter than `sign_time` so a
		// transient timeout leaves room for the retry in `sign()`.
		let request_timeout = (sign_time / 2).max(Duration::from_secs(2)).min(admission.max(sign_time));
		let client = Client::builder().redirect(reqwest::redirect::Policy::none())
			.timeout(request_timeout).build()?;
		tracing::info!(coordinator = %coordinator.public_key(), minimum = cfg.minimum, node_limit, "Refresh cosigner policy enabled");
		// Probe the reference pool of ten concurrently, but bound network and
		// verification work if an operator configures a much larger registry.
		Ok(Arc::new(Self {
			reservation_slots: Semaphore::new(16),
			cleanup_slots: Arc::new(Semaphore::new(32)),
			client, key: Secret::new(musig::keypair_to(&coordinator)),
			chain: bitcoin::constants::genesis_block(network).block_hash(),
			identities: peers.iter().map(|p| p.identity.x_only_public_key().0).collect(),
			peers, minimum: cfg.minimum.into(), node_limit, sign_time, last_attempt_nodes: AtomicUsize::new(0), fixed_sig_bytes,
		}))
	}

	/// Whether at least `self.minimum` configured peers remain outside `excluded`.
	pub(super) fn has_quorum_capacity(&self, excluded: &HashSet<PublicKey>) -> bool {
		self.peers.iter().filter(|p| !excluded.contains(&p.identity)).count() >= self.minimum
	}

	/// Maximum round output leaves supported by at least `self.minimum` cached peers.
	/// Returns `None` before enough peers have reported fresh valid limits.
	/// Returns `Some(0)` when enough peers reported fresh limits too small for a 2-leaf tree.
	pub(super) fn max_admissible_leaves(&self, excluded: &HashSet<PublicKey>) -> Option<usize> {
		let mut caps: Vec<usize> = self.peers.iter()
			.filter(|p| !excluded.contains(&p.identity))
			.filter_map(|p| p.limits.lock().as_ref()
				.filter(|(at, _)| at.elapsed() < Duration::from_secs(60))
				.and_then(|(_, l)| peer_leaf_cap(*l, self.minimum, self.fixed_sig_bytes)))
			.collect();
		if caps.len() < self.minimum {
			return None;
		}
		caps.sort_unstable_by_key(|&c| Reverse(c));
		Some(caps[self.minimum - 1])
	}

	/// Whether at least `self.minimum` cached non-excluded peers can accept a
	/// signing batch for `leaves`. Returns `true` when fewer than `self.minimum`
	/// peers have fresh cached limits (capacity is unknown until first probe).
	pub(super) fn can_admit<'a>(
		&self,
		excluded: &HashSet<PublicKey>,
		leaves: impl ExactSizeIterator<Item = &'a VtxoLeafSpec>,
	) -> bool {
		let leaf_count = leaves.len();
		let fresh: Vec<SessionLimits> = self.peers.iter()
			.filter(|p| !excluded.contains(&p.identity))
			.filter_map(|p| p.limits.lock().as_ref()
				.filter(|(at, _)| at.elapsed() < Duration::from_secs(60))
				.map(|(_, l)| *l))
			.collect();
		if fresh.len() < self.minimum {
			return true;
		}
		let nodes = (leaf_count.max(2) - 1).div_ceil(3);
		let body_bytes = signing_body_size_padded(leaves, self.minimum + 1, self.fixed_sig_bytes);
		fresh.iter()
			.filter(|l| l.max_nonces >= nodes && l.max_cosign_body_bytes >= body_bytes)
			.count() >= self.minimum
	}

	/// Whether `current` already holds at least `self.minimum` distinct ready sessions
	/// with enough nonces, body capacity, and remaining TTL for `leaves`.
	pub(super) fn has_ready_quorum<'a>(
		&self, current: Option<&Reservations>, leaves: impl ExactSizeIterator<Item = &'a VtxoLeafSpec>,
	) -> bool {
		let Some(res) = current else { return false; };
		let leaf_count = leaves.len();
		let nodes = (leaf_count.max(2) - 1).div_ceil(3);
		let min_body = signing_body_size_padded(leaves, self.minimum + 1, self.fixed_sig_bytes);
		let now = Instant::now();
		let ready = res.ready.lock();
		let distinct: HashSet<PublicKey> = ready.iter()
			.filter(|s| s.nonces.len() >= nodes
				&& s.max_body >= min_body
				&& has_signing_margin(s, now, self.sign_time))
			.map(|s| s.peer.identity)
			.collect();
		distinct.len() >= self.minimum
	}

	pub fn coordinator(&self) -> PublicKey { musig::pubkey_from(self.key.leak_ref().public_key()) }

	async fn request<T: DeserializeOwned>(&self, peer: &Peer, method: Method, path: &str, body: Bytes, limit: usize) -> Result<T> {
		let ts = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
		let auth = CoordinatorSignature::sign(self.key.leak_ref(), ts, &peer.domain, method.as_str(), path, &body);
		let mut req = self.client.request(method, peer.url.join(path)?).header(HEADER, auth.to_string());
		if !body.is_empty() { req = req.header("content-type", "application/json").body(body); }
		let mut resp = req.send().await?.error_for_status()?;
		let mut response = Vec::new();
		while let Some(chunk) = resp.chunk().await? {
			ensure!(chunk.len() <= limit.saturating_sub(response.len()), "oversized cosigner response");
			response.extend_from_slice(&chunk);
		}
		Ok(serde_json::from_slice(&response)?)
	}

	async fn abort_session(&self, peer: &Peer, session: PublicKey) {
		let path = format!("/api/v1/session/{session}");
		let Ok(ts) = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()) else {
			return;
		};
		let auth = CoordinatorSignature::sign(
			self.key.leak_ref(), ts, &peer.domain, Method::DELETE.as_str(), &path, &[],
		);
		let Ok(url) = peer.url.join(&path) else {
			return;
		};
		match self.client.delete(url).header(HEADER, auth.to_string()).send().await {
			Ok(resp) if resp.status().is_success() => {
				tracing::debug!(identity = %peer.identity, %session, "Released unused cosigner session");
			},
			Ok(resp) => {
				tracing::debug!(
					identity = %peer.identity, %session, status = %resp.status(),
					"Failed to release unused cosigner session",
				);
			},
			Err(e) => {
				tracing::debug!(
					identity = %peer.identity, %session, error = %e,
					"Failed to release unused cosigner session",
				);
			},
		}
	}

	async fn reserve(self: &Arc<Self>, peer: Arc<Peer>, attempt: sha256::Hash, requested: usize) -> Result<Session> {
		let cached = peer.limits.lock().filter(|(at, _)| at.elapsed() < Duration::from_secs(60));
		let limits = if let Some((_, l)) = cached { l } else {
			let l: SessionLimits = self.request(&peer, Method::GET, "/api/v1/limits", Bytes::new(), 1024).await?;
			ensure!(
				l.max_nonces > 0 && l.session_ttl_secs > 0 && l.max_cosign_body_bytes > 0,
				"cosigner returned invalid zero limits",
			);
			*peer.limits.lock() = Some((Instant::now(), l));
			l
		};
		let count = requested.min(limits.max_nonces);
		ensure!(count > 0, "cosigner cannot reserve any nonces");
		let start = Instant::now();
		let valid_until = start.checked_add(Duration::from_secs(limits.session_ttl_secs)).context("invalid session lifetime")?;
		let req = CreateSession { nb_nonces: count, refresh_v1: Attempt {
			genesis_hash: Hex32(self.chain.to_byte_array()), attempt_id: Hex32(attempt.to_byte_array()),
		}};
		let s: SessionCreated = self.request(&peer, Method::POST, "/api/v1/session", serde_json::to_vec(&req)?.into(),
			count.saturating_mul(136).saturating_add(1024)).await?;
		ensure!(s.nonces.len() == count, "unexpected number of public nonces");
		let mut digest = tagged_engine("snot/refresh/nonces/v1");
		digest.input(&(s.nonces.len() as u64).to_le_bytes());
		for nonce in &s.nonces { digest.input(&nonce.serialize()); }
		let nonce_digest = sha256::Hash::from_engine(digest);
		ensure!(s.refresh_v1.nonce_digest.0 == nonce_digest.to_byte_array(), "wrong nonce commitment");
		let evidence = RefreshSignerEvidence {
			identity: peer.identity, session: s.session_pubkey, nonce_digest,
			identity_signature: s.refresh_v1.identity_signature, session_signature: s.refresh_v1.session_signature,
			output_receipts: Default::default(),
		};
		evidence.verify_binding(self.chain, attempt, self.coordinator())?;
		let guard = SessionGuard {
			pool: Some(self.clone()),
			peer: peer.clone(),
			session: s.session_pubkey,
			valid_until,
		};
		Ok(Session {
			peer, ready_at: Instant::now(), valid_until, max_body: limits.max_cosign_body_bytes,
			guard, evidence, nonces: s.nonces,
		})
	}

	pub(super) fn reserve_for(
		self: &Arc<Self>, current: &mut Option<Reservations>, attempt: sha256::Hash,
		excluded: &HashSet<PublicKey>, leaves: usize, retry: bool, admission_end: Instant,
	) {
		let needed = (leaves.max(2) - 1).div_ceil(3);
		let hint = if retry { self.last_attempt_nodes.load(Ordering::Relaxed) } else { 0 };
		let needed = needed.max(hint).min(self.node_limit);
		if current.as_ref().is_some_and(|r| r.requested >= needed) { return; }
		// If admissions grow past the first reservation, grow geometrically.
		// Unused sessions are released best-effort via DELETE /api/v1/session/{pk} on drop.
		let requested = if let Some(previous) = current {
			needed.max(previous.requested.saturating_mul(2)).min(self.node_limit)
		} else { needed };
		tracing::debug!(requested, "Reserving cosigner nonces for admitted refresh work");
		// Preserve already-ready sessions across geometric tier bumps so a
		// late surge (or duplicate delegated resubmission) cannot wipe out a
		// ready quorum for the actual admitted leaf count.
		let reservations = current.get_or_insert_with(Reservations::default);
		reservations.requested = requested;
		reservations.jobs.abort_all();
		let mut peers = self.peers.iter().filter(|p| !excluded.contains(&p.identity)).cloned().collect::<Vec<_>>();
		peers.shuffle(&mut rand::thread_rng());
		for peer in peers {
			let pool = self.clone();
			let ready = reservations.ready.clone();
			reservations.jobs.spawn(async move {
				loop {
					if Instant::now() >= admission_end { return; }
					let result = {
						let Ok(_slot) = pool.reservation_slots.acquire().await else { return; };
						if Instant::now() >= admission_end { return; }
						pool.reserve(peer.clone(), attempt, requested).await
					};
					let session = match result {
						Ok(s) => s,
						Err(e) => {
							tracing::warn!(identity = %peer.identity, error = %e, "Cosigner unavailable for refresh");
							return;
						},
					};
					if session.ready_at > admission_end || session.ready_at >= session.valid_until { return; }
					// Renew early enough that the next session is ready before
					// this one enters its final signing margin window.
					let ttl = session.valid_until - session.ready_at;
					let margin = signing_margin_for_ttl(ttl, pool.sign_time);
					let renew_at = session.valid_until.checked_sub(margin + ttl / 4)
						.unwrap_or(session.ready_at + ttl / 2)
						.min(session.ready_at + ttl / 2)
						.max(session.ready_at + Duration::from_secs(1));
					{
						let mut ready = ready.lock();
						ready.retain(|s| s.valid_until > session.ready_at
							&& !(s.peer.identity == session.peer.identity
								&& s.nonces.len() <= session.nonces.len()));
						ready.push(session);
					}
					if renew_at >= admission_end { return; }
					tokio::time::sleep_until(renew_at.into()).await;
				}
			});
		}
	}

	pub(super) fn select<'a>(
		&self, mut reservations: Reservations, closed_at: Instant, mut reserved: HashSet<XOnlyPublicKey>,
		leaves: impl ExactSizeIterator<Item = &'a VtxoLeafSpec>,
	) -> Result<Vec<Session>> {
		let nodes = (leaves.len().max(2) - 1).div_ceil(3);
		self.last_attempt_nodes.store(nodes, Ordering::Relaxed);
		reservations.jobs.abort_all();
		let now = Instant::now();
		let mut ready = std::mem::take(&mut *reservations.ready.lock());
		ready.retain(|s| s.ready_at <= closed_at
			&& has_signing_margin(s, now, self.sign_time)
			&& s.nonces.len() >= nodes);
		// Renewals from the same pinned identity contribute one vote.
		ready.sort_unstable_by_key(|s| Reverse(s.ready_at));
		let mut identities = HashSet::new();
		ready.retain(|s| identities.insert(s.peer.identity));
		if ready.len() >= self.minimum {
			let body_bytes = signing_body_size(leaves, self.minimum + 1, self.fixed_sig_bytes);
			ready.retain(|s| {
				if s.max_body >= body_bytes { return true; }
				tracing::warn!(identity = %s.peer.identity, limit = s.max_body, body_bytes,
					"Cosigner cannot accept this round's signing request");
				false
			});
		}
		// An alias of any pinned identity cannot serve as a session key.
		ready.retain(|s| !reserved.contains(&s.evidence.identity.x_only_public_key().0));
		reserved.extend(&self.identities);
		reserved.insert(self.coordinator().x_only_public_key().0);
		let mut counts = std::collections::HashMap::new();
		for s in &ready { *counts.entry(s.evidence.session.x_only_public_key().0).or_insert(0usize) += 1; }
		ready.retain(|s| {
			let k = s.evidence.session.x_only_public_key().0;
			!reserved.contains(&k) && counts[&k] == 1
		});
		let count = ready.len();
		ensure!(count >= self.minimum, "refresh cosigner quorum unavailable ({} ready for {} nonces, {} required)", count, nodes, self.minimum);
		let mut ready = draw_signers(ready, self.minimum, &mut rand::thread_rng());
		ready.sort_unstable_by_key(|s| s.evidence.session.serialize());
		tracing::info!(ready = count, selected = ready.len(), "Selected refresh cosigners");
		Ok(ready)
	}

	pub fn sign(self: &Arc<Self>, sessions: Vec<Session>, tree: &UnsignedVtxoTree, nonces: &[AggregatedNonce])
		-> Result<Signatures> {
		let request = signing_request(tree, nonces)?;
		let mut outputs = BTreeSet::new();
		for sig in &request.sigs {
			let script = &sig.prevouts[0].script_pubkey;
			ensure!(script.is_p2tr(), "internal node is not taproot");
			outputs.insert(XOnlyPublicKey::from_slice(&script.as_bytes()[2..])?);
		}
		let outputs = Arc::new(outputs);
		let body: Bytes = serde_json::to_vec(&request)?.into();
		let mut jobs = JoinSet::new();
		let count = nonces.len();
		ensure!(sessions.iter().all(|s| body.len() <= s.max_body), "selected cosigner cannot accept the signing batch");
		for mut s in sessions {
			let (body, pool, outputs) = (body.clone(), self.clone(), outputs.clone());
			let id = s.evidence.identity;
			jobs.spawn(async move {
				let result = async {
					let path = format!("/api/v1/session/{}/cosign", s.evidence.session);
					let cap = count.saturating_mul(336).saturating_add(1024);
					let result: CosignResponse = tokio::time::timeout_at(s.valid_until.into(), async {
						ensure!(Instant::now() < s.valid_until, "cosigner session expired before signing");
						match pool.request(&s.peer, Method::POST, &path, body.clone(), cap).await {
							Err(e) if e.downcast_ref::<reqwest::Error>().is_some_and(|e|
								e.is_connect() || e.is_body() || e.is_request() || e.is_timeout()) => {
								ensure!(Instant::now() < s.valid_until, "cosigner session expired before retry");
								pool.request(&s.peer, Method::POST, &path, body, cap).await
							},
							other => other,
						}
					}).await.context("cosigner session expired during signing")??;
					s.guard.disarm();
					ensure!(result.partial_sigs.len() == count && result.attestations.len() == outputs.len(), "wrong signing response lengths");
					for r in result.attestations {
						let k = XOnlyPublicKey::from_slice(&r.taproot_output_key.to_byte_array())?;
						ensure!(id == musig::pubkey_from(r.cosigner_pubkey) && outputs.contains(&k) && r.verify(), "invalid cosigner receipt");
						ensure!(s.evidence.output_receipts.insert(k, musig::sig_from(r.signature)).is_none(), "duplicate output receipt");
					}
					Ok((s, result.partial_sigs))
				}.await;
				(id, result)
			});
		}
		Ok(jobs)
	}

	pub fn proof(&self, attempt: sha256::Hash, anchor: bitcoin::OutPoint, signers: Vec<RefreshSignerEvidence>, server: &Keypair) -> RefreshProofV1 {
		RefreshProofV1::issue(self.chain, attempt, self.coordinator(), anchor, signers, server)
	}
}

// All eligible identities get one entry. Shuffle before truncating so registry
// order and session response order cannot give a ready signer priority.
fn draw_signers<T>(mut candidates: Vec<T>, minimum: usize, rng: &mut impl rand::Rng) -> Vec<T> {
	candidates.shuffle(rng);
	candidates.truncate(minimum);
	candidates
}

/// Upper bound on delegated round leaves a peer can sign given its nonce and
/// HTTP body limits, accounting for `minimum + 1` global keys per internal node.
/// Returns `None` for invalid/zero limits, and `Some(0)` if valid limits are
/// too small to sign even a minimal 2-leaf tree.
fn peer_leaf_cap(limits: SessionLimits, minimum: usize, fixed_sig_bytes: usize) -> Option<usize> {
	if limits.max_nonces == 0 || limits.session_ttl_secs == 0 || limits.max_cosign_body_bytes == 0 {
		return None;
	}
	let by_nonces = limits.max_nonces.saturating_mul(3).saturating_add(1);
	let global_keys = minimum.saturating_add(1);
	let envelope = br#"{"transactions":[],"sigs":[]}"#.len();
	// Minimal 2-leaf delegated tree: 1 internal node with 2 children (302 B hex tx).
	let min_2_leaf_body = envelope
		.saturating_add(302)
		.saturating_add(fixed_sig_bytes)
		.saturating_add(15)
		.saturating_add(69usize.saturating_mul(global_keys).saturating_sub(1));
	if limits.max_cosign_body_bytes < min_2_leaf_body {
		return Some(0);
	}
	// Each 4-ary internal node covers ~3 leaves and encodes:
	//   tx_hex (~476 B for 4 children + fee anchor) + sig JSON (fixed + 69 * global_keys + index/amount digits).
	let per_node_bytes = 476usize
		.saturating_add(fixed_sig_bytes)
		.saturating_add(24)
		.saturating_add(69usize.saturating_mul(global_keys));
	let max_nodes = (limits.max_cosign_body_bytes - envelope) / per_node_bytes;
	if max_nodes == 0 {
		return Some(2usize.min(by_nonces));
	}
	let by_body = max_nodes.saturating_mul(3).saturating_add(1);
	Some(by_nonces.min(by_body))
}

fn signing_margin_for_ttl(ttl: Duration, sign_time: Duration) -> Duration {
	sign_time.saturating_add(SIGNING_SAFETY_MARGIN).min(ttl / 2)
}

fn has_signing_margin(session: &Session, now: Instant, sign_time: Duration) -> bool {
	let ttl = session.valid_until.saturating_duration_since(session.ready_at);
	let margin = signing_margin_for_ttl(ttl, sign_time);
	session.valid_until.saturating_duration_since(now) > margin
}

// Signature encoding with tx_index = 0, a zero-sat P2TR prevout, and an empty key array.
// The actual index, amount and signer count are the only variable-length fields.
fn fixed_signature_size(agg_nonce: AggregatedNonce) -> Result<usize> {
	let sig = SigSpec {
		tx_index: 0, input_index: 0,
		prevouts: vec![TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::from_bytes(vec![0; 34]) }],
		sighash_type: SighashType::Default, tweak: Tweak::Bip341 { merkle_root: Some(Hex32([0; 32])) },
		pubkeys: Vec::new(), agg_nonce,
	};
	Ok(serde_json::to_vec(&sig)?.len())
}

/// Like [`signing_body_size`], accounting for the 1-leaf-to-2-leaf padding
/// that `CollectingPayments::progress` applies before calling `select`.
fn signing_body_size_padded<'a>(
	mut leaves: impl ExactSizeIterator<Item = &'a VtxoLeafSpec>,
	global_keys: usize,
	fixed_sig_bytes: usize,
) -> usize {
	match leaves.len() {
		0 => 0,
		1 => {
			let leaf = leaves.next().expect("len == 1");
			let interactive = usize::from(leaf.cosign_pubkey.is_some());
			// Padded 2-leaf tree has 1 internal node with 2 children:
			// tx_bytes = 51 + 13 + 43 * 2 = 150 -> 2 * 150 + 2 = 302 hex bytes.
			let sats = leaf.vtxo.amount.to_sat().saturating_add(bitcoin_ext::P2TR_DUST_SAT);
			let amount_digits = sats.checked_ilog10().unwrap_or(0) as usize;
			br#"{"transactions":[],"sigs":[]}"#.len()
				+ 302
				+ fixed_sig_bytes
				+ amount_digits
				+ 69 * (global_keys + interactive)
				- 1
		},
		_ => signing_body_size(leaves, global_keys, fixed_sig_bytes),
	}
}

/// Size the request before selecting session keys or reserving a funding input.
/// An internal tx has one empty-script input (51 bytes including tx framing),
/// one 43-byte P2TR output per child and one 13-byte P2A output.
fn signing_body_size<'a>(
	leaves: impl ExactSizeIterator<Item = &'a VtxoLeafSpec>, global_keys: usize, fixed_sig_bytes: usize,
) -> usize {
	let tree = Tree::new(leaves.len());
	let mut totals = Vec::with_capacity(tree.nb_nodes());
	totals.extend(leaves.map(|l| (usize::from(l.cosign_pubkey.is_some()), l.vtxo.amount.to_sat())));
	let mut bytes = br#"{"transactions":[],"sigs":[]}"#.len();
	for node in tree.iter_internal() {
		let idx = node.internal_idx();
		let (mut interactive, mut sats) = (0, 0u64);
		for child in node.children() {
			interactive += totals[child].0;
			sats += totals[child].1;
		}
		totals.push((interactive, sats));
		let tx_bytes = 51 + bitcoin_ext::fee::FEE_ANCHOR_WEIGHT.to_vbytes_ceil() as usize + 43 * node.children().count();
		let index_digits = idx.checked_ilog10().unwrap_or(0) as usize;
		let amount_digits = sats.checked_ilog10().unwrap_or(0) as usize;
		// Quoted hex transaction and a comma in each array after the first node.
		bytes += 2 * tx_bytes + 2 + 2 * usize::from(idx != 0);
		// Each compressed key is 66 hex digits plus two quotes, with commas between keys.
		bytes += fixed_sig_bytes + index_digits + amount_digits + 69 * (global_keys + interactive) - 1;
	}
	bytes
}

#[cfg(test)]
mod tests {
	use super::*;
	use ark::{VtxoPolicy, SECP};
	use ark::tree::signed::VtxoTreeSpec;
	use bitcoin::secp256k1::rand::{rngs::StdRng, SeedableRng};
	use tokio::io::{AsyncReadExt, AsyncWriteExt};
	use tokio::net::TcpListener;
	use tokio::sync::mpsc;

	#[test]
	fn configured_signer_keys_are_reserved_at_admission() {
		let key = || Keypair::new(&SECP, &mut rand::thread_rng());
		let signer = key().public_key();
		let owner = key().public_key();
		let cfg = Config { minimum: 1, expiry_warning_blocks: None,
			signers: vec![Endpoint { identity: signer, url: "http://127.0.0.1:10001".into() }] };
		let duration = Duration::from_secs(1);
		let pool = Pool::new(&cfg, Network::Regtest, key(), &[], 2, duration, duration).unwrap();
		let output = |k| VtxoRequest { policy: VtxoPolicy::new_pubkey(k), amount: Amount::from_sat(1000) };
		for alias in [signer, signer.negate(&SECP)] {
			assert!(check_participant_keys(Some(&pool), &output(alias), None).is_err());
			assert!(check_participant_keys(Some(&pool), &output(owner), Some(alias)).is_err());
			check_participant_keys(None, &output(alias), Some(alias)).unwrap();
		}
		check_participant_keys(Some(&pool), &output(owner), Some(key().public_key())).unwrap();
	}

	#[test]
	fn three_of_ten_samples_every_registry_position() {
		let mut rng = StdRng::seed_from_u64(12);
		let mut seen = BTreeSet::new();
		for _ in 0..64 {
			let sample: BTreeSet<_> = draw_signers((0..10).collect(), 3, &mut rng).into_iter().collect();
			assert_eq!(sample.len(), 3);
			seen.extend(sample);
		}
		assert_eq!(seen, (0..10).collect());
		let exactly_ready: BTreeSet<_> = draw_signers(vec![1, 3, 7], 3, &mut rng).into_iter().collect();
		assert_eq!(exactly_ready, BTreeSet::from([1, 3, 7]));
	}

	#[test]
	fn admission_size_matches_serialized_signing_batch() {
		let key = || Keypair::new(&SECP, &mut rand::thread_rng());
		let server = key();
		let nonce = musig::nonce_pair(&server).1;
		let agg = musig::nonce_agg(&[&nonce]);
		let fixed = fixed_signature_size(agg).unwrap();
		for (count, external, mixed) in [(2, 1, false), (4, 3, true), (7, 1, true), (37, 3, true)] {
			let globals = (0..=external).map(|_| key().public_key()).collect::<Vec<_>>();
			let leaves = (0..count).map(|i| VtxoLeafSpec {
				vtxo: VtxoRequest {
					policy: VtxoPolicy::new_pubkey(key().public_key()),
					amount: Amount::from_sat(123_456 * (i + 1)),
				},
				cosign_pubkey: (mixed && i % 3 == 0).then(|| key().public_key()),
				unlock_hash: sha256::Hash::hash(&i.to_le_bytes()),
			}).collect::<Vec<_>>();
			let estimate = signing_body_size(leaves.iter(), globals.len(), fixed);
			let spec = VtxoTreeSpec::new(leaves, server.public_key(), 1000u32.into(), 144u16.into(), globals).unwrap();
			let tree = spec.into_unsigned_tree(bitcoin::OutPoint::null());
			let request = signing_request(&tree, &vec![agg; tree.nb_internal_nodes()]).unwrap();
			assert_eq!(estimate, serde_json::to_vec(&request).unwrap().len(), "{count} leaves");
		}
		let delegated = VtxoLeafSpec {
			vtxo: VtxoRequest {
				policy: VtxoPolicy::new_pubkey(server.public_key()),
				amount: Amount::from_sat(10_000),
			},
			cosign_pubkey: None, unlock_hash: sha256::Hash::all_zeros(),
		};
		// Byte length observed by the full production encoder in the funded
		// 65,536-leaf interop fixture, with the captain and three signers.
		assert_eq!(signing_body_size(std::iter::repeat_n(&delegated, 65_536), 4, fixed), 25_946_669);
	}

	#[test]
	fn peer_leaf_cap_and_quorum_capacity_bound_round_leaves() {
		let key = || Keypair::new(&SECP, &mut rand::thread_rng());
		let cfg = Config {
			minimum: 2,
			expiry_warning_blocks: None,
			signers: vec![
				Endpoint { identity: key().public_key(), url: "http://127.0.0.1:10001".into() },
				Endpoint { identity: key().public_key(), url: "http://127.0.0.1:10002".into() },
				Endpoint { identity: key().public_key(), url: "http://127.0.0.1:10003".into() },
			],
		};
		let pool = Pool::new(&cfg, Network::Regtest, key(), &[], 8, Duration::from_secs(10), Duration::from_secs(30)).unwrap();
		assert_eq!(pool.max_admissible_leaves(&HashSet::new()), None);
		let now = Instant::now();
		*pool.peers[0].limits.lock() = Some((now, SessionLimits { session_ttl_secs: 60, max_nonces: 1024, max_cosign_body_bytes: 16 * 1024 * 1024 }));
		*pool.peers[1].limits.lock() = Some((now, SessionLimits { session_ttl_secs: 60, max_nonces: 512, max_cosign_body_bytes: 16 * 1024 * 1024 }));
		*pool.peers[2].limits.lock() = Some((now, SessionLimits { session_ttl_secs: 60, max_nonces: 256, max_cosign_body_bytes: 16 * 1024 * 1024 }));
		// Quorum of 2 can support 3 * 512 + 1 = 1537 leaves (peers 0 and 1).
		assert_eq!(pool.max_admissible_leaves(&HashSet::new()), Some(1537));
		// Excluding peer 0 drops quorum capacity to peer 2's limit (3 * 256 + 1 = 769).
		let excluded = HashSet::from([pool.peers[0].identity]);
		assert_eq!(pool.max_admissible_leaves(&excluded), Some(769));
	}

	#[test]
	fn signing_margin_rejects_nearly_expired_sessions() {
		assert_eq!(signing_margin_for_ttl(Duration::from_secs(60), Duration::from_secs(10)), Duration::from_secs(12));
		assert_eq!(signing_margin_for_ttl(Duration::from_secs(4), Duration::from_secs(10)), Duration::from_secs(2));
	}

	async fn spawn_delete_recorder() -> (String, String, mpsc::UnboundedReceiver<(String, String, String)>) {
		let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let addr = listener.local_addr().unwrap();
		let domain = format!("127.0.0.1:{}", addr.port());
		let url = format!("http://{domain}");
		let (tx, rx) = mpsc::unbounded_channel();
		tokio::spawn(async move {
			while let Ok((mut stream, _)) = listener.accept().await {
				let tx = tx.clone();
				tokio::spawn(async move {
					let mut buf = Vec::new();
					let mut tmp = [0u8; 1024];
					loop {
						let n = stream.read(&mut tmp).await.unwrap_or(0);
						if n == 0 { break; }
						buf.extend_from_slice(&tmp[..n]);
						if buf.windows(4).any(|w| w == b"\r\n\r\n") { break; }
					}
					let text = String::from_utf8_lossy(&buf);
					let mut lines = text.lines();
					let request_line = lines.next().unwrap_or_default().to_owned();
					let mut parts = request_line.split_whitespace();
					let method = parts.next().unwrap_or_default().to_owned();
					let path = parts.next().unwrap_or_default().to_owned();
					let header = lines
						.find_map(|l| {
							let (k, v) = l.split_once(':')?;
							k.eq_ignore_ascii_case(HEADER).then(|| v.trim().to_owned())
						})
						.unwrap_or_default();
					let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
					let _ = tx.send((method, path, header));
				});
			}
		});
		(url, domain, rx)
	}

	fn dummy_session(
		pool: &Arc<Pool>,
		peer: Arc<Peer>,
		session_pk: PublicKey,
		valid_until: Instant,
		cleanup: bool,
	) -> Session {
		let dummy_sig = schnorr::Signature::from_slice(&[1u8; 64]).unwrap();
		let (_, nonce) = musig::nonce_pair(&Keypair::new(&SECP, &mut rand::thread_rng()));
		let guard = SessionGuard {
			pool: cleanup.then(|| pool.clone()),
			peer: peer.clone(),
			session: session_pk,
			valid_until,
		};
		Session {
			ready_at: Instant::now(),
			valid_until,
			max_body: 1024 * 1024,
			guard,
			evidence: RefreshSignerEvidence {
				identity: peer.identity,
				session: session_pk,
				nonce_digest: sha256::Hash::all_zeros(),
				identity_signature: dummy_sig,
				session_signature: dummy_sig,
				output_receipts: Default::default(),
			},
			nonces: vec![nonce],
			peer,
		}
	}

	#[tokio::test]
	async fn unused_and_unselected_sessions_send_signed_delete() {
		let key = || Keypair::new(&SECP, &mut rand::thread_rng());
		let coordinator = key();
		let (url0, domain0, mut rx0) = spawn_delete_recorder().await;
		let (url1, domain1, mut rx1) = spawn_delete_recorder().await;
		let cfg = Config {
			minimum: 1,
			expiry_warning_blocks: None,
			signers: vec![
				Endpoint { identity: key().public_key(), url: url0 },
				Endpoint { identity: key().public_key(), url: url1 },
			],
		};
		let pool = Pool::new(
			&cfg, Network::Regtest, coordinator, &[], 2,
			Duration::from_secs(2), Duration::from_secs(10),
		).unwrap();
		let live = Instant::now() + Duration::from_secs(60);

		// 1. Dropping Reservations releases its live session with a verified CoordinatorSignature.
		let dropped_pk = key().public_key();
		{
			let res = Reservations::default();
			res.ready.lock().push(dummy_session(&pool, pool.peers[0].clone(), dropped_pk, live, true));
		}
		let (method, path, header) = tokio::time::timeout(Duration::from_secs(5), rx0.recv())
			.await.unwrap().unwrap();
		assert_eq!(method, "DELETE");
		assert_eq!(path, format!("/api/v1/session/{dropped_pk}"));
		let parsed: CoordinatorSignature = header.parse().unwrap();
		assert_eq!(musig::pubkey_from(parsed.coordinator_pubkey), coordinator.public_key());
		assert!(parsed.verify(&domain0, "DELETE", &path, b""));

		// 2. Disarmed (already-signed) and expired sessions do not trigger DELETE.
		{
			let _signed = dummy_session(&pool, pool.peers[0].clone(), key().public_key(), live, false);
			let expired = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
			let _expired = dummy_session(&pool, pool.peers[0].clone(), key().public_key(), expired, true);
		}
		assert!(tokio::time::timeout(Duration::from_millis(150), rx0.recv()).await.is_err());

		// 3. select() drops unselected peers and sends DELETE only for the unselected session.
		let pk0 = key().public_key();
		let pk1 = key().public_key();
		let res = Reservations::default();
		{
			let mut ready = res.ready.lock();
			ready.push(dummy_session(&pool, pool.peers[0].clone(), pk0, live, true));
			ready.push(dummy_session(&pool, pool.peers[1].clone(), pk1, live, true));
		}
		let leaves = [
			VtxoLeafSpec {
				vtxo: VtxoRequest { policy: VtxoPolicy::new_pubkey(key().public_key()), amount: Amount::from_sat(10_000) },
				cosign_pubkey: None, unlock_hash: sha256::Hash::all_zeros(),
			},
			VtxoLeafSpec {
				vtxo: VtxoRequest { policy: VtxoPolicy::new_pubkey(key().public_key()), amount: Amount::from_sat(10_000) },
				cosign_pubkey: None, unlock_hash: sha256::Hash::all_zeros(),
			},
		];
		let mut selected = pool.select(res, Instant::now(), HashSet::new(), leaves.iter()).unwrap();
		assert_eq!(selected.len(), 1);
		let chosen = selected[0].evidence.session;
		let (unselected_pk, expected_domain, rx) = if chosen == pk0 {
			(pk1, &domain1, &mut rx1)
		} else {
			(pk0, &domain0, &mut rx0)
		};
		let (method, path, header) = tokio::time::timeout(Duration::from_secs(5), rx.recv())
			.await.unwrap().unwrap();
		assert_eq!(method, "DELETE");
		assert_eq!(path, format!("/api/v1/session/{unselected_pk}"));
		let parsed: CoordinatorSignature = header.parse().unwrap();
		assert!(parsed.verify(expected_domain, "DELETE", &path, b""));

		// Disarm the selected session (simulating successful cosign) and verify no DELETE fires.
		selected[0].guard.disarm();
		drop(selected);
		assert!(tokio::time::timeout(Duration::from_millis(150), rx0.recv()).await.is_err());
		assert!(tokio::time::timeout(Duration::from_millis(150), rx1.recv()).await.is_err());
	}
}
