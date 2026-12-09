//! End-to-end regtest using a cosignerd executable with refresh_v1 support.
use std::{collections::BTreeSet, path::PathBuf, sync::Arc, time::Duration};
use std::sync::atomic::{AtomicBool, Ordering};
use axum::{body::{Body, to_bytes}, extract::Request, http::StatusCode, response::Response, Router};
use ark::attestations::DelegatedRoundParticipationAttestation;
use ark::bitcoin::hashes::Hash;
use ark::bitcoin::secp256k1::PublicKey;
use ark::tree::signed::{UnlockHash, VtxoTreeSpec};
use ark::vtxo::refresh::RefreshCosignerPolicy;
use ark::{ProtocolEncoding, VtxoPolicy, VtxoRequest};
use ark_testing::{btc, sat, Barkd, TestContext};
use ark_testing::constants::ROUND_CONFIRMATIONS;
use reqwest::Url;
use server::database::{Db, rounds::StoredRoundOutput};
use server::config::{RefreshCosignerConfig, RefreshCosignerEndpoint};
use server_rpc::protos::{self, round_event::Event};
use tokio::process::{Child, Command};
use tokio::sync::Notify;

#[derive(Default)]
struct BatchGate {
	armed: AtomicBool,
	hold_signed_response: AtomicBool,
	hold_reservation: AtomicBool,
	waiting_for_reservation: Notify,
	arrived: Notify,
	release: Notify,
}

async fn relay(
	req: Request, client: reqwest::Client, upstream: String, gate: Arc<BatchGate>,
) -> Result<Response, StatusCode> {
	let (parts, body) = req.into_parts();
	let signing = parts.uri.path().ends_with("/cosign");
	if parts.uri.path() == "/api/v1/session" && gate.hold_reservation.load(Ordering::Relaxed) {
		gate.waiting_for_reservation.notify_one();
		gate.release.notified().await;
	}
	if signing && gate.armed.swap(false, Ordering::Relaxed) {
		gate.arrived.notify_one();
		gate.release.notified().await;
	}
	let body = to_bytes(body, 4 * 1024 * 1024).await.map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
	let reply = client.request(parts.method, format!("http://{upstream}{}", parts.uri))
		.headers(parts.headers).body(body).send().await.map_err(|_| StatusCode::BAD_GATEWAY)?;
	let status = reply.status();
	let bytes = reply.bytes().await.map_err(|_| StatusCode::BAD_GATEWAY)?;
	if signing && status.is_success() && gate.hold_signed_response.swap(false, Ordering::Relaxed) {
		gate.arrived.notify_one();
		gate.release.notified().await;
	}
	Ok(Response::builder().status(status).body(Body::from(bytes)).unwrap())
}


pub(super) struct Signer {
	config: PathBuf,
	executable: PathBuf,
	pub(super) endpoint: RefreshCosignerEndpoint,
	listen: String,
	gate: Option<(Arc<BatchGate>, tokio::task::JoinHandle<()>)>,
}

impl Drop for Signer {
	fn drop(&mut self) {
		if let Some((_, task)) = &self.gate { task.abort(); }
	}
}

impl Signer {
	pub(super) async fn create(ctx: &TestContext, i: usize, executable: PathBuf, gated: bool) -> Self {
		let db = ctx.postgres_manager().request_database(&format!("refresh_signer_{}", i)).await;
		let mut url = Url::parse("postgres://localhost").unwrap();
		url.set_host(Some(&db.host)).unwrap();
		url.set_port(Some(db.port)).unwrap();
		if let Some(user) = db.user { url.set_username(&user).unwrap(); }
		if let Some(pass) = db.password { url.set_password(Some(pass.leak_ref())).unwrap(); }
		url.set_path(&db.name);
		let data = ctx.datadir.join(format!("signer_{}", i));
		std::fs::create_dir_all(&data).unwrap();
		let config = data.join("cosignerd.toml");
		let listen = format!("127.0.0.1:{}", ark_testing::ports::pick_port());
		let (domain, gate) = if gated {
			let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
			let domain = listener.local_addr().unwrap().to_string();
			let gate = Arc::new(BatchGate::default());
			let (state, upstream, client) = (gate.clone(), listen.clone(), reqwest::Client::new());
			let router = Router::new().fallback(move |req| relay(req, client.clone(), upstream.clone(), state.clone()));
			let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
			(domain, Some((gate, task)))
		} else { (listen.clone(), None) };
		let config_text = format!(
			"data_dir = {:?}\nlisten = {:?}\ndomain = {:?}\ndatabase_url = {:?}\nallow_any_coordinator = true\n",
			data, listen, domain, url.as_str(),
		);
		std::fs::write(&config, config_text).unwrap();
		let result = Command::new(&executable).env_remove("COSIGNERD_EXEC").arg("-C").arg(&config).arg("create").output().await.unwrap();
		assert!(result.status.success(), "creating signer: {}", String::from_utf8_lossy(&result.stderr));
		let info: serde_json::Value = serde_json::from_slice(&std::fs::read(data.join(".well-known/snot")).unwrap()).unwrap();
		let identity = info["cosigner_pubkey"].as_str().unwrap().parse().unwrap();
		Self { config, executable, listen, gate, endpoint: RefreshCosignerEndpoint { identity, url: format!("http://{}", domain) } }
	}

	pub(super) async fn start(&self) -> Child {
		let mut proc = Command::new(&self.executable).env_remove("COSIGNERD_EXEC").arg("-C").arg(&self.config).arg("start")
			.kill_on_drop(true).spawn().unwrap();
		tokio::time::timeout(Duration::from_secs(15), async {
			loop {
				assert!(proc.try_wait().unwrap().is_none(), "cosignerd exited");
				if reqwest::get(format!("http://{}/api/v1/info", self.listen)).await.is_ok_and(|r| r.status().is_success()) {
					break;
				}
				tokio::time::sleep(Duration::from_millis(50)).await;
			}
		}).await.unwrap();
		proc
	}
}

pub(super) async fn wait_for_verdict(wallet: &Barkd, id: ark::VtxoId, status: &str) -> bark_json::primitives::RefreshCosignerVerdict {
	tokio::time::timeout(Duration::from_secs(30), async {
		loop {
			wallet.sync().await;
			let found = wallet.vtxos(None).await.into_iter().find(|v| v.id == id);
			if let Some(v) = found.and_then(|v| v.refresh_cosigners).filter(|v| v.status == status) {
				return v;
			}
			tokio::time::sleep(Duration::from_millis(100)).await;
		}
	}).await.expect("wallet did not reach requested verification status")
}

/// Model a pending registration written by the previous release. The current
/// admission path must refuse it, and collection must isolate the old row.
async fn queued_key_conflict(ctx: &TestContext, srv: &ark_testing::Captaind, identity: PublicKey) -> UnlockHash {
	let wallet = Box::pin(ctx.bark_sdk("queued", srv).boarded(sat(100_000))
		.cfg(|c| c.daemon.manual_sync = true).create()).await;
	let input = wallet.spendable_vtxos().await.unwrap().pop().unwrap().id();
	let key = wallet.get_vtxo_key(input).await.unwrap();
	let output = VtxoRequest { policy: VtxoPolicy::new_pubkey(identity), amount: sat(90_000) };
	let attestation = DelegatedRoundParticipationAttestation::new(input, std::slice::from_ref(&output), &key);
	let mailbox = wallet.mailbox_identifier();
	let error = srv.get_public_rpc().await.submit_round_participation(protos::RoundParticipationRequest {
		cosigner_strategy: None,
		input_vtxos: vec![protos::InputVtxo { vtxo_id: input.serialize(), attestation: attestation.serialize() }],
		vtxo_requests: vec![(&output).into()], unblinded_mailbox_id: Some(mailbox.serialize()), scheduled_height: None,
	}).await.unwrap_err();
	assert_eq!(error.code(), tonic::Code::InvalidArgument);
	assert!(error.message().contains("cosigner"), "{error}");

	let db = Db::connect(&srv.config().postgres).await.unwrap();
	let preimage = [81; 32];
	let hash = UnlockHash::hash(&preimage);
	let row = StoredRoundOutput { vtxo_request: output, unblinded_mailbox_id: Some(mailbox) };
	let tip = (ctx.bitcoind().get_block_count().await as u32).into();
	db.write(async |t| t.try_store_round_participation(tip, preimage, &[input], [&row], None, None, &Default::default()).await).await.unwrap();
	hash
}

async fn run(threshold: u16, total: usize) {
	let executable = std::env::var_os("COSIGNERD_EXEC").expect("set COSIGNERD_EXEC to the refresh_v1 daemon").into();
	let ctx = TestContext::new(format!("barkd/refresh_cosigners_{}_of_{}", threshold, total)).await;
	let mut signers = Vec::new();
	for i in 0..total {
		let gated = threshold == 1 || (threshold == 2 && i == 1) || i + 1 == total;
		signers.push(Signer::create(&ctx, i, PathBuf::clone(&executable), gated).await);
	}
	let endpoints: Vec<_> = signers.iter().map(|s| s.endpoint.clone()).collect();
	let policy = RefreshCosignerPolicy::new(threshold, endpoints.iter().map(|e| e.identity.x_only_public_key().0).collect()).unwrap();
	let scheduled = if threshold == 2 {
		std::env::var("REFRESH_TEST_INTERVAL_SECS").ok().map(|s| Duration::from_secs(s.parse().unwrap()))
	} else { None };
	let srv = ctx.captaind("captain").funded(btc(3)).cfg(move |cfg| {
		// A small admitted refresh must work with default 1,024-nonce daemons
		// even when the configured maximum permits 65,536 leaves.
		cfg.nb_round_nonces = 8;
		cfg.expiry_payouts = threshold == 2;
		cfg.max_round_participation_outputs = 8;
		cfg.round_interval = scheduled.unwrap_or(Duration::from_secs(3600));
		cfg.round_submit_time = Duration::from_secs(2);
		// The wallet signing window can outlast the standalone signer's default 60-second lease.
		cfg.round_sign_time = Duration::from_secs(60);
		cfg.refresh_cosigners = Some(RefreshCosignerConfig { minimum: threshold, signers: endpoints, expiry_warning_blocks: None });
	}).create().await;
	let wallet = ctx.barkd("wallet", &srv).cfg(move |cfg| cfg.refresh_cosigners = Some(policy))
		.expose_mnemonic().boarded(sat(800_000)).create().await;
	let old = wallet.vtxos(None).await;
	assert_eq!(old.len(), 1);
	assert!(old[0].refresh_cosigners.is_none(), "a board has no direct refresh proof");
	let registration = wallet.refresh_delegated(vec![old[0].id.to_string()], None).await;
	let mut queued_conflict = None;
	let mut events = srv.get_public_rpc().await.subscribe_rounds(protos::Empty {}).await.unwrap().into_inner();
	let mut processes = Vec::new();
	for ready in 0..usize::from(threshold) {
		if ready > 0 { processes.push(signers[ready - 1].start().await); }
		srv.trigger_round().await;
		tokio::time::timeout(Duration::from_secs(20), async {
			loop {
				match events.message().await.unwrap().unwrap().event.unwrap() {
					Event::Failed(_) => break,
					Event::Attempt(_) => {},
					other => panic!("published with only {ready} eligible signers: {other:?}"),
				}
			}
		}).await.unwrap();
		assert_eq!(wallet.pending_rounds().await.len(), 1);
		if threshold == 2 && ready == 1 {
			queued_conflict = Some(Box::pin(queued_key_conflict(&ctx, &srv, signers[0].endpoint.identity)).await);
		}
		if queued_conflict.is_some() || (threshold == 3 && ready == 0) {
			// The test launcher assigns a fresh RPC port on restart.
			wallet.stop().await.unwrap();
			srv.stop().await.unwrap();
			srv.start().await.unwrap();
			let path = wallet.datadir().join("config.toml");
			let mut cfg: bark::Config = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
			cfg.server_address = srv.ark_url();
			std::fs::write(path, toml::to_string(&cfg).unwrap()).unwrap();
			wallet.start().await.unwrap();
			events = srv.get_public_rpc().await.subscribe_rounds(protos::Empty {}).await.unwrap().into_inner();
		}
	}
	let mut abandoned_keys = Vec::new();
	let last_required = &signers[usize::from(threshold) - 1];
	if let Some((gate, _)) = &last_required.gate {
		// Exactly the threshold is online. Stop a selected signer after it
		// reserved nonces but before it returns its batch of partial signatures.
		let mut proc = last_required.start().await;
		gate.armed.store(true, Ordering::Relaxed);
		srv.trigger_round().await;
		tokio::time::timeout(Duration::from_secs(20), gate.arrived.notified()).await.unwrap();
		proc.kill().await.unwrap();
		gate.release.notify_one();
		tokio::time::timeout(Duration::from_secs(30), async {
			loop {
				match events.message().await.unwrap().unwrap().event.unwrap() {
					Event::VtxoProposal(p) => {
						let tree = VtxoTreeSpec::deserialize(&p.vtxos_spec).unwrap();
						abandoned_keys = tree.global_cosign_pubkeys;
					},
					Event::Failed(_) => break,
					Event::Finished(_) => panic!("finished without the selected signer's partial"),
					_ => {},
				}
			}
		}).await.unwrap();
		assert_eq!(abandoned_keys.len(), 1 + usize::from(threshold));
		assert_eq!(wallet.pending_rounds().await.len(), 1);
	}
	let interactive = if threshold == 2 {
		let peer = ctx.barkd("interactive", &srv).boarded(sat(100_000)).create().await;
		let original = peer.vtxos(None).await.pop().unwrap().id;
		peer.refresh_vtxos(vec![original.to_string()]).await;
		Some((peer, original))
	} else { None };
	let signed_response = if threshold == 1 { signers[1].gate.as_ref() } else { None };
	let slow_peer = if threshold == 3 { signers.last().and_then(|s| s.gate.as_ref()) } else { None };
	if let Some((gate, _)) = signed_response {
		processes.push(signers[1].start().await);
		gate.hold_signed_response.store(true, Ordering::Relaxed);
	} else {
		// Bring one more signer online to reach the configured minimum.
		processes.push(signers[usize::from(threshold) - 1].start().await);
		if slow_peer.is_some() { processes.push(signers.last().unwrap().start().await); }
	}
	if let Some((gate, _)) = slow_peer { gate.hold_reservation.store(true, Ordering::Relaxed); }
	// Qualification can wait for the scheduled retry. Normal CI uses the
	// administrative trigger to exercise the same transition.
	if scheduled.is_none() { srv.trigger_round().await; }
	let wait = scheduled.map(|s| s + Duration::from_secs(60)).unwrap_or(Duration::from_secs(30));
	if let Some((gate, _)) = signed_response {
		// The daemon has delivered the complete batch to the relay. Kill it
		// before forwarding its response. The captain already has all it needs.
		tokio::time::timeout(Duration::from_secs(10), gate.arrived.notified()).await.unwrap();
		processes[0].kill().await.unwrap();
		gate.release.notify_one();
	}
	if let Some((gate, _)) = slow_peer {
		tokio::time::timeout(Duration::from_secs(5), gate.waiting_for_reservation.notified()).await.unwrap();
	}
	let mut saw_proposal = false;
	tokio::time::timeout(wait, async {
		loop {
			match events.message().await.unwrap().unwrap().event.unwrap() {
				Event::VtxoProposal(p) => {
					let tree = VtxoTreeSpec::deserialize(&p.vtxos_spec).unwrap();
					assert_eq!(tree.global_cosign_pubkeys.len(), 1 + usize::from(threshold));
					assert!(tree.global_cosign_pubkeys.iter().all(|key| !abandoned_keys.contains(key)));
					saw_proposal = true;
				},
				Event::Finished(_) => break,
				Event::Failed(_) => panic!("failed with available cosigners"),
				_ => {},
			}
		}
	}).await.unwrap();
	assert!(saw_proposal);
	if let Some((gate, _)) = slow_peer {
		// The round finished while the tenth signer was still held at session opening.
		gate.hold_reservation.store(false, Ordering::Relaxed);
		gate.release.notify_waiters();
	}
	for mut p in processes {
		if p.try_wait().unwrap().is_none() { p.kill().await.unwrap(); }
	}
	ctx.generate_blocks(ROUND_CONFIRMATIONS).await;
	if let Some((peer, original)) = interactive {
		peer.sync().await;
		let outputs = peer.vtxos(None).await;
		assert_eq!(outputs.len(), 1);
		assert_ne!(outputs[0].id, original);
	}
	wallet.sync().await;
	let refreshed = wallet.vtxos(None).await;
	assert_eq!(refreshed.len(), 1);
	assert_ne!(old[0].id, refreshed[0].id);
	let check = |v: &bark_json::primitives::WalletVtxoInfo| {
		let proof = v.refresh_cosigners.as_ref().unwrap();
		assert_eq!(proof.status, "threshold_met");
		assert_eq!(proof.safe, Some(true));
		assert_eq!(proof.trusted_count, threshold);
		assert_eq!(proof.verified_identities.len(), usize::from(threshold));
	};
	let id = refreshed[0].id;
	if threshold == 2 {
		let postgres = srv.config().postgres.clone();
		let db = server::database::Db::connect(&postgres).await.unwrap();
		let stale = queued_conflict.unwrap();
		let valid = registration.unlock_hash.unwrap();
		db.write(async |tx| {
			assert!(tx.get_round_participation_by_unlock_hash(stale).await?.is_none());
			assert!(!tx.remove_pending_round_participation(valid).await?);
			assert!(tx.get_round_participation_by_unlock_hash(valid).await?.unwrap().round_id.is_some());
			Ok(())
		}).await.unwrap();
		let owners = db.read(async |tx| tx.vtxo_owner_mailboxes(&[old[0].id, id]).await).await.unwrap();
		assert_eq!(owners[&id], owners[&old[0].id], "delegated refresh changed the expiry-payout owner");
	}
	wait_for_verdict(&wallet, id, "threshold_met").await;
	check(&wallet.get_vtxo(&id.to_string()).await);
	wallet.stop().await.unwrap();
	wallet.start().await.unwrap();
	check(&wallet.get_vtxo(&refreshed[0].id.to_string()).await);
	if threshold == 2 {
		let keys = signers[..2].iter().map(|s| s.endpoint.identity.x_only_public_key().0).collect::<Vec<_>>();
		let saved = wallet.get_vtxo(&id.to_string()).await.refresh_cosigners.unwrap();
		let expected: BTreeSet<_> = keys.iter().map(|k| k.to_string()).collect();
		assert_eq!(saved.verified_identities.into_iter().collect::<BTreeSet<_>>(), expected);

		// Recover into a separate SDK database and fetch the same funded receipt.
		let seed = wallet.mnemonic().await.parse().unwrap();
		wallet.stop().await.unwrap();
		let sdk = Box::pin(ctx.bark_sdk("receipt", &srv).mnemonic(seed).cfg(move |c| {
			c.refresh_cosigners = Some(RefreshCosignerPolicy::new(2, keys).unwrap());
			c.daemon.manual_sync = true;
		}).create()).await;
		tokio::time::timeout(Duration::from_secs(30), async {
			loop {
				Box::pin(sdk.sync()).await;
				sdk.sync_refresh_cosigner_proofs().await.unwrap();
				if let Some(v) = sdk.refresh_cosigner_verdicts(&[id]).await.unwrap().get(&id)
					&& v.safe() == Some(true)
				{
					assert_eq!(v.trusted_count, 2);
					assert_eq!(v.verified_identities.iter().map(ToString::to_string).collect::<BTreeSet<_>>(), expected);
					break;
				}
				tokio::time::sleep(Duration::from_millis(100)).await;
			}
		}).await.expect("SDK did not recover the funded receipt");
	}
	if threshold == 3 {
		// The legacy status RPC is public in this fixture. Proof-only reads still
		// require the mailbox associated with this exact delegated output.
		let unlock = registration.unlock_hash.unwrap();
		let foreign = ark::bitcoin::secp256k1::Keypair::new(&ark::SECP, &mut ark::bitcoin::secp256k1::rand::thread_rng());
		let attestation = ark::attestations::RoundParticipationStatusAttestation::new(unlock, &foreign);
		let mut public = srv.get_public_rpc().await;
		for signature in [Vec::new(), attestation.serialize()] {
			let response = public.round_participation_status(protos::RoundParticipationStatusRequest {
				unlock_hash: unlock.serialize(), attestation: signature, refresh_proof_vtxo_id: Some(id.serialize()),
			}).await.unwrap().into_inner();
			assert!(response.refresh_proof_v1.is_none());
			assert!(response.output_vtxos.is_empty());
			assert!(response.unlock_preimage.is_none());
		}
		let verified = wallet.get_vtxo(&id.to_string()).await.refresh_cosigners.unwrap().verified_identities;
		let mut trusted: Vec<_> = verified[..2].iter().map(|s| s.parse().unwrap()).collect();
		trusted.push(signers.iter().map(|s| s.endpoint.identity.x_only_public_key().0)
			.find(|k| !verified.contains(&k.to_string())).unwrap());
		let strict = RefreshCosignerPolicy::new(3, trusted).unwrap();
		let seed = wallet.mnemonic().await;
		wallet.stop().await.unwrap();
		let restored = ctx.barkd("restored", &srv).mnemonic(seed.clone())
			.cfg(move |config| config.refresh_cosigners = Some(strict)).create().await;
		restored.onchain_sync().await;
		let verdict = wait_for_verdict(&restored, id, "threshold_unmet").await;
		assert_eq!(verdict.verified_identities, verified);
		assert_eq!((verdict.trusted_count, verdict.required_count), (2, 3));
		restored.stop().await.unwrap();
		let unconfigured = ctx.barkd("restored_default", &srv).mnemonic(seed).create().await;
		unconfigured.onchain_sync().await;
		wait_for_verdict(&unconfigured, id, "policy_off").await;
	}

}

#[tokio::test]
#[ignore = "requires COSIGNERD_EXEC with the refresh_v1 protocol"]
async fn offline_pool_defers_then_finishes_with_one_of_two() { run(1, 2).await; }

#[tokio::test]
#[ignore = "requires COSIGNERD_EXEC with the refresh_v1 protocol"]
async fn offline_pool_defers_then_finishes_with_three_of_ten() { run(3, 10).await; }

#[tokio::test]
#[ignore = "requires refresh_v1 cosignerd and regtest daemons"]
async fn two_of_three_preserves_expiry_payout_owner() { run(2, 3).await; }

/// Hold only the leaf proof. All settlement and mailbox RPCs still reach the captain.
#[derive(Clone, Default)]
struct ProofGate {
	arrived: Arc<Notify>,
	release: Arc<Notify>,
}

#[async_trait::async_trait]
impl ark_testing::daemon::captaind::proxy::ArkRpcProxy for ProofGate {
	async fn round_participation_status(
		&self, upstream: &mut ark_testing::daemon::captaind::ArkClient, req: protos::RoundParticipationStatusRequest,
	) -> Result<protos::RoundParticipationStatusResponse, tonic::Status> {
		if req.refresh_proof_vtxo_id.is_some() {
			self.arrived.notify_one();
			self.release.notified().await;
		}
		Ok(upstream.round_participation_status(req).await?.into_inner())
	}
}

#[tokio::test]
#[ignore = "requires COSIGNERD_EXEC with the refresh_v1 protocol"]
async fn recovers_without_an_operator_trigger() {
	let ctx = TestContext::new("barkd/refresh_automatic_retry").await;
	let signer = Signer::create(&ctx, 0, std::env::var_os("COSIGNERD_EXEC").unwrap().into(), false).await;
	let endpoint = signer.endpoint.clone();
	let policy = RefreshCosignerPolicy::new(1, vec![endpoint.identity.x_only_public_key().0]).unwrap();
	let srv = ctx.captaind("captain").funded(btc(3)).cfg(move |cfg| {
		cfg.round_interval = Duration::from_secs(4);
		cfg.round_submit_time = Duration::from_secs(1);
		cfg.round_sign_time = Duration::from_secs(4);
		cfg.refresh_cosigners = Some(RefreshCosignerConfig {
			minimum: 1, signers: vec![endpoint], expiry_warning_blocks: None,
		});
	}).create().await;
	let gate = ProofGate::default();
	let proxy = srv.start_proxy_no_mailbox(gate.clone()).await;
	let address = proxy.address.clone();
	let wallet = ctx.barkd("wallet", &srv).cfg(move |cfg| {
		cfg.server_address = address;
		cfg.refresh_cosigners = Some(policy);
	})
		.boarded(sat(800_000)).create().await;
	let old = wallet.vtxos(None).await.pop().unwrap().id;
	let registration = wallet.refresh_delegated(vec![old.to_string()], None).await;
	tokio::time::timeout(Duration::from_secs(20), async {
		loop {
			let pending = wallet.pending_rounds().await;
			if pending.iter().any(|r| r.id == registration.id && r.cosigner_retry_at.is_some()) { break; }
			tokio::time::sleep(Duration::from_millis(150)).await;
		}
	}).await.expect("captain did not report a quorum retry");
	// Subscribe before making the signer available. The regular scheduler
	// must issue the original registration without an administrative trigger.
	let mut events = srv.get_public_rpc().await.subscribe_rounds(protos::Empty {}).await.unwrap().into_inner();
	let _process = signer.start().await;
	let funding = tokio::time::timeout(Duration::from_secs(20), async {
		loop {
			if let Some(Event::Finished(f)) = events.message().await.unwrap().unwrap().event {
				break ark::bitcoin::consensus::deserialize::<ark::bitcoin::Transaction>(&f.signed_round_tx).unwrap();
			}
		}
	}).await.expect("automatic quorum recovery timed out");
	ctx.bitcoind().await_transaction(funding.compute_txid()).await;
	ctx.generate_blocks(ROUND_CONFIRMATIONS).await;
	tokio::time::timeout(Duration::from_secs(3), wallet.sync()).await
		.expect("wallet sync waited for the held proof");
	tokio::time::timeout(Duration::from_secs(3), gate.arrived.notified()).await
		.expect("wallet did not request the proof");
	let v = wallet.vtxos(None).await;
	assert_eq!(v.len(), 1);
	assert_ne!(v[0].id, old);
	assert_eq!(v[0].refresh_cosigners.as_ref().unwrap().status, "awaiting_proof");
	gate.release.notify_one();
	wait_for_verdict(&wallet, v[0].id, "threshold_met").await;
}
