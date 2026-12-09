//! Process-loss tests. Build CAPTAIND_EXEC with the round-crash-test feature.
use std::{path::PathBuf, time::Duration};
use ark::bitcoin::{consensus, Transaction};
use ark::rounds::RoundId;
use ark::vtxo::refresh::RefreshCosignerPolicy;
use ark_testing::{btc, sat, TestContext};
use bitcoind_async_client::traits::Reader;
use ark_testing::barkd_helpers::wait_for_rounds_complete;
use server::config::RefreshCosignerConfig;
use server::database::Db;
use server_rpc::protos::{self, round_event::Event};
use super::refresh_cosigners::{Signer, wait_for_verdict};

#[tokio::test]
#[ignore = "requires a crash-test captaind and the refresh_v1 cosignerd"]
async fn signed_funding_survives_process_loss() {
	let ctx = TestContext::new("barkd/refresh_crash_recovery").await;
	let executable = PathBuf::from(std::env::var_os("COSIGNERD_EXEC").unwrap());
	let signer = Signer::create(&ctx, 0, executable, false).await;
	let endpoint = signer.endpoint.clone();
	let policy = RefreshCosignerPolicy::new(1, vec![endpoint.identity.x_only_public_key().0]).unwrap();
	let _signer_process = signer.start().await;
	let srv = ctx.captaind("captain").funded(btc(3)).cfg(move |cfg| {
		cfg.round_interval = Duration::from_secs(3600);
		cfg.round_submit_time = Duration::from_secs(2);
		cfg.round_sign_time = Duration::from_secs(8);
		cfg.refresh_cosigners = Some(RefreshCosignerConfig {
			minimum: 1, signers: vec![endpoint], expiry_warning_blocks: None,
		});
	}).create().await;
	let wallet = ctx.barkd("wallet", &srv).cfg(move |cfg| cfg.refresh_cosigners = Some(policy))
		.boarded(sat(1_000_000)).create().await;
	let db = Db::connect(&srv.config().postgres).await.unwrap();
	let marker = srv.config().data_dir.join(".test-round-crash");
	let config_path = wallet.datadir().join("config.toml");
	for (stage, committed) in [
		("before_funding_signature", false), ("after_funding_signature", false),
		("after_database_commit", true), ("after_broadcast", true),
	] {
		let before = db.read(async |t| {
			Ok(t.query_one("SELECT COUNT(*) FROM round", &[]).await?.get::<_, i64>(0))
		}).await.unwrap();
		let old = wallet.vtxos(None).await;
		assert_eq!(old.len(), 1);
		let registration = wallet.refresh_delegated(vec![old[0].id.to_string()], None).await;
		let unlock = registration.unlock_hash.unwrap();
		wallet.stop().await.unwrap();
		let mut events = srv.get_public_rpc().await.subscribe_rounds(protos::Empty {}).await.unwrap().into_inner();
		std::fs::write(&marker, stage).unwrap();
		srv.trigger_round().await;
		let proposed = tokio::time::timeout(Duration::from_secs(20), async {
			loop {
				if let Some(Event::VtxoProposal(p)) = events.message().await.unwrap().unwrap().event {
					break consensus::deserialize::<Transaction>(&p.unsigned_round_tx).unwrap().compute_txid();
				}
			}
		}).await.unwrap();
		let exit = tokio::time::timeout(Duration::from_secs(20), srv.wait_for_exit()).await
			.expect("captaind must have round-crash-test enabled").unwrap();
		assert_eq!(exit.code(), Some(86));
		let (record, pending_wallet) = db.read(async |t| {
			Ok((t.get_round_participation_by_unlock_hash(unlock).await?.unwrap().round_id,
				t.pending_funding_wallet_updates().await?))
		}).await.unwrap();
		assert_eq!(record, committed.then(|| RoundId::new(proposed)), "{stage}");
		assert_eq!(pending_wallet.len(), usize::from(stage == "after_database_commit"), "{stage}");
		let chain_has_proposal = srv.bitcoind().async_client().get_raw_transaction_verbosity_zero(&proposed).await.is_ok();
		assert_eq!(chain_has_proposal, stage == "after_broadcast", "{stage}");
		srv.start().await.unwrap();
		assert!(db.read(async |t| t.pending_funding_wallet_updates().await).await.unwrap().is_empty());
		// The test launcher assigns a fresh RPC port on each captain restart.
		let mut cfg: bark::Config = toml::from_str(&std::fs::read_to_string(&config_path).unwrap()).unwrap();
		cfg.server_address = srv.ark_url();
		std::fs::write(&config_path, toml::to_string(&cfg).unwrap()).unwrap();
		wallet.start().await.unwrap();
		if !committed { srv.trigger_round().await; }
		// Wake the nursery even when the captain committed before broadcasting.
		ctx.generate_blocks(1).await;
		let final_id = tokio::time::timeout(Duration::from_secs(45), async {
			loop {
				let id = db.read(async |t| Ok(t.get_round_participation_by_unlock_hash(unlock)
					.await?.unwrap().round_id)).await.unwrap();
				if let Some(id) = id {
					if ctx.bitcoind().async_client().get_raw_transaction_verbosity_zero(&id.as_round_txid()).await.is_ok() {
						break id;
					}
				}
				tokio::time::sleep(Duration::from_millis(100)).await;
			}
		}).await.unwrap();
		assert_eq!(final_id == RoundId::new(proposed), committed, "{stage}");
		wait_for_rounds_complete(&ctx, &wallet).await;
		wallet.sync().await;
		let new = wallet.vtxos(None).await;
		assert_eq!(new.len(), 1);
		assert_ne!(old[0].id, new[0].id);
		wait_for_verdict(&wallet, new[0].id, "threshold_met").await;
		let count = db.read(async |t| Ok(t.query_one("SELECT COUNT(*) FROM round", &[])
			.await?.get::<_, i64>(0))).await.unwrap();
		assert_eq!(count, before + 1, "one funded refresh at {stage}");
		if !committed {
			assert!(ctx.bitcoind().async_client().get_raw_transaction_verbosity_zero(&proposed).await.is_err());
		}
	}
}
