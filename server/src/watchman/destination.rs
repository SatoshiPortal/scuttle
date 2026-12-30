use std::collections::HashMap;

use anyhow::Context;
use bdk_wallet::miniscript::descriptor::Wildcard;
use bdk_wallet::miniscript::{Descriptor, DescriptorPublicKey, ForEachKey};
use bitcoin::{Address, NetworkKind, ScriptBuf, TxOut};
use parking_lot::Mutex;

use ark::VtxoId;

use crate::config::watchmand::Config;
use crate::database::Tx;
use crate::SECP;

/// Where the operator receives proceeds when watchmand claims a VTXO.
pub enum SweepDestination {
	Fixed(ScriptBuf),
	/// A descriptor, and the index that each sweep in progress pays to, by
	/// one of the VTXOs that the sweep spends.
	///
	/// A transaction pays to the index of a VTXO only if it spends that
	/// VTXO. All transactions that pay to one index then spend the same
	/// VTXO, so at most one of them confirms and a replacement can keep the
	/// address of the sweep that it replaces. The map is not stored: after
	/// a restart, a replacement takes the next address.
	Ranged(Descriptor<DescriptorPublicKey>, Mutex<HashMap<VtxoId, u32>>),
}

impl From<Address> for SweepDestination {
	fn from(address: Address) -> Self { Self::Fixed(address.script_pubkey()) }
}

impl SweepDestination {
	pub(super) fn from_config(cfg: &Config) -> anyhow::Result<Self> {
		match (&cfg.sweep_address, &cfg.sweep_descriptor) {
			(Some(addr), None) => Ok(Self::Fixed(addr.clone().require_network(cfg.network)
				.context("sweep_address network mismatch")?.script_pubkey())),
			(None, Some(desc)) => {
				// A parse error may contain part of a key. Keep the raw input out of logs.
				let desc = desc.leak_ref().parse::<Descriptor<DescriptorPublicKey>>()
					.map_err(|_| anyhow!("invalid public sweep_descriptor"))?;
				ensure!(desc.has_wildcard() && !desc.is_multipath(),
					"sweep_descriptor must describe one ranged receive branch");
				ensure!(desc.for_each_key(|key| match key {
					DescriptorPublicKey::XPub(key) => key.xkey.network == NetworkKind::from(cfg.network),
					DescriptorPublicKey::Single(_) => true,
					DescriptorPublicKey::MultiXPub(_) => false,
				}), "sweep_descriptor network mismatch");
				// Miniscript assumes definite keys can be derived. Check hardened
				// suffixes and BIP32's maximum depth before asking it to derive.
				ensure!(desc.for_each_key(|key| match key {
					DescriptorPublicKey::XPub(key) => key.wildcard != Wildcard::Hardened
						&& key.derivation_path.into_iter().all(|step| step.is_normal())
						&& usize::from(key.xkey.depth) + key.derivation_path.len()
							+ usize::from(key.wildcard != Wildcard::None) <= usize::from(u8::MAX),
					_ => true,
				}), "sweep_descriptor path must be publicly derivable within BIP32's depth limit");
				desc.sanity_check().context("invalid sweep_descriptor policy")?;
				desc.derived_descriptor(&SECP, 0).context("sweep_descriptor must be publicly derivable")?
					.address(cfg.network).context("sweep_descriptor must generate addresses")?;
				Ok(Self::Ranged(desc, Mutex::default()))
			}
			_ => bail!("configure exactly one of sweep_address or sweep_descriptor"),
		}
	}

	/// A fixed destination never touches the cursor. For a descriptor, a
	/// transaction that spends a VTXO of a sweep in progress pays to the
	/// address of that sweep. Any other transaction takes the next address,
	/// and skips any address that is already owed an owner in this payout to
	/// avoid address reuse across roles.
	/// Returns `(skipped_to, selected_index, script)` without writing to the database.
	pub(super) async fn script(
		&self, tx: &Tx<'_>, owners: &[TxOut], inputs: &[VtxoId],
	) -> anyhow::Result<(Option<u32>, Option<u32>, ScriptBuf)> {
		match self {
			Self::Fixed(script) => Ok((None, None, script.clone())),
			Self::Ranged(desc, _) => {
				if let Some((index, script)) = self.script_in_progress(owners, inputs)? {
					return Ok((None, Some(index), script));
				}
				let next = tx.next_sweep_index().await?;
				for index in next..(1 << 31) {
					let script = desc.derived_descriptor(&SECP, index)?.script_pubkey();
					if !owners.iter().any(|o| o.script_pubkey == script) {
						let skipped = (index > next).then(|| index - 1);
						return Ok((skipped, Some(index), script));
					}
				}
				bail!("sweep_descriptor has exhausted its unhardened derivation range")
			}
		}
	}

	/// The address of the sweep in progress that spends one of `inputs`.
	fn script_in_progress(
		&self, owners: &[TxOut], inputs: &[VtxoId],
	) -> anyhow::Result<Option<(u32, ScriptBuf)>> {
		let Self::Ranged(desc, in_progress) = self else { return Ok(None); };
		let index = {
			let in_progress = in_progress.lock();
			inputs.iter().find_map(|id| in_progress.get(id).copied())
		};
		let Some(index) = index else { return Ok(None); };
		let script = desc.derived_descriptor(&SECP, index)?.script_pubkey();
		Ok((!owners.iter().any(|o| o.script_pubkey == script)).then_some((index, script)))
	}

	/// Remember that a sweep of `inputs` pays to `index`. Call this only
	/// after the cursor moved past `index`. A sweep that spends a VTXO of a
	/// sweep in progress adds nothing, so that no index belongs to two VTXOs.
	pub(super) fn remember(&self, inputs: &[VtxoId], index: u32) {
		let Self::Ranged(_, in_progress) = self else { return; };
		let mut in_progress = in_progress.lock();
		if inputs.iter().any(|id| in_progress.contains_key(id)) {
			return;
		}
		if let Some(first) = inputs.first() {
			in_progress.insert(*first, index);
		}
	}

	/// Forget the sweeps of the VTXOs that `in_frontier` rejects.
	pub(super) fn retain_in_progress(&self, in_frontier: impl Fn(&VtxoId) -> bool) {
		if let Self::Ranged(_, in_progress) = self {
			in_progress.lock().retain(|id, _| in_frontier(id));
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use bitcoin::bip32::{Xpriv, Xpub};
	use bitcoin::hashes::Hash;
	use bitcoin::{Amount, Network, OutPoint, Txid};

	#[test]
	fn sweep_destination_config() {
		let mut cfg = Config::load(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("watchmand.default.toml")).unwrap();
		cfg.network = Network::Bitcoin;
		let private = Xpriv::new_master(cfg.network, &[42; 32]).unwrap();
		let xpub = Xpub::from_priv(&SECP, &private);
		let address = Address::p2tr(&SECP, xpub.public_key.x_only_public_key().0, None, cfg.network);
		cfg.sweep_address = None;
		cfg.sweep_descriptor = None;
		assert!(SweepDestination::from_config(&cfg).is_err());
		cfg.sweep_address = Some(address.to_string().parse().unwrap());
		assert!(matches!(SweepDestination::from_config(&cfg), Ok(SweepDestination::Fixed(_))));
		cfg.sweep_descriptor = Some(format!("wpkh({xpub}/0/*)").into());
		assert!(SweepDestination::from_config(&cfg).is_err());
		cfg.sweep_address = None;
		assert!(matches!(SweepDestination::from_config(&cfg), Ok(SweepDestination::Ranged(..))));
		cfg.network = Network::Signet;
		assert!(SweepDestination::from_config(&cfg).is_err());
		cfg.network = Network::Bitcoin;
		let mut deepest = xpub;
		deepest.depth = u8::MAX;
		for desc in [
			format!("tr({deepest}/*)"),
			format!("wpkh({xpub}/0/0)"), format!("tr({xpub}/<0;1>/*)"),
			format!("tr({xpub}/0/*h)"), format!("tr({xpub}/0h/*)"),
			format!("wpkh({private}/0/*)"), format!("tr({xpub}/0/*)#badcheck"),
			format!("pk({xpub}/0/*)"),
		] {
			cfg.sweep_descriptor = Some(desc.into());
			assert!(SweepDestination::from_config(&cfg).is_err());
		}
	}

	#[test]
	fn replacement_keeps_the_address_of_its_sweep() {
		let private = Xpriv::new_master(Network::Bitcoin, &[42; 32]).unwrap();
		let xpub = Xpub::from_priv(&SECP, &private);
		let desc = format!("wpkh({xpub}/0/*)").parse::<Descriptor<DescriptorPublicKey>>().unwrap();
		let script = |index| desc.derived_descriptor(&SECP, index).unwrap().script_pubkey();
		let destination = SweepDestination::Ranged(desc.clone(), Mutex::default());
		let vtxo = |n| VtxoId::from(OutPoint::new(Txid::from_byte_array([n; 32]), 0));
		let (a, b, c) = (vtxo(1), vtxo(2), vtxo(3));
		let in_progress = |inputs: &[VtxoId]| destination.script_in_progress(&[], inputs).unwrap();

		assert_eq!(in_progress(&[a, b]), None);
		destination.remember(&[a, b], 5);
		// Every sweep to index 5 must spend the same VTXO, the first one.
		assert_eq!(in_progress(&[a]), Some((5, script(5))));
		assert_eq!(in_progress(&[c, a]), Some((5, script(5))));
		assert_eq!(in_progress(&[b]), None);

		// A sweep that keeps an address adds no second VTXO to its index.
		destination.remember(&[b, a], 5);
		assert_eq!(in_progress(&[b]), None);
		destination.remember(&[b], 6);
		assert_eq!(in_progress(&[b, a]), Some((6, script(6))));

		// An address that this payout owes to an owner is not used.
		let owner = TxOut { value: Amount::ZERO, script_pubkey: script(5) };
		assert_eq!(destination.script_in_progress(&[owner], &[a]).unwrap(), None);

		destination.retain_in_progress(|id| *id != a);
		assert_eq!(in_progress(&[a]), None);
		assert_eq!(in_progress(&[b]), Some((6, script(6))));

		let fixed = SweepDestination::Fixed(script(0));
		fixed.remember(&[a], 5);
		assert_eq!(fixed.script_in_progress(&[], &[a]).unwrap(), None);
	}
}
