//! Encode the Bark internal tree as the batch the external signers commit to.

use anyhow::{ensure, Result};
use ark::bitcoin::hashes::Hash;
use ark::musig::{self, AggregatedNonce};
use ark::tree::{Tree, signed::UnsignedVtxoTree};
use scuttle_snot_protocol::crypto::Hex32;
use scuttle_snot_protocol::sighash::{CosignRequest, SigSpec, SighashType, Tweak};

pub fn signing_request(
	tree: &UnsignedVtxoTree, nonces: &[AggregatedNonce],
) -> Result<CosignRequest> {
	ensure!(nonces.len() == tree.nb_internal_nodes(), "expected one aggregate nonce per internal node");
	let shape = Tree::new(tree.nb_leaves());
	let mut transactions = Vec::with_capacity(nonces.len());
	let mut sigs = Vec::with_capacity(nonces.len());
	for (node, agg_nonce) in shape.iter_internal().zip(nonces) {
		let tx = &tree.txs[node.idx()];
		let prevout = match shape.parent_idx_of_with_sibling_idx(node.idx()) {
			Some((parent, vout)) => tree.txs[parent].output[vout].clone(),
			None => tree.spec.funding_tx_txout(),
		};
		let mut pubkeys: Vec<_> = node.leaves().filter_map(|i| tree.spec.vtxos[i].cosign_pubkey)
			.chain(tree.spec.global_cosign_pubkeys.iter().copied()).map(musig::pubkey_to).collect();
		pubkeys.sort_by_key(|pk| pk.serialize());
		let taproot = tree.spec.internal_taproot(tree.cosign_agg_pks[node.idx()].x_only_public_key().0);
		let merkle_root = taproot.merkle_root().map(|h| Hex32(h.to_byte_array()));
		sigs.push(SigSpec {
			tx_index: transactions.len(), input_index: 0, prevouts: vec![prevout],
			sighash_type: SighashType::Default, tweak: Tweak::Bip341 { merkle_root },
			pubkeys, agg_nonce: *agg_nonce,
		});
		transactions.push(tx.clone());
	}
	Ok(CosignRequest { transactions, sigs })
}

#[cfg(test)]
mod tests {
	use ark::bitcoin::{Amount, OutPoint};
	use ark::bitcoin::hashes::{sha256, Hash};
	use ark::bitcoin::secp256k1::Keypair;
	use ark::musig::{self, PublicNonce};
	use ark::tree::signed::{VtxoLeafSpec, VtxoTreeSpec};
	use ark::{VtxoPolicy, VtxoRequest};
	use ark::SECP;

	use super::signing_request;

	fn key(seed: u8) -> Keypair {
		Keypair::from_seckey_slice(&SECP, &[seed; 32]).unwrap()
	}

	#[test]
	fn signing_batch_vector() {
		let leaves = (1..=10u8).map(|i| VtxoLeafSpec {
			vtxo: VtxoRequest {
				policy: VtxoPolicy::new_pubkey(key(i).public_key()),
				amount: Amount::from_sat(u64::from(i) * 10_000),
			},
			cosign_pubkey: (i == 1).then(|| key(11).public_key()),
			unlock_hash: sha256::Hash::hash(&[i]),
		}).collect();
		let keys = (21..=24).map(|i| key(i).public_key()).collect();
		let spec = VtxoTreeSpec::new(leaves, key(20).public_key(), 500u32.into(), 144u16.into(), keys).unwrap();
		let anchor = OutPoint::new(ark::bitcoin::Txid::from_byte_array([17; 32]), 2);
		let tree = spec.into_unsigned_tree(anchor);
		// Fixed public points are sufficient to test the wire encoder and sighash.
		let nonces = (0..3u8).map(|i| {
			let mut bytes = [0; 66];
			bytes[..33].copy_from_slice(&key(100 + i).public_key().serialize());
			bytes[33..].copy_from_slice(&key(110 + i).public_key().serialize());
			musig::nonce_agg(&[&PublicNonce::from_byte_array(&bytes).unwrap()])
		}).collect::<Vec<_>>();
		let request = signing_request(&tree, &nonces).unwrap();
		let signables = scuttle_snot_protocol::sighash::compute(&request).unwrap();
		assert_eq!(signables.len(), tree.internal_sighashes.len());
		for (signable, bark_hash) in signables.iter().zip(&tree.internal_sighashes) {
			assert_eq!(signable.sighash.0, bark_hash.to_byte_array());
		}
		let wire_hash = sha256::Hash::hash(&serde_json::to_vec(&request).unwrap());
		assert_eq!(wire_hash.to_string(), "80230bae47d720d84e803133efca55356c67d04bca19b29d121e6ac04b452906");
		assert_eq!(tree.internal_sighashes.iter().map(ToString::to_string).collect::<Vec<_>>(), [
			"2baa1d5836df0c77cc5ebe127441a19f2cdc4f4a786d82e8c4288619f160e290",
			"71678d83874e0b7b984598dbaa1979fc9ac2a69a00b54deed577dfeef9b6e437",
			"8944c0cfc582a005d923df126ab99012a727c1a31ee4fdb35d252ca24dae7ba6",
		]);
	}
}
