//! The store registration that the owner's wallet signs.
//!
//! The wallet signs [Registration::message] with bark's message signing,
//! using the key of the Ark address that receives the payments. Any wallet
//! with that signing call can register a store: no wallet code is specific
//! to the point of sale.

use std::str::FromStr;

use bitcoin::secp256k1::{PublicKey, schnorr};
use serde::{Deserialize, Serialize};

use crate::brand::BrandKey;


/// The first line of the message. It changes when the format changes.
pub const REGISTRATION_HEADER: &str = "posd registration v1";

/// The fields of a store registration. The owner signs [Registration::message]
/// of them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Registration {
	#[schema(example = "Corner Café")]
	pub name: String,
	/// The Ark address that receives the payments. Its key owns the store.
	#[schema(example = "ark1…")]
	pub ark_address: String,
	/// The public descriptor of the on-chain account the host app keeps.
	#[schema(example = "tr([fingerprint/86'/0'/1']xpub…/0/*)")]
	pub onchain_descriptor: String,
	/// A currency posd's price source quotes, such as `USD` or `CRC`.
	#[schema(example = "CRC")]
	pub currency: String,
	/// The key of the store's brand in posd's config: its terminals' look
	/// and the domain of its Lightning address and pairing links.
	pub brand: BrandKey,
	/// The name of the store's Lightning address on the brand's domain, if
	/// it wants one. Empty or absent for none.
	#[serde(default)]
	#[schema(example = "cornercafe", pattern = "^[a-z0-9._-]{0,64}$")]
	pub lightning_address_name: String,
	/// Seconds since the UNIX epoch, within 10 minutes of posd's clock.
	#[schema(example = 1795190400)]
	pub timestamp: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegistrationError {
	#[error("field {0} is empty")]
	Empty(&'static str),
	#[error("field {0} contains a line break")]
	LineBreak(&'static str),
	#[error("not a valid Ark address")]
	BadAddress,
	#[error("the Ark address is for another Bitcoin network")]
	NetworkMismatch,
	#[error("the Ark address is for another Ark server")]
	ServerMismatch,
	#[error("the Ark address must be a standard pubkey address")]
	UnsupportedPolicy,
	#[error("the Ark address has no server mailbox delivery")]
	MissingMailbox,
	#[error("the signature is not valid for the Ark address")]
	BadSignature,
}

impl Registration {
	/// The text the owner signs: the header, then one `field:value` line
	/// per field, joined by `\n`, with no trailing newline.
	pub fn message(&self) -> String {
		format!(
			"{}\nname:{}\nark_address:{}\nonchain_descriptor:{}\ncurrency:{}\nbrand:{}\n\
			lightning_address_name:{}\ntimestamp:{}",
			REGISTRATION_HEADER, self.name, self.ark_address, self.onchain_descriptor,
			self.currency, self.brand, self.lightning_address_name, self.timestamp,
		)
	}

	/// Checks the fields, that the address is a pubkey address with server
	/// mailbox delivery for `network` and `server_pubkey`, and the signature.
	/// The service checks the timestamp, the descriptor and the currency itself.
	pub fn verify(
		&self,
		signature: &schnorr::Signature,
		server_pubkey: PublicKey,
		network: bitcoin::Network,
	) -> Result<ark::Address, RegistrationError> {
		let fields = [
			("name", &self.name),
			("ark_address", &self.ark_address),
			("onchain_descriptor", &self.onchain_descriptor),
			("currency", &self.currency),
		];
		for (field, value) in fields {
			if value.is_empty() {
				return Err(RegistrationError::Empty(field));
			}
		}
		// A line break would let one field pose as another.
		for (field, value) in fields.into_iter().chain([("lightning_address_name", &self.lightning_address_name)]) {
			if value.contains(['\n', '\r']) {
				return Err(RegistrationError::LineBreak(field));
			}
		}
		let address = ark::Address::from_str(&self.ark_address)
			.map_err(|_| RegistrationError::BadAddress)?;
		if address.is_testnet() != (network != bitcoin::Network::Bitcoin) {
			return Err(RegistrationError::NetworkMismatch);
		}
		if !address.is_for_server(server_pubkey) {
			return Err(RegistrationError::ServerMismatch);
		}
		if !matches!(address.policy(), ark::VtxoPolicy::Pubkey(_)) {
			return Err(RegistrationError::UnsupportedPolicy);
		}
		if !matches!(address.delivery(), [ark::address::VtxoDelivery::ServerMailbox { .. }]) {
			return Err(RegistrationError::MissingMailbox);
		}
		if !ark::message::verify_for_address(&address, self.message().as_bytes(), signature) {
			return Err(RegistrationError::BadSignature);
		}
		Ok(address)
	}
}

#[cfg(test)]
mod test {
	use super::*;

	use bitcoin::secp256k1::{Secp256k1, SecretKey};

	fn registration() -> Registration {
		Registration {
			name: "Corner Café".into(),
			ark_address: "tark1placeholder".into(),
			onchain_descriptor: "tr(xpub/0/*)".into(),
			currency: "CRC".into(),
			brand: "example".parse().unwrap(),
			lightning_address_name: "cornercafe".into(),
			timestamp: 1795190400,
		}
	}

	#[test]
	fn message_format() {
		assert_eq!(registration().message(),
			"posd registration v1\nname:Corner Café\nark_address:tark1placeholder\n\
			onchain_descriptor:tr(xpub/0/*)\ncurrency:CRC\nbrand:example\n\
			lightning_address_name:cornercafe\ntimestamp:1795190400",
		);
		let none = Registration { lightning_address_name: String::new(), ..registration() };
		assert!(none.message().contains("\nlightning_address_name:\ntimestamp:"));
	}

	#[test]
	fn refuses_bad_fields() {
		let secp = Secp256k1::new();
		let server = SecretKey::from_slice(&[3u8; 32]).unwrap().public_key(&secp);
		let sig = schnorr::Signature::from_slice(&[1u8; 64]).unwrap();
		let mut reg = registration();
		reg.name = "a\ncurrency:x".into();
		assert_eq!(reg.verify(&sig, server, bitcoin::Network::Regtest), Err(RegistrationError::LineBreak("name")));
		let mut reg = registration();
		reg.currency = String::new();
		assert_eq!(reg.verify(&sig, server, bitcoin::Network::Regtest), Err(RegistrationError::Empty("currency")));
		assert_eq!(registration().verify(&sig, server, bitcoin::Network::Regtest), Err(RegistrationError::BadAddress));

		let user_kp = bitcoin::secp256k1::Keypair::from_seckey_slice(&secp, &[5u8; 32]).unwrap();
		let mailbox_pk = SecretKey::from_slice(&[6u8; 32]).unwrap().public_key(&secp);
		let server_mailbox = SecretKey::from_slice(&[7u8; 32]).unwrap().public_key(&secp);
		let blinded = ark::mailbox::MailboxIdentifier::from_pubkey(mailbox_pk)
			.to_blinded(server_mailbox, &user_kp).unwrap();
		let delivery = vec![ark::address::VtxoDelivery::ServerMailbox { blinded_id: blinded }];

		// Wrong network (mainnet address submitted to regtest).
		let mainnet_addr = ark::Address::new(
			false, server, ark::VtxoPolicy::new_pubkey(user_kp.public_key()), delivery.clone(),
		);
		let mut reg = registration();
		reg.ark_address = mainnet_addr.to_string();
		assert_eq!(reg.verify(&sig, server, bitcoin::Network::Regtest), Err(RegistrationError::NetworkMismatch));

		// Missing server mailbox delivery.
		let no_mailbox_addr = ark::Address::new(
			true, server, ark::VtxoPolicy::new_pubkey(user_kp.public_key()), vec![],
		);
		let mut reg = registration();
		reg.ark_address = no_mailbox_addr.to_string();
		assert_eq!(reg.verify(&sig, server, bitcoin::Network::Regtest), Err(RegistrationError::MissingMailbox));

		// Valid pubkey address with server mailbox delivery and valid signature.
		let valid_addr = ark::Address::new(
			true, server, ark::VtxoPolicy::new_pubkey(user_kp.public_key()), delivery,
		);
		let mut reg = registration();
		reg.ark_address = valid_addr.to_string();
		let valid_sig = ark::message::sign(&user_kp, reg.message().as_bytes());
		assert_eq!(reg.verify(&valid_sig, server, bitcoin::Network::Regtest), Ok(valid_addr));
	}
}
