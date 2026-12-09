//! SQLite persistence for delegated refresh cosigner proofs.
//!
//! Stored in a dedicated table created outside upstream's numbered migrations
//! so the wallet records the same migration versions as upstream.

use std::collections::HashMap;

use anyhow::Context;
use rusqlite::Connection;

use ark::VtxoId;

use crate::round::refresh_proof::{Evidence, Origin, Verification};

pub(crate) fn create_table(conn: &Connection) -> anyhow::Result<()> {
	conn.execute_batch("
		CREATE TABLE IF NOT EXISTS bark_refresh_proof (
			vtxo_id TEXT PRIMARY KEY, origin TEXT NOT NULL, verification TEXT, evidence BLOB
		);
		CREATE INDEX IF NOT EXISTS bark_refresh_proof_pending ON bark_refresh_proof(vtxo_id) WHERE evidence IS NULL;
	").context("failed to create bark_refresh_proof table")
}

pub(crate) fn remember_origin(conn: &Connection, origin: &Origin) -> anyhow::Result<()> {
	conn.execute(
		"INSERT INTO bark_refresh_proof(vtxo_id, origin) VALUES (?1, ?2) ON CONFLICT(vtxo_id) DO NOTHING",
		(origin.id.to_string(), serde_json::to_string(origin)?),
	)?;
	Ok(())
}

pub(crate) fn pending_origins(conn: &Connection) -> anyhow::Result<Vec<Origin>> {
	let mut stmt = conn.prepare("SELECT origin FROM bark_refresh_proof WHERE evidence IS NULL")?;
	let mut rows = stmt.query([])?;
	let mut result = Vec::new();
	while let Some(row) = rows.next()? {
		result.push(serde_json::from_str(row.get_ref(0)?.as_str()?)?);
	}
	Ok(result)
}

pub(crate) fn record_verification(
	conn: &Connection,
	origin: &Origin,
	verification: &Verification,
	evidence: Option<&Evidence>,
) -> anyhow::Result<()> {
	conn.execute(
		"UPDATE bark_refresh_proof SET verification = ?1, evidence = ?2 \
			WHERE vtxo_id = ?3 AND origin = ?4 AND evidence IS NULL",
		(
			serde_json::to_string(verification)?,
			evidence.map(serde_json::to_vec).transpose()?,
			origin.id.to_string(),
			serde_json::to_string(origin)?,
		),
	)?;
	Ok(())
}

pub(crate) fn verifications(conn: &Connection, ids: &[VtxoId]) -> anyhow::Result<HashMap<VtxoId, Verification>> {
	let mut ret = HashMap::new();
	for batch in ids.chunks(500) {
		let params = std::iter::repeat_n("?", batch.len()).collect::<Vec<_>>().join(",");
		let mut stmt = conn.prepare(&format!(
			"SELECT vtxo_id, verification FROM bark_refresh_proof WHERE vtxo_id IN ({})", params,
		))?;
		let mut rows = stmt.query(rusqlite::params_from_iter(batch.iter().map(ToString::to_string)))?;
		while let Some(row) = rows.next()? {
			let value: Option<String> = row.get(1)?;
			let verification = value.as_deref().map(serde_json::from_str).transpose()?.unwrap_or_default();
			ret.insert(row.get_ref(0)?.as_str()?.parse()?, verification);
		}
	}
	Ok(ret)
}
