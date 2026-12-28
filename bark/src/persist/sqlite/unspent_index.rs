//! The ids of the VTXOs whose latest state is not spent.
//!
//! A wallet keeps its spent VTXOs, and finding the latest state of each reads
//! the whole state history. Most reads only want the VTXOs the wallet holds.
//!
//! Created after upstream's numbered migrations and not part of them, so the
//! wallet records the same migration versions as upstream. Triggers maintain
//! the table, so it also stays correct under a release that does not know it.

use anyhow::Context;
use rusqlite::{Connection, TransactionBehavior};

const NB_TRIGGERS: i64 = 3;

/// Create the table with its triggers, and fill it. A migration that recreates
/// `bark_vtxo_state` or `bark_vtxo` drops triggers; the table is then filled again.
pub(crate) fn create_table(conn: &mut Connection) -> anyhow::Result<()> {
	let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
	let nb_triggers = tx.query_row(
		"SELECT COUNT(*) FROM sqlite_master
		WHERE type = 'trigger' AND name GLOB 'bark_unspent_vtxo_*'",
		[], |row| row.get::<_, i64>(0),
	)?;
	if nb_triggers == NB_TRIGGERS {
		return Ok(());
	}
	tx.execute_batch("
		CREATE TABLE IF NOT EXISTS bark_unspent_vtxo (
			vtxo_id TEXT PRIMARY KEY
		) WITHOUT ROWID;
		DELETE FROM bark_unspent_vtxo;
		INSERT INTO bark_unspent_vtxo
			SELECT vtxo_id FROM most_recent_vtxo_state WHERE state_kind != 'Spent';

		CREATE TRIGGER IF NOT EXISTS bark_unspent_vtxo_add
		AFTER INSERT ON bark_vtxo_state WHEN NEW.state_kind != 'Spent' BEGIN
			INSERT OR IGNORE INTO bark_unspent_vtxo VALUES (NEW.vtxo_id);
		END;
		CREATE TRIGGER IF NOT EXISTS bark_unspent_vtxo_spend
		AFTER INSERT ON bark_vtxo_state WHEN NEW.state_kind = 'Spent' BEGIN
			DELETE FROM bark_unspent_vtxo WHERE vtxo_id = NEW.vtxo_id;
		END;
		CREATE TRIGGER IF NOT EXISTS bark_unspent_vtxo_delete
		AFTER DELETE ON bark_vtxo BEGIN
			DELETE FROM bark_unspent_vtxo WHERE vtxo_id = OLD.id;
		END;
	").context("failed to create the unspent VTXO table")?;
	tx.commit().context("failed to commit the unspent VTXO table")
}
