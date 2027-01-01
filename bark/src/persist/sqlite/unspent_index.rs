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

#[cfg(test)]
mod test {
	use rusqlite::params;

	use crate::persist::sqlite::BarkConnection;
	use crate::persist::sqlite::migrations::MigrationContext;

	use super::*;

	fn add_state(conn: &Connection, vtxo_id: &str, state_kind: &str) {
		conn.execute(
			"INSERT INTO bark_vtxo_state (vtxo_id, state_kind, state) VALUES (?1, ?2, ?3)",
			params![vtxo_id, state_kind, b"{}"],
		).unwrap();
	}

	fn unspent(conn: &Connection) -> Vec<String> {
		conn.prepare("SELECT vtxo_id FROM bark_unspent_vtxo ORDER BY vtxo_id").unwrap()
			.query_map([], |row| row.get(0)).unwrap()
			.collect::<Result<Vec<_>, _>>().unwrap()
	}

	#[test]
	fn migration_lists_the_unspent_vtxos_of_an_existing_wallet() {
		let mut conn = BarkConnection::open(":memory:").unwrap();
		MigrationContext::new().do_all_migrations(&mut conn).unwrap();
		// Go back to the schema without the table.
		conn.execute_batch("
			DROP TRIGGER bark_unspent_vtxo_add;
			DROP TRIGGER bark_unspent_vtxo_spend;
			DROP TRIGGER bark_unspent_vtxo_delete;
			DROP TABLE bark_unspent_vtxo;
		").unwrap();

		for id in ["held", "locked", "spent", "received_again"] {
			conn.execute("INSERT INTO bark_vtxo (id, amount_sat) VALUES (?1, 10000)", [id]).unwrap();
			add_state(&conn, id, "Spendable");
		}
		add_state(&conn, "locked", "Locked");
		add_state(&conn, "spent", "Locked");
		add_state(&conn, "spent", "Spent");
		add_state(&conn, "received_again", "Spent");
		add_state(&conn, "received_again", "Spendable");

		create_table(&mut conn).unwrap();
		assert_eq!(unspent(&conn), ["held", "locked", "received_again"]);

		// The triggers follow the changes after the migration.
		add_state(&conn, "held", "Spent");
		add_state(&conn, "spent", "Spendable");
		conn.execute("DELETE FROM bark_vtxo_state WHERE vtxo_id = 'locked'", ()).unwrap();
		conn.execute("DELETE FROM bark_vtxo WHERE id = 'locked'", ()).unwrap();
		assert_eq!(unspent(&conn), ["received_again", "spent"]);
	}
}
