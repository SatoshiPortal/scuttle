//! Indexes on the destination tables of movements.
//!
//! Created after upstream's numbered migrations and not part of them, so the
//! wallet records the same migration versions as upstream.

use anyhow::Context;
use rusqlite::Connection;

/// `bark_movements_view` reads the destinations of a movement by its id.
/// Without these indexes it scans both tables once per movement, so listing
/// the movements costs their number squared.
pub(crate) fn create_indexes(conn: &Connection) -> anyhow::Result<()> {
	conn.execute_batch("
		CREATE INDEX IF NOT EXISTS idx_bark_movements_sent_to_movement_id
			ON bark_movements_sent_to (movement_id);
		CREATE INDEX IF NOT EXISTS idx_bark_movements_received_on_movement_id
			ON bark_movements_received_on (movement_id);
	").context("failed to create the movement destination indexes")
}

#[cfg(test)]
mod test {
	use crate::persist::sqlite::BarkConnection;
	use crate::persist::sqlite::migrations::MigrationContext;

	#[test]
	fn movements_view_reads_destinations_through_an_index() {
		let mut conn = BarkConnection::open(":memory:").unwrap();
		let migs = MigrationContext::new();
		migs.do_all_migrations(&mut conn).unwrap();

		let plan = conn.prepare("EXPLAIN QUERY PLAN SELECT * FROM bark_movements_view").unwrap()
			.query_map([], |row| row.get::<_, String>(3)).unwrap()
			.collect::<Result<Vec<_>, _>>().unwrap().join("\n");
		assert!(plan.contains("idx_bark_movements_sent_to_movement_id"), "{}", plan);
		assert!(plan.contains("idx_bark_movements_received_on_movement_id"), "{}", plan);
	}
}
