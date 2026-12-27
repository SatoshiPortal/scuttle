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
