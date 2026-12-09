ALTER TABLE round ADD COLUMN refresh_proof_v1 BYTEA;
CREATE TABLE round_refresh_receipt (
	round_id BIGINT NOT NULL REFERENCES round(id) ON DELETE CASCADE,
	output_key BYTEA NOT NULL CHECK (octet_length(output_key) = 32),
	signatures BYTEA NOT NULL CHECK (octet_length(signatures) % 64 = 0),
	PRIMARY KEY (round_id, output_key)
);
ALTER TABLE round ADD COLUMN funding_wallet_pending BOOLEAN NOT NULL DEFAULT FALSE;
CREATE INDEX round_funding_wallet_pending ON round (id) WHERE funding_wallet_pending;
CREATE TABLE round_refresh_leaf (
	round_id BIGINT NOT NULL REFERENCES round(id) ON DELETE CASCADE,
	vtxo_id BYTEA NOT NULL CHECK (octet_length(vtxo_id) = 36),
	mailbox_id BYTEA NOT NULL CHECK (octet_length(mailbox_id) = 33),
	PRIMARY KEY (round_id, vtxo_id)
);
