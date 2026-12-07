ALTER TABLE messages ADD COLUMN inbound_wire_digest BLOB;
ALTER TABLE one_time_invites ADD COLUMN revoked_at INTEGER;
