-- =============================================================================
-- Subrosa Encrypted SQLCipher Schema (Migration 0004)
-- End-to-end delivery timestamps (`delivered_at`), encrypted read receipts
-- (`read_at`), local receipt deduplication (`receipt_sent_at`), and user
-- privacy preference (`read_receipts_enabled`).
-- =============================================================================

ALTER TABLE messages ADD COLUMN delivered_at INTEGER;
ALTER TABLE messages ADD COLUMN read_at INTEGER;
ALTER TABLE messages ADD COLUMN receipt_sent_at INTEGER;
ALTER TABLE local_account ADD COLUMN read_receipts_enabled INTEGER NOT NULL DEFAULT 1 CHECK (read_receipts_enabled IN (0, 1));
