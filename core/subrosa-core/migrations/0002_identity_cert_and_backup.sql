-- =============================================================================
-- Subrosa Encrypted SQLCipher Schema (Migration 0002)
-- Two-Tier Identity (Root Key + DeviceCert), Backup Seed, One-Time Invites,
-- Local Aliases, System Notices, and Safe Fork Pending-Message States.
-- =============================================================================

ALTER TABLE local_account ADD COLUMN wrapped_root_seed BLOB;
ALTER TABLE local_account ADD COLUMN root_cert_sequence INTEGER NOT NULL DEFAULT 1;
ALTER TABLE local_account ADD COLUMN wrapped_onion_seed BLOB;

ALTER TABLE local_device ADD COLUMN device_cert_seq INTEGER NOT NULL DEFAULT 1;
ALTER TABLE local_device ADD COLUMN device_cert_bytes BLOB;

ALTER TABLE contacts ADD COLUMN local_alias TEXT;
ALTER TABLE contacts ADD COLUMN last_device_cert_seq INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS one_time_invites (
    invite_id             TEXT PRIMARY KEY,
    invite_secret_hash    BLOB NOT NULL UNIQUE,
    invite_endpoint       TEXT NOT NULL,
    mls_key_package_bytes BLOB NOT NULL,
    expires_at            INTEGER NOT NULL,
    consumed_at           INTEGER,
    created_at            INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_invites_expiry
    ON one_time_invites (consumed_at, expires_at);

-- Rebuild `messages` to include `'paused_membership_changed'` and `'system_notice'`.
CREATE TABLE messages_v2 (
    message_id        TEXT PRIMARY KEY,
    conversation_id   TEXT NOT NULL REFERENCES conversations(conversation_id) ON DELETE CASCADE,
    sender_account_id TEXT NOT NULL,
    sender_device_id  TEXT NOT NULL,
    mls_epoch         INTEGER NOT NULL,
    mls_generation    INTEGER NOT NULL,
    lamport_clock     INTEGER NOT NULL,
    body_text         TEXT NOT NULL,
    delivery_status   TEXT NOT NULL CHECK (
        delivery_status IN (
            'queued',
            'sent',
            'delivered',
            'failed',
            'paused_membership_changed',
            'system_notice'
        )
    ),
    created_at        INTEGER NOT NULL,
    received_at       INTEGER NOT NULL
);

INSERT INTO messages_v2 (
    message_id, conversation_id, sender_account_id, sender_device_id,
    mls_epoch, mls_generation, lamport_clock, body_text,
    delivery_status, created_at, received_at
)
SELECT
    message_id, conversation_id, sender_account_id, sender_device_id,
    mls_epoch, mls_generation, lamport_clock, body_text,
    delivery_status, created_at, received_at
FROM messages;

DROP TABLE messages;
ALTER TABLE messages_v2 RENAME TO messages;

CREATE INDEX IF NOT EXISTS idx_messages_conv_time
    ON messages (conversation_id, created_at, lamport_clock);

-- Rebuild `outbound_queue` to allow `'reconnect'` and `'invite_accept'` envelopes
-- while retaining fixed 4096-byte payload enforcement.
CREATE TABLE outbound_queue_v2 (
    queue_id           TEXT PRIMARY KEY,
    conversation_id    TEXT NOT NULL REFERENCES conversations(conversation_id) ON DELETE CASCADE,
    target_device_id   TEXT NOT NULL,
    related_message_id TEXT REFERENCES messages(message_id) ON DELETE SET NULL,
    envelope_kind      TEXT NOT NULL CHECK (
        envelope_kind IN (
            'application',
            'commit',
            'proposal',
            'welcome',
            'key_package_request',
            'key_package_response',
            'fork_beacon',
            'reconnect',
            'invite_accept'
        )
    ),
    padded_payload     BLOB NOT NULL CHECK (
        length(padded_payload) > 0 AND length(padded_payload) % 4096 = 0
    ),
    state              TEXT NOT NULL CHECK (
        state IN ('pending', 'in_flight', 'acked', 'failed_permanent')
    ),
    attempt_count      INTEGER NOT NULL DEFAULT 0,
    next_retry_at      INTEGER NOT NULL,
    last_error_code    TEXT,
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL
);

INSERT INTO outbound_queue_v2 (
    queue_id, conversation_id, target_device_id, related_message_id,
    envelope_kind, padded_payload, state, attempt_count, next_retry_at,
    last_error_code, created_at, updated_at
)
SELECT
    queue_id, conversation_id, target_device_id, related_message_id,
    envelope_kind, padded_payload, state, attempt_count, next_retry_at,
    last_error_code, created_at, updated_at
FROM outbound_queue;

DROP TABLE outbound_queue;
ALTER TABLE outbound_queue_v2 RENAME TO outbound_queue;

CREATE INDEX IF NOT EXISTS idx_outbound_due
    ON outbound_queue (state, next_retry_at);
