-- =============================================================================
-- Subrosa Encrypted SQLCipher Schema (Migration 0001)
-- =============================================================================
-- SQLCipher pragmas enforced immediately upon opening the connection in Rust:
--   PRAGMA key = "x'<64-hex-chars>'"; -- Raw 256-bit DB key derived once in Rust via Argon2id + HKDF
--                                       -- (alternatively PRAGMA kdf_iter = 256000 when using passphrase mode)
--   PRAGMA cipher_page_size = 4096;
--   PRAGMA foreign_keys = ON;
--   PRAGMA journal_mode = WAL;
--   PRAGMA secure_delete = ON;
--   PRAGMA temp_store = MEMORY;
--
-- Atomic MLS + App State Note:
--   `openmls_sqlite_storage` runs its own schema migrations inside the SAME
--   SQLCipher connection so MLS group state transitions and Subrosa application
--   tables commit within a single atomic SQLite transaction (preventing
--   ratchet/DB desync on crash).
-- =============================================================================

CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INTEGER PRIMARY KEY,
    applied_at INTEGER NOT NULL
);

-- -----------------------------------------------------------------------------
-- Local Identity & Device Keys (Multi-Device without Private Key Copying)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS local_account (
    account_id          TEXT PRIMARY KEY,
    display_name        TEXT NOT NULL,
    root_signing_pubkey BLOB NOT NULL,
    created_at          INTEGER NOT NULL
);

-- Plaintext private keys are never stored outside encrypted SQLCipher + wrapped_device_seed.
-- `endpoint_handle` holds this device's v3 onion service address strictly inside the encrypted DB,
-- never emitted to logs or crash reports.
CREATE TABLE IF NOT EXISTS local_device (
    device_id                  TEXT PRIMARY KEY,
    account_id                 TEXT NOT NULL REFERENCES local_account(account_id),
    device_label               TEXT NOT NULL,
    signing_pubkey_ed25519     BLOB NOT NULL,
    transport_pubkey_x25519    BLOB NOT NULL,
    transport_pubkey_mlkem1024 BLOB NOT NULL,
    endpoint_handle            TEXT NOT NULL,
    keystore_backend           TEXT NOT NULL CHECK (
        keystore_backend IN (
            'argon2_master_password',
            'apple_secure_enclave',
            'android_strongbox',
            'windows_tpm2'
        )
    ),
    key_wrapping_salt          BLOB NOT NULL,
    wrapped_device_seed        BLOB NOT NULL,
    created_at                 INTEGER NOT NULL
);

-- Own sibling devices paired via QR code + manual verification code (individually revocable).
CREATE TABLE IF NOT EXISTS trusted_devices (
    device_id                  TEXT PRIMARY KEY,
    account_id                 TEXT NOT NULL REFERENCES local_account(account_id),
    device_label               TEXT NOT NULL,
    signing_pubkey_ed25519     BLOB NOT NULL,
    transport_pubkey_x25519    BLOB NOT NULL,
    transport_pubkey_mlkem1024 BLOB NOT NULL,
    endpoint_handle            TEXT NOT NULL,
    verification_code_hash     BLOB NOT NULL,
    status                     TEXT NOT NULL CHECK (
        status IN ('pending_verification', 'active', 'revoked')
    ),
    linked_at                  INTEGER NOT NULL,
    revoked_at                 INTEGER
);

-- -----------------------------------------------------------------------------
-- Contacts & Their Per-Device Identities
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS contacts (
    account_id          TEXT PRIMARY KEY,
    display_name        TEXT NOT NULL,
    root_signing_pubkey BLOB NOT NULL,
    trust_state         TEXT NOT NULL CHECK (
        trust_state IN ('unverified', 'verified', 'blocked')
    ),
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS contact_devices (
    device_id                  TEXT PRIMARY KEY,
    account_id                 TEXT NOT NULL REFERENCES contacts(account_id) ON DELETE CASCADE,
    signing_pubkey_ed25519     BLOB NOT NULL,
    transport_pubkey_x25519    BLOB NOT NULL,
    transport_pubkey_mlkem1024 BLOB NOT NULL,
    endpoint_handle            TEXT NOT NULL,
    status                     TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    last_seen_at               INTEGER,
    added_at                   INTEGER NOT NULL
);

-- -----------------------------------------------------------------------------
-- Group-First Conversations & Serverless MLS Epoch Tracking
-- -----------------------------------------------------------------------------
-- No 1:1 special-casing: `ui_kind` is strictly a presentation hint.
-- A 1:1 chat is a normal MLS group containing 2 accounts and all of their
-- active devices as individual MLS leaves.
CREATE TABLE IF NOT EXISTS conversations (
    conversation_id     TEXT PRIMARY KEY,
    mls_group_id        BLOB NOT NULL UNIQUE,
    ui_kind             TEXT NOT NULL CHECK (ui_kind IN ('direct', 'group')),
    title               TEXT,
    ciphersuite_id      INTEGER NOT NULL,
    current_epoch       INTEGER NOT NULL DEFAULT 0,
    epoch_authenticator BLOB,
    head_commit_id      BLOB,
    state               TEXT NOT NULL CHECK (
        state IN ('active', 'fork_detected', 'recovering', 'archived')
    ),
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS conversation_members (
    conversation_id  TEXT NOT NULL REFERENCES conversations(conversation_id) ON DELETE CASCADE,
    account_id       TEXT NOT NULL,
    device_id        TEXT NOT NULL,
    mls_leaf_index   INTEGER,
    role             TEXT NOT NULL CHECK (role IN ('member', 'admin')),
    membership_state TEXT NOT NULL CHECK (
        membership_state IN ('invited', 'active', 'removing', 'removed')
    ),
    joined_epoch     INTEGER NOT NULL DEFAULT 0,
    updated_at       INTEGER NOT NULL,
    PRIMARY KEY (conversation_id, device_id)
);

-- Stores ONLY cryptographic hashes/metadata (never past epoch keys!) so
-- Forward Secrecy is preserved while enabling serverless fork detection and
-- deterministic conflict resolution.
CREATE TABLE IF NOT EXISTS mls_epoch_history (
    conversation_id     TEXT NOT NULL REFERENCES conversations(conversation_id) ON DELETE CASCADE,
    epoch               INTEGER NOT NULL,
    commit_id           BLOB NOT NULL,
    parent_commit_id    BLOB,
    committer_device_id TEXT NOT NULL,
    commit_digest       BLOB NOT NULL,
    epoch_authenticator BLOB NOT NULL,
    is_canonical        INTEGER NOT NULL CHECK (is_canonical IN (0, 1)),
    applied_at          INTEGER NOT NULL,
    PRIMARY KEY (conversation_id, epoch, commit_id)
);

CREATE TABLE IF NOT EXISTS mls_pending_commits (
    pending_id          TEXT PRIMARY KEY,
    conversation_id     TEXT NOT NULL REFERENCES conversations(conversation_id) ON DELETE CASCADE,
    target_epoch        INTEGER NOT NULL,
    parent_commit_id    BLOB NOT NULL,
    committer_device_id TEXT NOT NULL,
    commit_digest       BLOB NOT NULL,
    raw_commit_envelope BLOB NOT NULL,
    received_at         INTEGER NOT NULL
);

-- -----------------------------------------------------------------------------
-- Pure Text Messages (Minimal MVP Attack Surface)
-- -----------------------------------------------------------------------------
-- Strictly text-only (`body_text`); no attachments, media, voice, or preview columns.
CREATE TABLE IF NOT EXISTS messages (
    message_id        TEXT PRIMARY KEY,
    conversation_id   TEXT NOT NULL REFERENCES conversations(conversation_id) ON DELETE CASCADE,
    sender_account_id TEXT NOT NULL,
    sender_device_id  TEXT NOT NULL,
    mls_epoch         INTEGER NOT NULL,
    mls_generation    INTEGER NOT NULL,
    lamport_clock     INTEGER NOT NULL,
    body_text         TEXT NOT NULL,
    delivery_status   TEXT NOT NULL CHECK (
        delivery_status IN ('queued', 'sent', 'delivered', 'failed')
    ),
    created_at        INTEGER NOT NULL,
    received_at       INTEGER NOT NULL
);

-- -----------------------------------------------------------------------------
-- Persistent Encrypted Offline Queue (Fixed 4 KB Block Padding Enforced)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS outbound_queue (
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
            'fork_beacon'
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

-- -----------------------------------------------------------------------------
-- Network & Corporate Proxy / Bridge Transport Settings (Singleton)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS network_settings (
    singleton_id     INTEGER PRIMARY KEY CHECK (singleton_id = 1),
    transport_mode   TEXT NOT NULL CHECK (
        transport_mode IN (
            'direct',
            'bridge_webtunnel',
            'bridge_obfs4',
            'bridge_snowflake'
        )
    ),
    bridge_lines_json TEXT NOT NULL DEFAULT '[]',
    pt_binary_path    TEXT,
    proxy_enabled     INTEGER NOT NULL DEFAULT 0 CHECK (proxy_enabled IN (0, 1)),
    proxy_scheme      TEXT NOT NULL DEFAULT 'http' CHECK (proxy_scheme IN ('http', 'https')),
    proxy_host        TEXT,
    proxy_port        INTEGER CHECK (proxy_port IS NULL OR (proxy_port BETWEEN 1 AND 65535)),
    proxy_username    TEXT,
    proxy_password    TEXT,
    updated_at        INTEGER NOT NULL
);

-- -----------------------------------------------------------------------------
-- Indexes
-- -----------------------------------------------------------------------------
CREATE INDEX IF NOT EXISTS idx_messages_conv_time
    ON messages (conversation_id, created_at, lamport_clock);

CREATE INDEX IF NOT EXISTS idx_outbound_due
    ON outbound_queue (state, next_retry_at);

CREATE INDEX IF NOT EXISTS idx_members_conv_state
    ON conversation_members (conversation_id, membership_state);

CREATE INDEX IF NOT EXISTS idx_epoch_history_conv_epoch
    ON mls_epoch_history (conversation_id, epoch);

CREATE INDEX IF NOT EXISTS idx_contact_devices_account
    ON contact_devices (account_id, status);
