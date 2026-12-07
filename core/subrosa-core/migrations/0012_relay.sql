ALTER TABLE conversations ADD COLUMN cleared_through INTEGER;

CREATE TABLE relay_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    cache_bytes INTEGER NOT NULL DEFAULT 52428800 CHECK (cache_bytes BETWEEN 1048576 AND 1073741824),
    bucket_bits INTEGER NOT NULL DEFAULT 6 CHECK (bucket_bits BETWEEN 0 AND 12)
);
INSERT INTO relay_settings(id) VALUES (1);

CREATE TABLE relay_holders (
    account_id TEXT PRIMARY KEY REFERENCES contacts(account_id) ON DELETE CASCADE
);

CREATE TRIGGER relay_at_most_five_holders BEFORE INSERT ON relay_holders
WHEN (SELECT count(*) FROM relay_holders) >= 5
BEGIN SELECT RAISE(ABORT, 'too many relay holders'); END;

CREATE TABLE relay_exclusions (
    account_id TEXT PRIMARY KEY REFERENCES contacts(account_id) ON DELETE CASCADE
);

CREATE TABLE relay_keys (
    starts_at INTEGER PRIMARY KEY,
    seed BLOB NOT NULL CHECK (length(seed) = 32),
    bits INTEGER NOT NULL DEFAULT 6 CHECK (bits BETWEEN 0 AND 12)
);

CREATE TABLE relay_bucket_keys (
    starts_at INTEGER NOT NULL REFERENCES relay_keys(starts_at) ON DELETE CASCADE,
    holder_id TEXT NOT NULL REFERENCES contacts(account_id) ON DELETE CASCADE,
    key BLOB NOT NULL CHECK (length(key) = 32),
    PRIMARY KEY (starts_at, holder_id)
) WITHOUT ROWID;

CREATE TABLE relay_peer_policy (
    device_id TEXT PRIMARY KEY REFERENCES contact_devices(device_id) ON DELETE CASCADE,
    sent_at INTEGER NOT NULL,
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    announcement BLOB,
    prior_announcement BLOB
);

CREATE TABLE relay_objects (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    depositor TEXT NOT NULL REFERENCES contacts(account_id) ON DELETE CASCADE,
    object_id TEXT NOT NULL,
    day INTEGER NOT NULL,
    bits INTEGER NOT NULL CHECK (bits BETWEEN 0 AND 12),
    bucket INTEGER NOT NULL CHECK (bucket >= 0 AND bucket < (1 << bits)),
    expires_at INTEGER NOT NULL,
    total INTEGER NOT NULL CHECK (total BETWEEN 4096 AND 1179648),
    digest BLOB NOT NULL CHECK (length(digest) = 32),
    bytes BLOB NOT NULL,
    published_seq INTEGER UNIQUE,
    partial_until INTEGER NOT NULL,
    complete INTEGER NOT NULL DEFAULT 0 CHECK (complete IN (0, 1)),
    CHECK (length(bytes) <= total AND (complete = 0 OR length(bytes) = total)),
    UNIQUE (depositor, object_id)
);
CREATE UNIQUE INDEX relay_one_partial_per_sender ON relay_objects(depositor) WHERE complete = 0;
CREATE INDEX relay_objects_expiry ON relay_objects(expires_at);
CREATE INDEX relay_objects_bucket ON relay_objects(day, bits, bucket, published_seq) WHERE complete = 1;

CREATE TABLE relay_processed (
    digest BLOB PRIMARY KEY CHECK (length(digest) = 32),
    expires_at INTEGER NOT NULL
) WITHOUT ROWID;

ALTER TABLE relay_settings ADD COLUMN changed_at INTEGER NOT NULL DEFAULT 0;

CREATE TABLE relay_publications (
    device_id TEXT PRIMARY KEY REFERENCES contact_devices(device_id) ON DELETE CASCADE,
    enabled INTEGER NOT NULL,
    starts_at INTEGER NOT NULL,
    changed_at INTEGER NOT NULL
);

CREATE TABLE relay_cacheable_controls (
    queue_id TEXT PRIMARY KEY REFERENCES outbound_queue(queue_id) ON DELETE CASCADE,
    revocation INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE relay_sent (
    queue_id TEXT PRIMARY KEY REFERENCES outbound_queue(queue_id) ON DELETE CASCADE,
    digest BLOB NOT NULL CHECK (length(digest) = 32),
    capsule BLOB NOT NULL,
    expires_at INTEGER NOT NULL,
    day INTEGER NOT NULL
);

CREATE TABLE relay_cache_epoch (
    id INTEGER PRIMARY KEY CHECK(id=1),
    value TEXT NOT NULL,
    high INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE relay_replica (
    queue_id TEXT NOT NULL REFERENCES relay_sent(queue_id) ON DELETE CASCADE,
    holder_device TEXT NOT NULL REFERENCES contact_devices(device_id) ON DELETE CASCADE,
    object TEXT NOT NULL UNIQUE,
    bits INTEGER NOT NULL,
    bucket INTEGER NOT NULL,
    offset INTEGER NOT NULL DEFAULT 0,
    expected INTEGER NOT NULL DEFAULT 0,
    complete INTEGER NOT NULL DEFAULT 0,
    next_try INTEGER NOT NULL,
    PRIMARY KEY (queue_id, holder_device)
) WITHOUT ROWID;

CREATE TABLE relay_poll (
    holder TEXT PRIMARY KEY REFERENCES contacts(account_id) ON DELETE CASCADE,
    request TEXT,
    deadline INTEGER NOT NULL DEFAULT 0,
    epoch TEXT NOT NULL DEFAULT '',
    seq INTEGER NOT NULL DEFAULT 0,
    offset INTEGER NOT NULL DEFAULT 0,
    next_at INTEGER NOT NULL DEFAULT 0,
    round_at INTEGER NOT NULL DEFAULT 0,
    pages INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE relay_network_queue (
    queue_id TEXT PRIMARY KEY REFERENCES outbound_queue(queue_id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
);

CREATE TABLE relay_incoming (
    holder TEXT NOT NULL REFERENCES contacts(account_id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    total INTEGER NOT NULL CHECK(total BETWEEN 4096 AND 1179648),
    expires_at INTEGER NOT NULL,
    digest BLOB NOT NULL CHECK(length(digest)=32),
    bytes BLOB NOT NULL,
    complete INTEGER NOT NULL CHECK(complete IN (0,1)),
    PRIMARY KEY (holder,seq)
) WITHOUT ROWID;

CREATE TABLE relay_rate (
    account TEXT NOT NULL,
    minute INTEGER NOT NULL,
    requests INTEGER NOT NULL,
    PRIMARY KEY (account,minute)
) WITHOUT ROWID;

ALTER TABLE relay_incoming ADD COLUMN retry_at INTEGER NOT NULL DEFAULT 0;
CREATE TABLE relay_receipts_sent (
    digest BLOB PRIMARY KEY CHECK(length(digest)=32),
    expires_at INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE relay_message_receipts (
    message_id TEXT PRIMARY KEY REFERENCES messages(message_id) ON DELETE CASCADE
) WITHOUT ROWID;

ALTER TABLE relay_incoming ADD COLUMN opened BLOB;
CREATE TABLE relay_retry_scan (
    queue_id TEXT PRIMARY KEY REFERENCES outbound_queue(queue_id) ON DELETE CASCADE,
    next_at INTEGER NOT NULL
);
CREATE TABLE relay_trial_window (
    minute INTEGER PRIMARY KEY,
    count INTEGER NOT NULL
);

CREATE TABLE relay_policy_outbox (
    queue_id TEXT PRIMARY KEY REFERENCES outbound_queue(queue_id) ON DELETE CASCADE
);
