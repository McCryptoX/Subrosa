CREATE TABLE file_transfers (
    id TEXT PRIMARY KEY,
    chat TEXT NOT NULL REFERENCES conversations(conversation_id) ON DELETE CASCADE,
    peer TEXT NOT NULL,
    outgoing INTEGER NOT NULL,
    name TEXT NOT NULL,
    mime TEXT NOT NULL,
    size INTEGER NOT NULL CHECK(size >= 0),
    digest BLOB NOT NULL,
    file_key BLOB,
    state TEXT NOT NULL CHECK(state IN ('offered','active','complete','declined')),
    next_part INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX file_transfers_chat ON file_transfers(chat);
CREATE TABLE file_parts (
    transfer TEXT NOT NULL REFERENCES file_transfers(id) ON DELETE CASCADE,
    part INTEGER NOT NULL,
    digest BLOB NOT NULL,
    sealed BLOB NOT NULL,
    PRIMARY KEY (transfer, part)
) WITHOUT ROWID;
CREATE TABLE file_frame_receipts (
    digest BLOB PRIMARY KEY,
    transfer TEXT NOT NULL REFERENCES file_transfers(id) ON DELETE CASCADE
) WITHOUT ROWID;
