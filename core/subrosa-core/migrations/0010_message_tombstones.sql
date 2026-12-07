-- Löschanweisungen, die vor der zugehörigen Nachricht eintreffen.
CREATE TABLE message_tombstones (
    message_id TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL REFERENCES conversations(conversation_id) ON DELETE CASCADE,
    requester TEXT NOT NULL,
    created_at INTEGER NOT NULL
) WITHOUT ROWID;
