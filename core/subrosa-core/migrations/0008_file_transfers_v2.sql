-- Dateitransfer v2: Fenster mit mehreren Teilen, Abbruch und Vorbereitung in Etappen.
-- Übertragungen aus Testversionen mit Protokoll v1 sind nicht kompatibel und entfallen.
DROP TABLE IF EXISTS file_frame_receipts;
DROP TABLE IF EXISTS file_parts;
DROP TABLE IF EXISTS file_transfers;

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
    state TEXT NOT NULL CHECK(state IN ('preparing','offered','active','complete','declined','canceled')),
    -- Sender: vorbereitete bzw. bereits verschickte Teile. Empfänger: lückenlos gespeicherte Teile.
    next_part INTEGER NOT NULL DEFAULT 0,
    -- Vom Empfänger bestätigte Teile.
    acked_part INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX file_transfers_chat ON file_transfers(chat);

CREATE TABLE file_parts (
    transfer TEXT NOT NULL REFERENCES file_transfers(id) ON DELETE CASCADE,
    part INTEGER NOT NULL,
    digest BLOB NOT NULL,
    sealed BLOB NOT NULL,
    PRIMARY KEY (transfer, part)
) WITHOUT ROWID;

-- Bewusst ohne Fremdschlüssel: Nach dem Löschen einer Übertragung muss eine
-- Wiederholung desselben Frames weiterhin als Duplikat erkannt werden.
CREATE TABLE file_frame_receipts (
    digest BLOB PRIMARY KEY,
    transfer TEXT NOT NULL
) WITHOUT ROWID;

-- Zuordnung eingereihter Frames, damit ein Abbruch noch nicht verschickte Teile verwirft.
CREATE TABLE file_queue (
    queue_id TEXT PRIMARY KEY REFERENCES outbound_queue(queue_id) ON DELETE CASCADE,
    transfer TEXT NOT NULL
) WITHOUT ROWID;
CREATE INDEX file_queue_transfer ON file_queue(transfer);
