-- Automatischer Wechsel auf eingebaute Brücken, wenn Tor blockiert ist.
CREATE TABLE network_fallback (
    singleton_id INTEGER PRIMARY KEY CHECK(singleton_id = 1),
    policy TEXT NOT NULL DEFAULT 'ask' CHECK(policy IN ('off','ask','auto')),
    -- Zuletzt funktionierender Ausweich-Modus, wird beim nächsten Start zuerst versucht.
    last_mode TEXT
);
