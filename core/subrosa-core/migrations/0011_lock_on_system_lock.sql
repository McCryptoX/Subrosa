-- Profil sperren, wenn der Bildschirm gesperrt wird oder das Gerät in den Ruhezustand geht.
-- Standardmäßig aus, weil ein gesperrtes Profil keine Nachrichten empfängt.
ALTER TABLE local_account ADD COLUMN lock_on_system_lock INTEGER NOT NULL DEFAULT 0 CHECK (lock_on_system_lock IN (0, 1));
