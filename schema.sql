-- Schema FIDO2-2FA-Prototyp (Projektplan Nr. 19, erweitert in Nr. 22)
-- Wird beim Start von app.py ueber db.init_db() ausgefuehrt.

CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL UNIQUE,
    user_handle   BLOB    NOT NULL UNIQUE,   -- WebAuthn user.id: 32 Zufallsbytes, keine personenbezogenen Daten
    password_hash TEXT    NOT NULL,          -- nur Argon2id-Hash ($argon2id$...)
    created_at    TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    reenroll_hash    TEXT,                   -- Nr. 22: Argon2id-Hash des einmaligen Freigabecodes (tools/admin.py)
    reenroll_expires TEXT                    -- Ablauf des Freigabecodes (Unix-Zeit)
);

CREATE TABLE IF NOT EXISTS credentials (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id   BLOB    NOT NULL UNIQUE,
    credential_data BLOB    NOT NULL,        -- AttestedCredentialData inkl. Public Key
    sign_count      INTEGER NOT NULL DEFAULT 0,
    aaguid          TEXT,
    label           TEXT,
    created_at      TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_used_at    TEXT,
    revoked         INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),  -- Sperre bei Token-Verlust (Angriffsfall c)
    revoked_at      TEXT,
    attestation_fmt  TEXT,                   -- Nr. 22: Attestation-Format (packed, none, ...)
    attestation_info TEXT                    -- Nr. 22: Hersteller/Zertifikat laut Attestation
);

CREATE INDEX IF NOT EXISTS idx_credentials_user ON credentials(user_id);
