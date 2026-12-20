//! Persistent storage (SQLite) for identities, the signed event log, operator
//! passkeys, sessions, WebAuthn challenge state, and the platform signing keys.
//! Used when the server runs with a database path; in-memory backends remain
//! available for tests.

use std::path::Path;

use chrono::{DateTime, Utc};
use egov_core::event_log::{EventBody, SignedEvent};
use egov_core::identity::{Identity, IdentityError, IdentityId, IdentityStore};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

use crate::AppError;
use crate::key::{decrypt, encrypt};

/// A persisted operator row (passkeys stored as a JSON array).
#[derive(Debug, Clone)]
pub struct OperatorRow {
    pub username: String,
    pub user_uuid: String,
    pub display_name: String,
    pub passkeys: String,
}

/// An encrypted-at-rest key seed: salt, nonce, and ciphertext (all hex).
#[derive(Debug, Serialize, Deserialize)]
struct EncryptedBlob {
    algorithm: String,
    kdf: String,
    salt: String,
    nonce: String,
    ciphertext: String,
}

impl EncryptedBlob {
    fn new(seed: &[u8], passphrase: &[u8]) -> Self {
        let (salt, nonce, ciphertext) = encrypt(seed, passphrase);
        Self {
            algorithm: "aes-256-gcm".to_string(),
            kdf: "argon2id".to_string(),
            salt: hex::encode(salt),
            nonce: hex::encode(nonce),
            ciphertext: hex::encode(ciphertext),
        }
    }

    fn decrypt_seed(&self, passphrase: &[u8]) -> Option<[u8; 32]> {
        let salt = hex::decode(&self.salt).ok()?;
        let nonce = hex::decode(&self.nonce).ok()?;
        let ciphertext = hex::decode(&self.ciphertext).ok()?;
        let plaintext = decrypt(&salt, &nonce, &ciphertext, passphrase)?;
        plaintext.try_into().ok()
    }
}

/// Persistent storage for events, operators, sessions, and platform keys.
pub struct Database {
    conn: Connection,
}

impl Database {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AppError> {
        let conn = Connection::open(path)?;
        Self::migrate(&conn)?;
        Ok(Self { conn })
    }

    fn migrate(conn: &Connection) -> Result<(), rusqlite::Error> {
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS identities (
                id TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS events (
                seq INTEGER PRIMARY KEY,
                kind TEXT NOT NULL,
                actor TEXT NOT NULL,
                payload TEXT NOT NULL,
                recorded_at TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                hash TEXT NOT NULL,
                signature TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS operators (
                username TEXT PRIMARY KEY,
                user_uuid TEXT NOT NULL,
                display_name TEXT NOT NULL,
                passkeys TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                username TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS webauthn_state (
                key TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                state TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS identity_links (
                operator TEXT PRIMARY KEY,
                identity TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS operator_roles (
                username TEXT PRIMARY KEY,
                role TEXT NOT NULL
            );
            "#,
        )
    }

    // --- encrypted signing keys ---

    pub fn load_signing_seed(&self, passphrase: &[u8]) -> Result<Option<[u8; 32]>, AppError> {
        let mut stmt = self
            .conn
            .prepare("SELECT value FROM meta WHERE key = 'signing_key'")?;
        let mut rows = stmt.query([])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let value: String = row.get(0)?;
        let blob: EncryptedBlob =
            serde_json::from_str(&value).map_err(|_| AppError::Corrupt("signing_key".into()))?;
        Ok(blob.decrypt_seed(passphrase))
    }

    pub fn save_signing_seed(&self, seed: [u8; 32], passphrase: &[u8]) -> Result<(), AppError> {
        let blob = EncryptedBlob::new(&seed, passphrase);
        let json =
            serde_json::to_string(&blob).map_err(|_| AppError::Corrupt("signing_key".into()))?;
        self.conn.execute(
            "INSERT INTO meta (key, value) VALUES ('signing_key', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![json],
        )?;
        Ok(())
    }

    pub fn load_issuance_seeds(&self, passphrase: &[u8]) -> Result<Vec<[u8; 32]>, AppError> {
        let mut stmt = self
            .conn
            .prepare("SELECT value FROM meta WHERE key = 'issuance_keys'")?;
        let mut rows = stmt.query([])?;
        let Some(row) = rows.next()? else {
            return Ok(Vec::new());
        };
        let value: String = row.get(0)?;
        let blobs: Vec<EncryptedBlob> =
            serde_json::from_str(&value).map_err(|_| AppError::Corrupt("issuance_keys".into()))?;
        Ok(blobs
            .iter()
            .filter_map(|blob| blob.decrypt_seed(passphrase))
            .collect())
    }

    pub fn save_issuance_seeds(
        &self,
        seeds: &[[u8; 32]],
        passphrase: &[u8],
    ) -> Result<(), AppError> {
        let blobs: Vec<EncryptedBlob> = seeds
            .iter()
            .map(|seed| EncryptedBlob::new(seed, passphrase))
            .collect();
        let json =
            serde_json::to_string(&blobs).map_err(|_| AppError::Corrupt("issuance_keys".into()))?;
        self.conn.execute(
            "INSERT INTO meta (key, value) VALUES ('issuance_keys', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![json],
        )?;
        Ok(())
    }

    // --- events ---

    pub fn insert_event(&self, event: &SignedEvent) -> Result<(), AppError> {
        self.conn.execute(
            "INSERT INTO events (seq, kind, actor, payload, recorded_at, prev_hash, hash, signature)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                event.body.seq as i64,
                event.body.kind,
                event.body.actor.as_str(),
                serde_json::to_string(&event.body.payload)
                    .map_err(|_| AppError::Corrupt("payload".into()))?,
                event.body.recorded_at.to_rfc3339(),
                event.body.prev_hash,
                event.hash,
                event.signature,
            ],
        )?;
        Ok(())
    }

    pub fn load_events(&self) -> Result<Vec<SignedEvent>, AppError> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, kind, actor, payload, recorded_at, prev_hash, hash, signature
             FROM events ORDER BY seq",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
            ))
        })?;

        let mut events = Vec::new();
        for row in rows {
            let (seq, kind, actor, payload, recorded_at, prev_hash, hash, signature) = row?;
            let event = SignedEvent {
                body: EventBody {
                    seq: seq as u64,
                    prev_hash,
                    kind,
                    actor: IdentityId::parse(actor)
                        .map_err(|_| AppError::Corrupt("event actor".into()))?,
                    payload: serde_json::from_str(&payload)
                        .map_err(|_| AppError::Corrupt("event payload".into()))?,
                    recorded_at: DateTime::parse_from_rfc3339(&recorded_at)
                        .map_err(|_| AppError::Corrupt("event recorded_at".into()))?
                        .with_timezone(&Utc),
                },
                hash,
                signature,
            };
            events.push(event);
        }
        Ok(events)
    }

    // --- operators ---

    pub fn load_operators(&self) -> Result<Vec<OperatorRow>, AppError> {
        let mut stmt = self
            .conn
            .prepare("SELECT username, user_uuid, display_name, passkeys FROM operators")?;
        let rows = stmt.query_map([], |row| {
            Ok(OperatorRow {
                username: row.get(0)?,
                user_uuid: row.get(1)?,
                display_name: row.get(2)?,
                passkeys: row.get(3)?,
            })
        })?;
        let mut operators = Vec::new();
        for row in rows {
            operators.push(row?);
        }
        Ok(operators)
    }

    pub fn save_operator(
        &self,
        username: &str,
        user_uuid: &str,
        display_name: &str,
        passkeys_json: &str,
    ) -> Result<(), AppError> {
        self.conn.execute(
            "INSERT INTO operators (username, user_uuid, display_name, passkeys)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(username) DO UPDATE SET
                user_uuid = excluded.user_uuid,
                display_name = excluded.display_name,
                passkeys = excluded.passkeys",
            params![username, user_uuid, display_name, passkeys_json],
        )?;
        Ok(())
    }

    // --- sessions ---

    pub fn save_session(&self, token: &str, username: &str) -> Result<(), AppError> {
        self.conn.execute(
            "INSERT INTO sessions (token, username) VALUES (?1, ?2)
             ON CONFLICT(token) DO UPDATE SET username = excluded.username",
            params![token, username],
        )?;
        Ok(())
    }

    pub fn load_sessions(&self) -> Result<Vec<(String, String)>, AppError> {
        let mut stmt = self.conn.prepare("SELECT token, username FROM sessions")?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        let mut sessions = Vec::new();
        for row in rows {
            sessions.push(row?);
        }
        Ok(sessions)
    }

    // --- WebAuthn challenge state ---

    pub fn save_webauthn_state(&self, key: &str, kind: &str, state: &str) -> Result<(), AppError> {
        self.conn.execute(
            "INSERT INTO webauthn_state (key, kind, state) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET kind = excluded.kind, state = excluded.state",
            params![key, kind, state],
        )?;
        Ok(())
    }

    pub fn load_webauthn_states(&self) -> Result<Vec<(String, String, String)>, AppError> {
        let mut stmt = self
            .conn
            .prepare("SELECT key, kind, state FROM webauthn_state")?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
        let mut states = Vec::new();
        for row in rows {
            states.push(row?);
        }
        Ok(states)
    }

    pub fn delete_webauthn_state(&self, key: &str) -> Result<(), AppError> {
        self.conn
            .execute("DELETE FROM webauthn_state WHERE key = ?1", params![key])?;
        Ok(())
    }

    // --- operator ↔ civil identity links ---

    pub fn save_link(&self, operator: &str, identity: &str) -> Result<(), AppError> {
        self.conn.execute(
            "INSERT INTO identity_links (operator, identity) VALUES (?1, ?2)
             ON CONFLICT(operator) DO UPDATE SET identity = excluded.identity",
            params![operator, identity],
        )?;
        Ok(())
    }

    pub fn load_links(&self) -> Result<Vec<(String, String)>, AppError> {
        let mut stmt = self
            .conn
            .prepare("SELECT operator, identity FROM identity_links")?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        let mut links = Vec::new();
        for row in rows {
            links.push(row?);
        }
        Ok(links)
    }

    // --- operator roles ---

    pub fn save_role(&self, username: &str, role: &str) -> Result<(), AppError> {
        self.conn.execute(
            "INSERT INTO operator_roles (username, role) VALUES (?1, ?2)
             ON CONFLICT(username) DO UPDATE SET role = excluded.role",
            params![username, role],
        )?;
        Ok(())
    }

    pub fn load_roles(&self) -> Result<Vec<(String, String)>, AppError> {
        let mut stmt = self
            .conn
            .prepare("SELECT username, role FROM operator_roles")?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        let mut roles = Vec::new();
        for row in rows {
            roles.push(row?);
        }
        Ok(roles)
    }
}

/// SQLite-backed [`IdentityStore`].
pub struct SqliteIdentityStore {
    conn: Connection,
}

impl SqliteIdentityStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AppError> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS identities (
                id TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                created_at TEXT NOT NULL
            );",
        )?;
        Ok(Self { conn })
    }
}

impl IdentityStore for SqliteIdentityStore {
    fn insert(&mut self, identity: Identity) -> Result<(), IdentityError> {
        if self.get(&identity.id).is_some() {
            return Err(IdentityError::AlreadyRegistered(identity.id));
        }
        self.conn
            .execute(
                "INSERT INTO identities (id, display_name, created_at) VALUES (?1, ?2, ?3)",
                params![
                    identity.id.as_str(),
                    identity.display_name,
                    identity.created_at.to_rfc3339(),
                ],
            )
            .map_err(|err| IdentityError::Storage(err.to_string()))?;
        Ok(())
    }

    fn get(&self, id: &IdentityId) -> Option<Identity> {
        let result = self.conn.query_row(
            "SELECT display_name, created_at FROM identities WHERE id = ?1",
            params![id.as_str()],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        );
        match result {
            Ok((display_name, created_at)) => {
                let created_at = DateTime::parse_from_rfc3339(&created_at)
                    .ok()?
                    .with_timezone(&Utc);
                Some(Identity {
                    id: id.clone(),
                    display_name,
                    created_at,
                })
            }
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(err) => {
                tracing::error!(%err, "identity lookup failed");
                None
            }
        }
    }

    fn list(&self) -> Vec<Identity> {
        let mut stmt = match self
            .conn
            .prepare("SELECT id, display_name, created_at FROM identities ORDER BY created_at, id")
        {
            Ok(stmt) => stmt,
            Err(err) => {
                tracing::error!(%err, "identity list prepare failed");
                return Vec::new();
            }
        };
        let rows = match stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        }) {
            Ok(rows) => rows,
            Err(err) => {
                tracing::error!(%err, "identity list query failed");
                return Vec::new();
            }
        };

        let mut identities = Vec::new();
        for row in rows {
            let Ok((id, display_name, created_at)) = row else {
                continue;
            };
            let Ok(id) = IdentityId::parse(id) else {
                continue;
            };
            let Ok(created_at) = DateTime::parse_from_rfc3339(&created_at) else {
                continue;
            };
            identities.push(Identity {
                id,
                display_name,
                created_at: created_at.with_timezone(&Utc),
            });
        }
        identities
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signing_key_is_encrypted_at_rest() {
        let path = std::env::temp_dir().join(format!("egov-key-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);

        let db = Database::open(&path).unwrap();
        let seed = [7u8; 32];
        db.save_signing_seed(seed, b"correct passphrase").unwrap();
        assert_eq!(
            db.load_signing_seed(b"correct passphrase").unwrap(),
            Some(seed)
        );
        assert_eq!(db.load_signing_seed(b"wrong passphrase").unwrap(), None);

        // The raw stored value must be an encrypted blob, never the seed itself.
        let raw: String = db
            .conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'signing_key'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(raw.contains("ciphertext"));
        assert!(!raw.contains(&hex::encode(seed)));

        let _ = std::fs::remove_file(&path);
    }
}
