//! Persistent storage (SQLite) for identities, the signed event log, the
//! platform signing key, and operator passkeys. Used when the server runs with
//! a database path; the in-memory backends remain available for tests.

use std::path::Path;

use chrono::{DateTime, Utc};
use egov_core::event_log::{EventBody, SignedEvent};
use egov_core::identity::{Identity, IdentityError, IdentityId, IdentityStore};
use rusqlite::{Connection, params};

use crate::AppError;

/// A persisted operator row (passkeys stored as a JSON array).
#[derive(Debug, Clone)]
pub struct OperatorRow {
    pub username: String,
    pub user_uuid: String,
    pub display_name: String,
    pub passkeys: String,
}

/// Persistent storage for events, operators, and platform metadata (signing key).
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
            "#,
        )
    }

    pub fn load_signing_seed(&self) -> Result<Option<[u8; 32]>, AppError> {
        let mut stmt = self
            .conn
            .prepare("SELECT value FROM meta WHERE key = 'signing_key_seed'")?;
        let mut rows = stmt.query([])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let value: String = row.get(0)?;
        let bytes = hex::decode(value).map_err(|_| AppError::Corrupt("signing_key_seed".into()))?;
        let seed: [u8; 32] = bytes
            .try_into()
            .map_err(|_| AppError::Corrupt("signing_key_seed".into()))?;
        Ok(Some(seed))
    }

    pub fn save_signing_seed(&self, seed: [u8; 32]) -> Result<(), AppError> {
        self.conn.execute(
            "INSERT INTO meta (key, value) VALUES ('signing_key_seed', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![hex::encode(seed)],
        )?;
        Ok(())
    }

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
