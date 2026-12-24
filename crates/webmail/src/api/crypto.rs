//! Keys for OpenPGP and S/MIME in webmail.
//!
//! Signing, encrypting, decrypting and verifying all happen in the browser;
//! the server never holds a usable private key.
//!
//! - Each user picks where their own keys live: `browser` (in that
//!   browser's storage only) or `server` (here, still locked with the
//!   user's passphrase, so every device they sign in on can use them). The
//!   browser locks a key before it is stored; the server keeps what it is
//!   given and hands it back.
//! - Correspondents' public keys and certificates are kept here for every
//!   device: imported by the user, or picked up from mail they read.
//! - Everything lives in the account's own store, next to its mail index.

use std::collections::HashMap;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use rusqlite::{Connection, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{Session, Shared, blocking, internal_error};

const MAX_KEY_BYTES: usize = 256 * 1024;
/// The addresses a public key is kept for, with commas between them.
const MAX_ADDRESSES_BYTES: usize = 8 * 1024;
const MAX_PRIVATE_KEYS: i64 = 20;
const MAX_PUBLIC_KEYS: i64 = 2000;

const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS crypto_settings (
        name TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS crypto_private_keys (
        id TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        label TEXT NOT NULL,
        data TEXT NOT NULL,
        created INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS crypto_public_keys (
        id TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        address TEXT NOT NULL,
        label TEXT NOT NULL,
        data TEXT NOT NULL,
        created INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_crypto_public_keys_address ON crypto_public_keys(address);
";

/// Which key is used for an address, of those that are kept with it: the one
/// that the user agreed to last, whatever the keys say about themselves.
const USED_SCHEMA: &str = "
    CREATE TABLE crypto_used_keys (
        kind TEXT NOT NULL,
        address TEXT NOT NULL,
        id TEXT NOT NULL,
        PRIMARY KEY (kind, address)
    ) WITHOUT ROWID;
";

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/crypto", get(overview).put(save_settings))
        .route(
            "/api/crypto/keys/{id}",
            put(save_private_key).delete(delete_private_key),
        )
        .route(
            "/api/crypto/public-keys/{id}",
            put(save_public_key).delete(delete_public_key),
        )
}

fn open(
    state: &Shared,
    session: &Session,
) -> anyhow::Result<rmail_common::sqlite_pool::SqliteConnection> {
    let conn =
        rmail_common::jmap::store::open(&state.mail_root, &session.domain, &session.localpart)?;
    conn.execute_batch(SCHEMA)?;
    add_used_keys(&conn)?;
    Ok(conn)
}

/// Databases from before `crypto_used_keys` say when a key was added, so the
/// last one for an address is taken to be the one that is used.
fn add_used_keys(conn: &Connection) -> rusqlite::Result<()> {
    let missing = "SELECT NOT EXISTS (SELECT 1 FROM sqlite_master
        WHERE type = 'table' AND name = 'crypto_used_keys')";
    let is_missing = |conn: &Connection| conn.query_row(missing, [], |row| row.get::<_, bool>(0));
    if !is_missing(conn)? {
        return Ok(());
    }
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    // Another request may have been first.
    if is_missing(&tx)? {
        tx.execute_batch(USED_SCHEMA)?;
        let mut statement =
            tx.prepare("SELECT id, kind, address FROM crypto_public_keys ORDER BY created, rowid")?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let (id, kind, stored): (String, String, String) =
                (row.get(0)?, row.get(1)?, row.get(2)?);
            for address in addresses(&stored) {
                use_key(&tx, &id, &kind, address)?;
            }
        }
    }
    tx.commit()
}

/// The addresses that a key is stored with. Older versions kept a single one
/// as it was, with a comma when there was one in its quotes.
fn addresses(stored: &str) -> Vec<&str> {
    let all: Vec<_> = stored.split(',').collect();
    if all.iter().all(|one| one.contains('@')) {
        all
    } else {
        vec![stored]
    }
}

fn use_key(conn: &Connection, id: &str, kind: &str, address: &str) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO crypto_used_keys (kind, address, id) VALUES (?1, ?2, ?3)
         ON CONFLICT(kind, address) DO UPDATE SET id = excluded.id",
        params![kind, address, id],
    )
}

fn refused(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

/// Key ids are fingerprints (OpenPGP) or certificate digests (S/MIME).
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[derive(Serialize)]
struct PrivateKey {
    id: String,
    kind: String,
    label: String,
    data: String,
    created: i64,
}

#[derive(Serialize)]
struct PublicKey {
    id: String,
    kind: String,
    address: String,
    label: String,
    data: String,
    created: i64,
    /// The addresses that it is the one to use for.
    used: Vec<String>,
}

fn storage(conn: &Connection) -> anyhow::Result<Option<String>> {
    use rusqlite::OptionalExtension;
    Ok(conn
        .query_row(
            "SELECT value FROM crypto_settings WHERE name = 'storage'",
            [],
            |row| row.get(0),
        )
        .optional()?)
}

async fn overview(app: State<Shared>, headers: HeaderMap) -> Response {
    let state = app.0;
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let result = blocking(move || {
        let conn = open(&state, &session)?;
        let mut statement = conn.prepare(
            "SELECT id, kind, label, data, created FROM crypto_private_keys ORDER BY created",
        )?;
        let keys = statement
            .query_map([], |row| {
                Ok(PrivateKey {
                    id: row.get(0)?,
                    kind: row.get(1)?,
                    label: row.get(2)?,
                    data: row.get(3)?,
                    created: row.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut statement =
            conn.prepare("SELECT id, address FROM crypto_used_keys ORDER BY address")?;
        let mut used = HashMap::<String, Vec<String>>::new();
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            used.entry(row.get(0)?).or_default().push(row.get(1)?);
        }
        let mut statement = conn.prepare(
            "SELECT id, kind, address, label, data, created FROM crypto_public_keys ORDER BY address, created, rowid",
        )?;
        let public_keys = statement
            .query_map([], |row| {
                let id: String = row.get(0)?;
                Ok(PublicKey {
                    used: used.remove(&id).unwrap_or_default(),
                    id,
                    kind: row.get(1)?,
                    address: row.get(2)?,
                    label: row.get(3)?,
                    data: row.get(4)?,
                    created: row.get(5)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(json!({
            "storage": storage(&conn)?,
            "keys": keys,
            "public_keys": public_keys,
        }))
    })
    .await;
    match result {
        Ok(value) => Json(value).into_response(),
        Err(error) => internal_error(error),
    }
}

#[derive(Deserialize)]
struct Settings {
    storage: String,
}

async fn save_settings(app: State<Shared>, headers: HeaderMap, body: Bytes) -> Response {
    let state = app.0;
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let Ok(input) = serde_json::from_slice::<Settings>(&body) else {
        return refused(StatusCode::BAD_REQUEST, "invalid json");
    };
    if !matches!(input.storage.as_str(), "browser" | "server") {
        return refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            "storage is browser or server",
        );
    }
    let result = blocking(move || {
        let conn = open(&state, &session)?;
        // One step: private keys must not stay here when the rest is done.
        let tx = Transaction::new_unchecked(&conn, TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO crypto_settings (name, value) VALUES ('storage', ?1)
             ON CONFLICT(name) DO UPDATE SET value = excluded.value",
            params![input.storage],
        )?;
        // Keys kept in the browser are not left here.
        if input.storage == "browser" {
            tx.execute("DELETE FROM crypto_private_keys", [])?;
        }
        tx.commit()?;
        Ok(())
    })
    .await;
    match result {
        Ok(()) => Json(json!({ "result": "ok" })).into_response(),
        Err(error) => internal_error(error),
    }
}

#[derive(Deserialize)]
struct KeyInput {
    kind: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    address: String,
    /// Those of a public key's addresses that it is to be used for from now
    /// on, in place of any other; all of them when nothing is said.
    #[serde(default)]
    used: Option<Vec<String>>,
    data: String,
}

/// Why a key cannot be stored, if it cannot: OpenPGP keys are armored
/// blocks, S/MIME private keys PKCS#12 (base64) and certificates PEM.
fn check_key(input: &KeyInput, private: bool) -> Result<(), &'static str> {
    if input.data.len() > MAX_KEY_BYTES || input.label.chars().count() > 200 {
        return Err("the key is too large");
    }
    let looks_right = match (input.kind.as_str(), private) {
        ("pgp", true) => input.data.contains("-----BEGIN PGP PRIVATE KEY BLOCK-----"),
        ("pgp", false) => input.data.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----"),
        ("smime", true) => {
            !input.data.is_empty()
                && input
                    .data
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+/=\r\n".contains(&b))
        }
        ("smime", false) => input.data.contains("-----BEGIN CERTIFICATE-----"),
        _ => return Err("kind is pgp or smime"),
    };
    if !looks_right {
        return Err("this is not a key of that kind");
    }
    if !private {
        if input.address.len() > MAX_ADDRESSES_BYTES {
            return Err("the key is for too many addresses");
        }
        if !input.address.split(',').all(is_address) {
            return Err("a public key needs the address it is for");
        }
        let given: Vec<_> = input.address.split(',').collect();
        if let Some(used) = &input.used
            && !used.iter().all(|one| given.contains(&one.as_str()))
        {
            return Err("a public key can only be used for an address in it");
        }
    }
    Ok(())
}

/// Something with a domain, and with nothing in it that shows as anything
/// but itself: no blanks, controls or marks that turn the text around.
fn is_address(text: &str) -> bool {
    let shows = |c: char| {
        !c.is_control()
            && !c.is_whitespace()
            && !matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}'
                | '\u{e0000}'..='\u{e007f}')
    };
    text.chars().all(shows)
        && text.rsplit_once('@').is_some_and(|(name, domain)| {
            !name.is_empty()
                && !domain.starts_with('.')
                && !domain.ends_with('.')
                && domain.chars().any(char::is_alphanumeric)
        })
}

async fn save_private_key(
    app: State<Shared>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    save_key(app.0, headers, id, body, true).await
}

async fn save_public_key(
    app: State<Shared>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    save_key(app.0, headers, id, body, false).await
}

async fn save_key(
    state: Shared,
    headers: HeaderMap,
    id: String,
    body: Bytes,
    private: bool,
) -> Response {
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let Ok(input) = serde_json::from_slice::<KeyInput>(&body) else {
        return refused(StatusCode::BAD_REQUEST, "invalid json");
    };
    if !valid_id(&id) {
        return refused(StatusCode::UNPROCESSABLE_ENTITY, "not a key id");
    }
    if let Err(message) = check_key(&input, private) {
        return refused(StatusCode::UNPROCESSABLE_ENTITY, message);
    }
    let result = blocking(move || {
        let conn = open(&state, &session)?;
        let now = chrono::Utc::now().timestamp();
        if private {
            if storage(&conn)?.as_deref() != Some("server") {
                return Ok(Err("keys are kept in the browser; choose server storage first"));
            }
            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM crypto_private_keys WHERE id != ?1",
                params![id],
                |row| row.get(0),
            )?;
            if count >= MAX_PRIVATE_KEYS {
                return Ok(Err("too many keys"));
            }
            conn.execute(
                "INSERT INTO crypto_private_keys (id, kind, label, data, created) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(id) DO UPDATE SET kind = excluded.kind, label = excluded.label, data = excluded.data",
                params![id, input.kind, input.label.trim(), input.data, now],
            )?;
        } else {
            let address = input.address.to_ascii_lowercase();
            let used = match input.used {
                Some(used) => used.join(",").to_ascii_lowercase(),
                None => address.clone(),
            };
            let conn = Transaction::new_unchecked(&conn, TransactionBehavior::Immediate)?;
            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM crypto_public_keys WHERE id != ?1",
                params![id],
                |row| row.get(0),
            )?;
            if count >= MAX_PUBLIC_KEYS {
                return Ok(Err("too many keys"));
            }
            conn.execute(
                "INSERT INTO crypto_public_keys (id, kind, address, label, data, created) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(id) DO UPDATE SET kind = excluded.kind, address = excluded.address,
                     label = excluded.label, data = excluded.data",
                params![
                    id,
                    input.kind,
                    address,
                    input.label.trim(),
                    input.data,
                    now
                ],
            )?;
            let given: Vec<_> = address.split(',').collect();
            let mut statement =
                conn.prepare("SELECT kind, address FROM crypto_used_keys WHERE id = ?1")?;
            let before = statement
                .query_map(params![id], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<Vec<(String, String)>>>()?;
            for (kind, address) in before {
                if kind != input.kind || !given.contains(&address.as_str()) {
                    conn.execute(
                        "DELETE FROM crypto_used_keys WHERE kind = ?1 AND address = ?2",
                        params![kind, address],
                    )?;
                }
            }
            for address in used.split(',').filter(|one| !one.is_empty()) {
                use_key(&conn, &id, &input.kind, address)?;
            }
            drop(statement);
            conn.commit()?;
        }
        Ok(Ok(()))
    })
    .await;
    match result {
        Ok(Ok(())) => Json(json!({ "result": "ok" })).into_response(),
        Ok(Err(message)) => refused(StatusCode::CONFLICT, message),
        Err(error) => internal_error(error),
    }
}

async fn delete_private_key(
    app: State<Shared>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    delete_key(app.0, headers, id, "crypto_private_keys").await
}

async fn delete_public_key(
    app: State<Shared>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    delete_key(app.0, headers, id, "crypto_public_keys").await
}

async fn delete_key(
    state: Shared,
    headers: HeaderMap,
    id: String,
    table: &'static str,
) -> Response {
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let result = blocking(move || {
        let conn = open(&state, &session)?;
        let tx = Transaction::new_unchecked(&conn, TransactionBehavior::Immediate)?;
        let deleted = tx.execute(&format!("DELETE FROM {table} WHERE id = ?1"), params![id])?;
        if table == "crypto_public_keys" {
            // No other one takes its place before the user chooses it.
            tx.execute("DELETE FROM crypto_used_keys WHERE id = ?1", params![id])?;
        }
        tx.commit()?;
        Ok(deleted)
    })
    .await;
    match result {
        Ok(0) => StatusCode::NOT_FOUND.into_response(),
        Ok(_) => Json(json!({ "result": "ok" })).into_response(),
        Err(error) => internal_error(error),
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{req, route, state};
    use super::super::{SESSION_COOKIE, sign_session};
    use serde_json::{Value, json};

    #[tokio::test]
    async fn keys_are_kept_where_the_user_chose() {
        let td = tempfile::tempdir().unwrap();
        let state = state(&td);
        rmail_common::imap_state::init_account(&state.mail_root, "example.test", "user").unwrap();
        let cookie = Some(format!(
            "{SESSION_COOKIE}={}",
            sign_session(&state, "user@example.test")
        ));
        let call = |method: &'static str, path: &'static str, body: Value| {
            let (state, cookie) = (state.clone(), cookie.clone());
            async move {
                let response = route(
                    req(method, path, body.to_string().as_bytes(), cookie),
                    &state,
                )
                .await;
                (
                    response.status,
                    serde_json::from_slice::<Value>(&response.body).unwrap_or(Value::Null),
                )
            }
        };
        let private = json!({"kind": "pgp", "label": "Me", "data": "-----BEGIN PGP PRIVATE KEY BLOCK-----\nx\n-----END PGP PRIVATE KEY BLOCK-----"});
        let (status, _) = call("PUT", "/api/crypto/keys/ABCD", private.clone()).await;
        assert_eq!(status, 409, "browser storage is the default");
        assert_eq!(
            call("PUT", "/api/crypto", json!({"storage": "server"}))
                .await
                .0,
            200
        );
        assert_eq!(call("PUT", "/api/crypto/keys/ABCD", private).await.0, 200);
        let wrong = json!({"kind": "pgp", "data": "-----BEGIN PGP PUBLIC KEY BLOCK-----"});
        assert_eq!(call("PUT", "/api/crypto/keys/EF01", wrong).await.0, 422);
        assert_eq!(
            call("PUT", "/api/crypto/keys/bad%20id", json!({})).await.0,
            400
        );
        let public = json!({"kind": "smime", "address": "Ann@X.test", "data": "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----"});
        assert_eq!(
            call("PUT", "/api/crypto/public-keys/c1", public).await.0,
            200
        );
        let (_, overview) = call("GET", "/api/crypto", Value::Null).await;
        assert_eq!(overview["storage"], "server");
        assert_eq!(overview["keys"][0]["id"], "ABCD");
        assert_eq!(overview["public_keys"][0]["address"], "ann@x.test");

        // A certificate can be for several addresses, which are all kept.
        let several = |address: &str| json!({"kind": "smime", "address": address, "data": "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----"});
        for refused in ["ann@x.test,", "ann@x.test,ann", "ann@x.test, a@y.test", ","] {
            let (status, _) = call("PUT", "/api/crypto/public-keys/c1", several(refused)).await;
            assert_eq!(status, 422, "{refused}");
        }
        let long = "ann@x.test,".repeat(1000) + "ann@x.test";
        let (status, _) = call("PUT", "/api/crypto/public-keys/c1", several(&long)).await;
        assert_eq!(status, 422);
        let both = several("Ann@X.test,ann@home.test");
        let (status, _) = call("PUT", "/api/crypto/public-keys/c1", both).await;
        assert_eq!(status, 200);
        let (_, overview) = call("GET", "/api/crypto", Value::Null).await;
        assert_eq!(
            overview["public_keys"][0]["address"],
            "ann@x.test,ann@home.test"
        );

        assert_eq!(
            overview["public_keys"][0]["used"],
            json!(["ann@home.test", "ann@x.test"])
        );
        for refused in [
            "@x.test",
            "ann@",
            "ann@.",
            "ann@.x.test",
            "ann@x.test.",
            "ann@x\u{0}.test",
            "ann\u{9}@x.test",
            "ann@x.test\u{202e}",
            "a\u{200b}nn@x.test",
            "ann@x.test\u{a0}",
        ] {
            let (status, answer) =
                call("PUT", "/api/crypto/public-keys/c1", several(refused)).await;
            assert_eq!(status, 422, "{refused:?}");
            assert_eq!(answer["error"], "a public key needs the address it is for");
        }
        let (_, answer) = call("PUT", "/api/crypto/public-keys/c1", several(&long)).await;
        assert_eq!(answer["error"], "the key is for too many addresses");

        // Of several for an address the one that was agreed to last is used.
        let using = |address: &str, used: &[&str]| {
            let mut key = several(address);
            key["used"] = json!(used);
            key
        };
        let used = |overview: &Value| -> Vec<(String, Value)> {
            let keys = overview["public_keys"].as_array().unwrap();
            let mut all: Vec<_> = keys
                .iter()
                .map(|key| (key["id"].as_str().unwrap().to_string(), key["used"].clone()))
                .collect();
            all.sort_by(|a, b| a.0.cmp(&b.0));
            all
        };
        let wrong = using("ann@x.test", &["bob@x.test"]);
        let (status, _) = call("PUT", "/api/crypto/public-keys/c2", wrong).await;
        assert_eq!(status, 422);
        let one = using("ann@x.test,ann@home.test", &["ann@x.test"]);
        let (status, _) = call("PUT", "/api/crypto/public-keys/c2", one).await;
        assert_eq!(status, 200);
        let (_, overview) = call("GET", "/api/crypto", Value::Null).await;
        let both = [
            ("c1".to_string(), json!(["ann@home.test"])),
            ("c2".to_string(), json!(["ann@x.test"])),
        ];
        assert_eq!(used(&overview), both);
        // An address that is not in it any more is not one to use it for.
        let (status, _) = call(
            "PUT",
            "/api/crypto/public-keys/c1",
            using("ann@x.test", &[]),
        )
        .await;
        assert_eq!(status, 200);
        let (_, overview) = call("GET", "/api/crypto", Value::Null).await;
        assert_eq!(used(&overview)[0].1, json!([]));
        // Without the one in use there is none, until the user chooses.
        let (status, _) = call("DELETE", "/api/crypto/public-keys/c2", Value::Null).await;
        assert_eq!(status, 200);
        let (_, overview) = call("GET", "/api/crypto", Value::Null).await;
        assert_eq!(used(&overview), [("c1".to_string(), json!([]))]);

        // Moving keys to the browser removes them here.
        assert_eq!(
            call("PUT", "/api/crypto", json!({"storage": "browser"}))
                .await
                .0,
            200
        );
        let (_, overview) = call("GET", "/api/crypto", Value::Null).await;
        assert_eq!(overview["keys"], json!([]));
        assert_eq!(
            call("DELETE", "/api/crypto/public-keys/c1", Value::Null)
                .await
                .0,
            200
        );
        assert_eq!(
            call("DELETE", "/api/crypto/public-keys/c1", Value::Null)
                .await
                .0,
            404
        );
    }

    #[test]
    fn older_databases_use_the_key_added_last() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(super::SCHEMA).unwrap();
        let add = |id: &str, kind: &str, address: &str, created: i64| {
            conn.execute(
                "INSERT INTO crypto_public_keys VALUES (?1, ?2, ?3, '', '', ?4)",
                rusqlite::params![id, kind, address, created],
            )
            .unwrap();
        };
        add("new", "smime", "ann@x.test", 20);
        add("old", "smime", "ann@x.test,ann@home.test", 10);
        add("one", "pgp", "ann@x.test", 5);
        add("two", "pgp", "ann@x.test", 5);
        add("odd", "pgp", "\"a,b\"@x.test", 5);
        super::add_used_keys(&conn).unwrap();
        let read = || {
            let mut statement = conn
                .prepare("SELECT kind, address, id FROM crypto_used_keys ORDER BY kind, address")
                .unwrap();
            let rows = statement.query_map([], |row| {
                Ok([0, 1, 2].map(|at| row.get::<_, String>(at).unwrap()))
            });
            rows.unwrap().map(Result::unwrap).collect::<Vec<_>>()
        };
        let expected = [
            ["pgp", "\"a,b\"@x.test", "odd"],
            ["pgp", "ann@x.test", "two"],
            ["smime", "ann@home.test", "old"],
            ["smime", "ann@x.test", "new"],
        ];
        assert_eq!(read(), expected);
        // Once only: what the user has chosen since stays.
        super::use_key(&conn, "old", "smime", "ann@x.test").unwrap();
        super::add_used_keys(&conn).unwrap();
        assert_eq!(read()[3][2], "old");
        // Nor is one chosen for an address that is left without.
        conn.execute("DELETE FROM crypto_used_keys WHERE id = 'old'", [])
            .unwrap();
        super::add_used_keys(&conn).unwrap();
        assert_eq!(read(), expected[..2]);
    }
}
