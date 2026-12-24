//! What each device has been sent, per account (`rmail-eas.sqlite` in the
//! account directory): stable folder ids, the folder list and, per folder,
//! the messages and flags last sent under each sync key. A sync key moves
//! on with every response; the previous one is kept, so a device that lost
//! a response can ask again.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};

/// What a device was sent of one folder: UID -> flags it was told
/// (`S` read, `F` flagged).
pub type Snapshot = BTreeMap<u64, String>;

/// A device's folder list: id -> (parent id, name, type).
pub type FolderList = BTreeMap<String, (String, String, u8)>;

const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS folder_ids (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE
    );
    CREATE TABLE IF NOT EXISTS devices (
        device_id TEXT PRIMARY KEY,
        device_type TEXT NOT NULL DEFAULT '',
        policy_key TEXT NOT NULL DEFAULT '',
        folder_key INTEGER NOT NULL DEFAULT 0,
        folders TEXT NOT NULL DEFAULT '{}',
        last_sync BLOB,
        ping_folders TEXT NOT NULL DEFAULT '[]',
        ping_interval INTEGER NOT NULL DEFAULT 0,
        last_seen INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS sync_state (
        device_id TEXT NOT NULL,
        collection TEXT NOT NULL,
        sync_key INTEGER NOT NULL,
        snapshot TEXT NOT NULL,
        prev_key INTEGER NOT NULL DEFAULT -1,
        prev_snapshot TEXT NOT NULL DEFAULT '{}',
        filter INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (device_id, collection)
    );
    CREATE TABLE IF NOT EXISTS sent_messages (
        device_id TEXT NOT NULL,
        client_id TEXT NOT NULL,
        digest BLOB NOT NULL,
        claim INTEGER NOT NULL,
        sent INTEGER NOT NULL DEFAULT 0,
        at INTEGER NOT NULL,
        PRIMARY KEY (device_id, client_id, digest)
    );
";

/// How many sent messages are remembered per device, and for how long
/// (seconds): a device that got no answer sends its message again, maybe
/// only once it is back in reach.
const MAX_SENT: i64 = 100;
const SENT_LIFETIME: i64 = 7 * 86_400;

/// When a message still being sent counts as given up (the server stopped
/// in the middle); a submission times out well before.
const SENDING_LIFETIME: i64 = 5 * 60;

/// The directory has to be there: made here, it would stand in the place of
/// a removed account's.
pub fn open(account_dir: &Path) -> Result<Connection> {
    let conn = Connection::open(account_dir.join("rmail-eas.sqlite"))?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    conn.execute_batch(SCHEMA)?;
    Ok(conn)
}

/// The id a folder is known by to devices (kept across restarts).
pub fn folder_id(conn: &Connection, name: &str) -> Result<String> {
    let known = || {
        conn.query_row(
            "SELECT id FROM folder_ids WHERE name = ?1",
            params![name],
            |row| row.get::<_, i64>(0),
        )
        .optional()
    };
    // Looked for first: an insert waits for other writers, even one that
    // finds the name there.
    let id = match known()? {
        Some(id) => id,
        None => {
            conn.execute(
                "INSERT OR IGNORE INTO folder_ids (name) VALUES (?1)",
                params![name],
            )?;
            known()?.context("the folder's id was not kept")?
        }
    };
    Ok(id.to_string())
}

pub fn folder_name(conn: &Connection, id: &str) -> Result<Option<String>> {
    let Ok(id) = id.parse::<i64>() else {
        return Ok(None);
    };
    Ok(conn
        .query_row(
            "SELECT name FROM folder_ids WHERE id = ?1",
            params![id],
            |row| row.get(0),
        )
        .optional()?)
}

/// After a rename the new name takes the old id, so devices keep it.
pub fn rename_folder(conn: &Connection, from: &str, to: &str) -> Result<()> {
    // Subfolders move with their parent and keep their ids too.
    conn.execute(
        "UPDATE folder_ids SET name = ?2 || substr(name, length(?1) + 1)
         WHERE name = ?1 OR substr(name, 1, length(?1) + 1) = ?1 || '/'",
        params![from, to],
    )?;
    Ok(())
}

pub fn touch_device(conn: &Connection, device: &str, device_type: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO devices (device_id, device_type, last_seen) VALUES (?1, ?2, strftime('%s','now'))
         ON CONFLICT(device_id) DO UPDATE SET device_type = excluded.device_type, last_seen = excluded.last_seen",
        params![device, device_type],
    )?;
    Ok(())
}

/// The folder list a device holds: (key, id -> [parent, name, type]).
pub fn folders(conn: &Connection, device: &str) -> Result<(i64, FolderList)> {
    let (key, folders): (i64, String) = conn.query_row(
        "SELECT folder_key, folders FROM devices WHERE device_id = ?1",
        params![device],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    Ok((key, serde_json::from_str(&folders).unwrap_or_default()))
}

pub fn set_folders(conn: &Connection, device: &str, key: i64, folders: &FolderList) -> Result<()> {
    conn.execute(
        "UPDATE devices SET folder_key = ?2, folders = ?3 WHERE device_id = ?1",
        params![device, key, serde_json::to_string(folders)?],
    )?;
    Ok(())
}

pub fn set_policy_key(conn: &Connection, device: &str, key: &str) -> Result<()> {
    conn.execute(
        "UPDATE devices SET policy_key = ?2 WHERE device_id = ?1",
        params![device, key],
    )?;
    Ok(())
}

/// The last full Sync request, for a device that sends an empty one.
pub fn last_sync(conn: &Connection, device: &str) -> Result<Option<Vec<u8>>> {
    Ok(conn
        .query_row(
            "SELECT last_sync FROM devices WHERE device_id = ?1",
            params![device],
            |row| row.get(0),
        )
        .optional()?
        .flatten())
}

pub fn set_last_sync(conn: &Connection, device: &str, request: &[u8]) -> Result<()> {
    conn.execute(
        "UPDATE devices SET last_sync = ?2 WHERE device_id = ?1",
        params![device, request],
    )?;
    Ok(())
}

pub fn ping(conn: &Connection, device: &str) -> Result<(Vec<String>, u64)> {
    let (folders, interval): (String, i64) = conn.query_row(
        "SELECT ping_folders, ping_interval FROM devices WHERE device_id = ?1",
        params![device],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    Ok((
        serde_json::from_str(&folders).unwrap_or_default(),
        interval.max(0) as u64,
    ))
}

pub fn set_ping(conn: &Connection, device: &str, folders: &[String], interval: u64) -> Result<()> {
    conn.execute(
        "UPDATE devices SET ping_folders = ?2, ping_interval = ?3 WHERE device_id = ?1",
        params![device, serde_json::to_string(folders)?, interval as i64],
    )?;
    Ok(())
}

/// A collection's sync state: (key, snapshot, previous key, its snapshot, filter).
pub struct SyncState {
    pub key: i64,
    pub snapshot: Snapshot,
    pub prev_key: i64,
    pub prev_snapshot: Snapshot,
    pub filter: i64,
}

pub fn sync_state(conn: &Connection, device: &str, collection: &str) -> Result<Option<SyncState>> {
    Ok(conn
        .query_row(
            "SELECT sync_key, snapshot, prev_key, prev_snapshot, filter FROM sync_state
             WHERE device_id = ?1 AND collection = ?2",
            params![device, collection],
            |row| {
                Ok(SyncState {
                    key: row.get(0)?,
                    snapshot: serde_json::from_str(&row.get::<_, String>(1)?).unwrap_or_default(),
                    prev_key: row.get(2)?,
                    prev_snapshot: serde_json::from_str(&row.get::<_, String>(3)?)
                        .unwrap_or_default(),
                    filter: row.get(4)?,
                })
            },
        )
        .optional()?)
}

/// Move a collection on to `key` with `snapshot`, keeping `prev` (the key
/// the device just used, with what it then had) for a repeat.
pub fn save_sync(
    conn: &Connection,
    device: &str,
    collection: &str,
    key: i64,
    snapshot: &Snapshot,
    prev: Option<(i64, &Snapshot)>,
    filter: i64,
) -> Result<()> {
    let (prev_key, prev_snapshot) = prev.map_or((-1, String::from("{}")), |(k, s)| {
        (k, serde_json::to_string(s).unwrap_or_default())
    });
    conn.execute(
        "INSERT INTO sync_state (device_id, collection, sync_key, snapshot, prev_key, prev_snapshot, filter)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(device_id, collection) DO UPDATE SET sync_key = excluded.sync_key, snapshot = excluded.snapshot,
             prev_key = excluded.prev_key, prev_snapshot = excluded.prev_snapshot, filter = excluded.filter",
        params![device, collection, key, serde_json::to_string(snapshot)?, prev_key, prev_snapshot, filter],
    )?;
    Ok(())
}

/// What became of the message a device calls by a ClientId.
pub enum Claim {
    /// It is the caller's to send.
    Send(Box<Sending>),
    /// Another request is sending it right now.
    Underway,
    Sent,
}

/// A message being sent. Unless it is reported as sent, the device may send
/// it again.
pub struct Sending {
    conn: Connection,
    device: String,
    client_id: String,
    digest: [u8; 32],
    /// Tells this claim from a later one on the same message.
    claim: i64,
    sent: bool,
}

/// Take the message `client_id` of a device to send it. Of requests that
/// come at once, one gets it. Another message, by its `digest`, is one of its
/// own: a device that uses an id twice would otherwise lose the second.
pub fn claim_message(
    conn: Connection,
    device: &str,
    client_id: &str,
    digest: [u8; 32],
    now: i64,
) -> Result<Claim> {
    let transaction =
        rusqlite::Transaction::new_unchecked(&conn, rusqlite::TransactionBehavior::Immediate)?;
    transaction.execute(
        "DELETE FROM sent_messages WHERE at <= CASE sent WHEN 0 THEN ?1 ELSE ?2 END",
        params![now - SENDING_LIFETIME, now - SENT_LIFETIME],
    )?;
    let known: Option<bool> = transaction
        .query_row(
            "SELECT sent FROM sent_messages
             WHERE device_id = ?1 AND client_id = ?2 AND digest = ?3",
            params![device, client_id, digest],
            |row| row.get(0),
        )
        .optional()?;
    let claim = rand::random::<i64>();
    if known.is_none() {
        transaction.execute(
            "DELETE FROM sent_messages WHERE sent = 1 AND device_id = ?1 AND rowid NOT IN (
                 SELECT rowid FROM sent_messages WHERE sent = 1 AND device_id = ?1
                 ORDER BY at DESC, rowid DESC LIMIT ?2)",
            params![device, MAX_SENT - 1],
        )?;
        transaction.execute(
            "INSERT INTO sent_messages (device_id, client_id, digest, claim, at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![device, client_id, digest, claim, now],
        )?;
    }
    transaction.commit()?;
    Ok(match known {
        Some(true) => Claim::Sent,
        Some(false) => Claim::Underway,
        None => Claim::Send(Box::new(Sending {
            conn,
            device: device.to_string(),
            client_id: client_id.to_string(),
            digest,
            claim,
            sent: false,
        })),
    })
}

impl Sending {
    /// Whether the account was removed while the message was on its way,
    /// which can take minutes. Its records went with it, and are not written
    /// to any more: another account may have its own at that path.
    fn account_removed(&self) -> bool {
        rmail_common::sqlite_pool::file_replaced(&self.conn)
    }

    /// The message is out, whether or not that can be written down.
    pub fn sent(mut self, now: i64) -> Result<()> {
        self.sent = true;
        if self.account_removed() {
            return Ok(());
        }
        self.conn.execute(
            "INSERT INTO sent_messages (device_id, client_id, digest, claim, sent, at)
             VALUES (?1, ?2, ?3, ?4, 1, ?5)
             ON CONFLICT(device_id, client_id, digest) DO UPDATE SET sent = 1, at = excluded.at",
            params![self.device, self.client_id, self.digest, self.claim, now],
        )?;
        Ok(())
    }
}

impl Drop for Sending {
    fn drop(&mut self) {
        if self.sent || self.account_removed() {
            return;
        }
        // Left behind, it would run out by itself.
        let _ = self.conn.execute(
            "DELETE FROM sent_messages
             WHERE device_id = ?1 AND client_id = ?2 AND digest = ?3 AND claim = ?4 AND sent = 0",
            params![self.device, self.client_id, self.digest, self.claim],
        );
    }
}

/// Forget a device's state for collections it no longer has.
pub fn forget_collection(conn: &Connection, device: &str, collection: &str) -> Result<()> {
    conn.execute(
        "DELETE FROM sync_state WHERE device_id = ?1 AND collection = ?2",
        params![device, collection],
    )?;
    Ok(())
}

/// A contacts or calendar collection's state: (key, items, previous key,
/// its items), items being ServerId -> ETag.
pub type ItemsState = (i64, Items, i64, Items);
pub type Items = BTreeMap<String, String>;

pub fn items_state(
    conn: &Connection,
    device: &str,
    collection: &str,
) -> Result<Option<ItemsState>> {
    Ok(conn
        .query_row(
            "SELECT sync_key, snapshot, prev_key, prev_snapshot FROM sync_state
             WHERE device_id = ?1 AND collection = ?2",
            params![device, collection],
            |row| {
                Ok((
                    row.get(0)?,
                    serde_json::from_str(&row.get::<_, String>(1)?).unwrap_or_default(),
                    row.get(2)?,
                    serde_json::from_str(&row.get::<_, String>(3)?).unwrap_or_default(),
                ))
            },
        )
        .optional()?)
}

pub fn save_items(
    conn: &Connection,
    device: &str,
    collection: &str,
    key: i64,
    items: &Items,
    prev: Option<(i64, &Items)>,
) -> Result<()> {
    let (prev_key, prev_items) = prev.map_or((-1, String::from("{}")), |(k, s)| {
        (k, serde_json::to_string(s).unwrap_or_default())
    });
    conn.execute(
        "INSERT INTO sync_state (device_id, collection, sync_key, snapshot, prev_key, prev_snapshot, filter)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0)
         ON CONFLICT(device_id, collection) DO UPDATE SET sync_key = excluded.sync_key, snapshot = excluded.snapshot,
             prev_key = excluded.prev_key, prev_snapshot = excluded.prev_snapshot",
        params![device, collection, key, serde_json::to_string(items)?, prev_key, prev_items],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_is_sent_once_and_remembered_for_a_while() {
        let td = tempfile::tempdir().unwrap();
        let claim = |device: &str, id: &str, now: i64| {
            claim_message(open(td.path()).unwrap(), device, id, [1; 32], now).unwrap()
        };
        let Claim::Send(sending) = claim("phone", "1", 0) else {
            panic!("new");
        };
        assert!(matches!(claim("phone", "1", 1), Claim::Underway));
        assert!(matches!(claim("tablet", "1", 1), Claim::Send(_)));
        // One that failed may be sent again.
        drop(sending);
        let Claim::Send(sending) = claim("phone", "1", 2) else {
            panic!("free again");
        };
        // The server stopped in the middle; the late one does not take the
        // claim of the one that came after.
        let Claim::Send(second) = claim("phone", "1", 2 + SENDING_LIFETIME) else {
            panic!("given up");
        };
        drop(sending);
        let now = 3 + SENDING_LIFETIME;
        assert!(matches!(claim("phone", "1", now), Claim::Underway));
        second.sent(now).unwrap();
        assert!(matches!(claim("phone", "1", now), Claim::Sent));
        assert!(matches!(
            claim("phone", "1", now + SENT_LIFETIME - 1),
            Claim::Sent
        ));

        // The newest are kept.
        for id in 2..=MAX_SENT + 20 {
            let Claim::Send(sending) = claim("phone", &id.to_string(), now) else {
                panic!("{id} is new");
            };
            sending.sent(now + id).unwrap();
        }
        let count: i64 = open(td.path())
            .unwrap()
            .query_row("SELECT count(*) FROM sent_messages", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, MAX_SENT);
        assert!(matches!(claim("phone", "1", now), Claim::Send(_)));
        assert!(matches!(
            claim("phone", &(MAX_SENT + 20).to_string(), now),
            Claim::Sent
        ));
        assert!(matches!(
            claim("phone", "50", now + 50 + SENT_LIFETIME),
            Claim::Send(_)
        ));
    }
}
