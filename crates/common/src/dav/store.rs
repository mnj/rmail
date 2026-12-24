//! Calendars and address books in each account's state database.
//!
//! - `dav_collections`: one row per calendar or address book. `sync_seq`
//!   counts the collection's changes; it is the CalDAV `getctag` and the
//!   number in its RFC 6578 sync token.
//! - `dav_objects`: one row per calendar object or vCard, stored as sent so
//!   its ETag stays stable. A deleted object stays as a tombstone so
//!   `sync-collection` can report it; tombstones older than 90 days are
//!   forgotten and older sync tokens then answer `valid-sync-token`.
//! - Scheduling (RFC 6638): objects the account organizes or attends carry
//!   a schedule tag; the schedule inbox is a hidden collection of kind
//!   `schedule-inbox` holding the scheduling messages delivered to the
//!   account, which may share UIDs.

use anyhow::{Result, bail};
use rusqlite::{Connection, OptionalExtension, params};

use super::text;

const TOMBSTONE_SECONDS: i64 = 90 * 24 * 60 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Calendar,
    AddressBook,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Kind::Calendar => "calendar",
            Kind::AddressBook => "addressbook",
        }
    }
}

pub(crate) fn ensure_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS dav_collections(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT NOT NULL,
            name TEXT NOT NULL,
            displayname TEXT,
            description TEXT,
            color TEXT,
            sort_order TEXT,
            timezone TEXT,
            components TEXT,
            sync_seq INTEGER NOT NULL DEFAULT 1,
            min_seq INTEGER NOT NULL DEFAULT 0,
            UNIQUE(kind, name)
        );
        CREATE TABLE IF NOT EXISTS dav_objects(
            collection_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            uid TEXT,
            etag TEXT NOT NULL,
            data TEXT NOT NULL,
            component TEXT,
            start_at INTEGER,
            end_at INTEGER,
            modseq INTEGER NOT NULL,
            modified INTEGER NOT NULL,
            deleted INTEGER NOT NULL DEFAULT 0,
            schedule_tag TEXT,
            PRIMARY KEY(collection_id, name),
            FOREIGN KEY(collection_id) REFERENCES dav_collections(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_dav_objects_uid ON dav_objects(collection_id, uid);
        CREATE INDEX IF NOT EXISTS idx_dav_objects_modseq ON dav_objects(collection_id, modseq);
        ",
    )?;
    // Databases from before scheduling lack the schedule tag.
    let has_schedule_tag = conn
        .prepare("SELECT 1 FROM pragma_table_info('dav_objects') WHERE name = 'schedule_tag'")?
        .exists([])?;
    if !has_schedule_tag {
        conn.execute_batch("ALTER TABLE dav_objects ADD COLUMN schedule_tag TEXT")?;
    }
    // Databases from before JMAP contacts lack the sequence an object was
    // created at; theirs count as created before any state a client holds.
    let has_created_seq = conn
        .prepare("SELECT 1 FROM pragma_table_info('dav_objects') WHERE name = 'created_seq'")?
        .exists([])?;
    if !has_created_seq {
        conn.execute_batch(
            "ALTER TABLE dav_objects ADD COLUMN created_seq INTEGER NOT NULL DEFAULT 0",
        )?;
    }
    // Databases from before server-filled collections lack the marker;
    // the subscriptions they hold were made by the server.
    let has_managed = conn
        .prepare("SELECT 1 FROM pragma_table_info('dav_collections') WHERE name = 'managed'")?
        .exists([])?;
    if !has_managed {
        conn.execute_batch(
            "ALTER TABLE dav_collections ADD COLUMN managed INTEGER NOT NULL DEFAULT 0",
        )?;
        let has_subscriptions = conn
            .prepare(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'dav_subscriptions'",
            )?
            .exists([])?;
        if has_subscriptions {
            conn.execute_batch(
                "UPDATE dav_collections SET managed = 1 WHERE id IN (SELECT collection_id FROM dav_subscriptions)",
            )?;
        }
    }
    // Databases from before calendars could be left out of free-busy lack
    // the choice; every calendar counted then.
    let has_transp = conn
        .prepare("SELECT 1 FROM pragma_table_info('dav_collections') WHERE name = 'transp'")?
        .exists([])?;
    if !has_transp {
        conn.execute_batch("ALTER TABLE dav_collections ADD COLUMN transp TEXT")?;
    }
    super::order::ensure_schema(conn)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Collection {
    pub id: i64,
    pub kind: Kind,
    pub name: String,
    pub displayname: Option<String>,
    pub description: Option<String>,
    pub color: Option<String>,
    pub sort_order: Option<String>,
    pub timezone: Option<String>,
    /// Calendar component types (`VEVENT`, `VTODO`, ...); empty for address
    /// books.
    pub components: Vec<String>,
    pub sync_seq: i64,
    pub min_seq: i64,
    /// The schedule inbox (RFC 6638 2.2), not a calendar of the user's.
    pub inbox: bool,
    /// Filled by the server (a calendar subscription or the directory), so
    /// neither CalDAV/CardDAV clients nor webmail may change it.
    pub managed: bool,
    /// The calendar's events do not make its owner busy (RFC 6638 9.1,
    /// `schedule-calendar-transp`).
    pub transparent: bool,
}

impl Collection {
    /// The RFC 6578 sync token (a URI). It names the collection too: ids
    /// are never reused, so a token from a deleted collection at the same
    /// URL is refused instead of hiding the difference.
    pub fn sync_token(&self) -> String {
        format!("https://rmail.invalid/sync/{}/{}", self.id, self.sync_seq)
    }
}

/// The sequence number a sync token names, if it is `collection`'s.
pub fn parse_sync_token(collection: &Collection, token: &str) -> Option<i64> {
    let (id, seq) = token
        .strip_prefix("https://rmail.invalid/sync/")?
        .split_once('/')?;
    if id.parse::<i64>().ok()? != collection.id {
        return None;
    }
    seq.parse().ok()
}

/// A write transaction that takes the database lock at once, so checks
/// made inside it (UID conflicts, existence) still hold at commit.
pub fn write_transaction(conn: &Connection) -> Result<rusqlite::Transaction<'_>> {
    Ok(rusqlite::Transaction::new_unchecked(
        conn,
        rusqlite::TransactionBehavior::Immediate,
    )?)
}

fn row_to_collection(row: &rusqlite::Row<'_>) -> rusqlite::Result<Collection> {
    let kind: String = row.get(1)?;
    let components: Option<String> = row.get(8)?;
    Ok(Collection {
        id: row.get(0)?,
        kind: if kind == "addressbook" {
            Kind::AddressBook
        } else {
            Kind::Calendar
        },
        name: row.get(2)?,
        displayname: row.get(3)?,
        description: row.get(4)?,
        color: row.get(5)?,
        sort_order: row.get(6)?,
        timezone: row.get(7)?,
        components: components
            .unwrap_or_default()
            .split(',')
            .filter(|c| !c.is_empty())
            .map(str::to_string)
            .collect(),
        sync_seq: row.get(9)?,
        min_seq: row.get(10)?,
        inbox: kind == INBOX_KIND,
        managed: row.get::<_, i64>(11)? != 0,
        transparent: row.get::<_, Option<String>>(12)?.as_deref() == Some(TRANSPARENT),
    })
}

/// The `kind` of the schedule inbox row; `collections` never lists it.
const INBOX_KIND: &str = "schedule-inbox";

/// The most scheduling messages kept in the inbox; older ones go first.
const MAX_INBOX: i64 = 500;

const COLLECTION_COLUMNS: &str = "id, kind, name, displayname, description, color, sort_order, timezone, components, sync_seq, min_seq, managed, transp";

/// The value of [`Setting::Transparency`] for a calendar that is left out
/// of free-busy; any other counts.
pub const TRANSPARENT: &str = "transparent";

/// The account's collections of `kind`, creating a default one the first
/// time the account has none.
pub fn collections(conn: &Connection, kind: Kind) -> Result<Vec<Collection>> {
    let list = || -> Result<Vec<Collection>> {
        let mut statement = conn.prepare(&format!(
            "SELECT {COLLECTION_COLUMNS} FROM dav_collections WHERE kind = ?1 ORDER BY name"
        ))?;
        Ok(statement
            .query_map(params![kind.as_str()], row_to_collection)?
            .collect::<rusqlite::Result<Vec<_>>>()?)
    };
    let found = list()?;
    if !found.is_empty() {
        return Ok(found);
    }
    let marker = format!("dav_defaults_{}", kind.as_str());
    let created_before: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM server_metadata WHERE entry = ?1)",
            params![format!("/private/vendor/rmail/{marker}")],
            |row| row.get(0),
        )
        .unwrap_or(false);
    // Defaults are made once; a user who deletes them keeps it that way.
    if !created_before {
        match kind {
            Kind::Calendar => create(
                conn,
                kind,
                "default",
                Some("Calendar"),
                &["VEVENT", "VTODO"],
            )?,
            Kind::AddressBook => create(conn, kind, "default", Some("Contacts"), &[])?,
        };
        conn.execute(
            "INSERT OR REPLACE INTO server_metadata(entry, value) VALUES(?1, '1')",
            params![format!("/private/vendor/rmail/{marker}")],
        )?;
    }
    list()
}

pub fn collection(conn: &Connection, kind: Kind, name: &str) -> Result<Option<Collection>> {
    collections(conn, kind)?;
    Ok(conn
        .query_row(
            &format!(
                "SELECT {COLLECTION_COLUMNS} FROM dav_collections WHERE kind = ?1 AND name = ?2"
            ),
            params![kind.as_str(), name],
            row_to_collection,
        )
        .optional()?)
}

/// The calendar or address book with this id (never the schedule inbox),
/// as sharing grants name them.
pub fn collection_by_id(conn: &Connection, id: i64) -> Result<Option<Collection>> {
    Ok(conn
        .query_row(
            &format!(
                "SELECT {COLLECTION_COLUMNS} FROM dav_collections WHERE id = ?1 AND kind != ?2"
            ),
            params![id, INBOX_KIND],
            row_to_collection,
        )
        .optional()?)
}

/// The account's schedule inbox, created on first use.
pub fn inbox(conn: &Connection) -> Result<Collection> {
    conn.execute(
        "INSERT OR IGNORE INTO dav_collections(kind, name, displayname, components)
         VALUES(?1, 'inbox', 'Inbox', 'VEVENT,VTODO')",
        params![INBOX_KIND],
    )?;
    Ok(conn.query_row(
        &format!("SELECT {COLLECTION_COLUMNS} FROM dav_collections WHERE kind = ?1"),
        params![INBOX_KIND],
        row_to_collection,
    )?)
}

/// Deliver a scheduling message to the inbox; returns its name.
pub fn inbox_add(conn: &Connection, data: &str) -> Result<String> {
    let inbox = inbox(conn)?;
    let root = text::parse(data)?;
    let component = root
        .components
        .iter()
        .find(|component| component.name != "VTIMEZONE")
        .map(|component| component.name.clone());
    let (start, end) = text::time_bounds(&root);
    let name = format!("{}.ics", random_token());
    let tx = write_transaction(conn)?;
    let seq = bump(&tx, &inbox)?;
    tx.execute(
        "INSERT INTO dav_objects(collection_id, name, uid, etag, data, component, start_at, end_at,
             modseq, modified, deleted)
         VALUES(?1, ?2, NULL, ?3, ?4, ?5, ?6, ?7, ?8, strftime('%s','now'), 0)",
        params![inbox.id, name, etag(data), data, component, start, end, seq],
    )?;
    // Keep the newest messages only; the dropped ones become tombstones.
    tx.execute(
        "UPDATE dav_objects SET deleted = 1, data = '', modseq = ?2
         WHERE collection_id = ?1 AND deleted = 0 AND name IN (
             SELECT name FROM dav_objects WHERE collection_id = ?1 AND deleted = 0
             ORDER BY modseq DESC LIMIT -1 OFFSET ?3)",
        params![inbox.id, seq, MAX_INBOX],
    )?;
    tx.commit()?;
    Ok(name)
}

/// The account's copies of the event with this UID, the one written last
/// first. Clients move an event by storing it in the new calendar before
/// deleting it from the old one, so there can be more than one for a while.
/// A calendar the server fills from a feed holds no copy of the account's
/// own.
pub fn copies(conn: &Connection, uid: &str) -> Result<Vec<(Collection, Object)>> {
    let mut found = Vec::new();
    for collection in collections(conn, Kind::Calendar)? {
        if collection.managed {
            continue;
        }
        let object = conn
            .query_row(
                &format!(
                    "SELECT {OBJECT_COLUMNS} FROM dav_objects
                     WHERE collection_id = ?1 AND uid = ?2 AND deleted = 0"
                ),
                params![collection.id, uid],
                row_to_object,
            )
            .optional()?;
        if let Some(object) = object {
            found.push((collection, object));
        }
    }
    found.sort_by_key(|(_, object)| std::cmp::Reverse(object.modified));
    Ok(found)
}

/// The calendar object with this UID in any of the account's calendars; of
/// several copies, the one written last.
pub fn find_by_uid(conn: &Connection, uid: &str) -> Result<Option<(Collection, Object)>> {
    Ok(copies(conn, uid)?.into_iter().next())
}

/// Where scheduling messages for the account land when it has no copy of
/// the event yet (RFC 6638 9.2): the default calendar, else the first that
/// takes events. Recreated if the account deleted every calendar.
pub fn default_calendar(conn: &Connection) -> Result<Collection> {
    let calendars = collections(conn, Kind::Calendar)?;
    let takes_events = |collection: &&Collection| {
        collection.components.is_empty() || collection.components.iter().any(|c| c == "VEVENT")
    };
    if let Some(found) = calendars
        .iter()
        .filter(takes_events)
        .find(|collection| collection.name == "default")
        .or_else(|| calendars.iter().find(takes_events))
    {
        return Ok(found.clone());
    }
    let name = if calendars.iter().any(|c| c.name == "default") {
        format!("calendar-{}", random_token())
    } else {
        "default".to_string()
    };
    create(
        conn,
        Kind::Calendar,
        &name,
        Some("Calendar"),
        &["VEVENT", "VTODO"],
    )
}

fn random_token() -> String {
    (0..12)
        .map(|_| format!("{:02x}", rand::random::<u8>()))
        .collect()
}

/// The name of the read-only address book that holds the global address
/// list (`crate::directory`).
pub const DIRECTORY_NAME: &str = "directory";

/// Whether a new collection by this name is the server's to make (a
/// calendar subscription, the directory), so clients may not create one.
pub fn reserved_name(kind: Kind, name: &str) -> bool {
    match kind {
        Kind::Calendar => name.starts_with(super::subscription::NAME_PREFIX),
        Kind::AddressBook => name == DIRECTORY_NAME,
    }
}

/// Whether `name` can be a collection or object URL segment.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name
            .chars()
            .any(|c| c.is_control() || c == '/' || c == '\\')
}

pub fn create(
    conn: &Connection,
    kind: Kind,
    name: &str,
    displayname: Option<&str>,
    components: &[&str],
) -> Result<Collection> {
    insert(conn, kind, name, displayname, components, false)
}

/// Create a collection the server fills ([`Collection::managed`]).
pub fn create_managed(
    conn: &Connection,
    kind: Kind,
    name: &str,
    displayname: Option<&str>,
    components: &[&str],
) -> Result<Collection> {
    insert(conn, kind, name, displayname, components, true)
}

fn insert(
    conn: &Connection,
    kind: Kind,
    name: &str,
    displayname: Option<&str>,
    components: &[&str],
    managed: bool,
) -> Result<Collection> {
    if !valid_name(name) {
        bail!("invalid collection name");
    }
    conn.execute(
        "INSERT INTO dav_collections(kind, name, displayname, components, managed) VALUES(?1, ?2, ?3, ?4, ?5)",
        params![kind.as_str(), name, displayname, components.join(","), managed],
    )?;
    let id = conn.last_insert_rowid();
    Ok(conn.query_row(
        &format!("SELECT {COLLECTION_COLUMNS} FROM dav_collections WHERE id = ?1"),
        params![id],
        row_to_collection,
    )?)
}

/// A collection property PROPPATCH can change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Setting {
    DisplayName,
    Description,
    Color,
    SortOrder,
    Timezone,
    /// Whether the calendar counts for free-busy ([`TRANSPARENT`]).
    Transparency,
}

pub fn set_property(
    conn: &Connection,
    collection: &Collection,
    setting: Setting,
    value: Option<&str>,
) -> Result<()> {
    let column = match setting {
        Setting::DisplayName => "displayname",
        Setting::Description => "description",
        Setting::Color => "color",
        Setting::SortOrder => "sort_order",
        Setting::Timezone => "timezone",
        Setting::Transparency => "transp",
    };
    conn.execute(
        &format!("UPDATE dav_collections SET {column} = ?2, sync_seq = sync_seq + 1 WHERE id = ?1"),
        params![collection.id, value],
    )?;
    Ok(())
}

pub fn delete_collection(conn: &Connection, collection: &Collection) -> Result<()> {
    conn.execute(
        "DELETE FROM dav_collections WHERE id = ?1",
        params![collection.id],
    )?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    pub name: String,
    pub uid: Option<String>,
    pub etag: String,
    pub data: String,
    pub component: Option<String>,
    pub start: Option<i64>,
    pub end: Option<i64>,
    pub modseq: i64,
    pub modified: i64,
    /// The RFC 6638 schedule tag of a scheduling object.
    pub schedule_tag: Option<String>,
}

const OBJECT_COLUMNS: &str =
    "name, uid, etag, data, component, start_at, end_at, modseq, modified, schedule_tag";

fn row_to_object(row: &rusqlite::Row<'_>) -> rusqlite::Result<Object> {
    Ok(Object {
        name: row.get(0)?,
        uid: row.get(1)?,
        etag: row.get(2)?,
        data: row.get(3)?,
        component: row.get(4)?,
        start: row.get(5)?,
        end: row.get(6)?,
        modseq: row.get(7)?,
        modified: row.get(8)?,
        schedule_tag: row.get(9)?,
    })
}

/// Whether a card in any of the account's address books has `address` as
/// an email address.
pub fn address_book_has(conn: &Connection, address: &str) -> Result<bool> {
    let address = address.trim();
    if address.is_empty() {
        return Ok(false);
    }
    let mut statement = conn.prepare(
        "SELECT o.data FROM dav_objects o JOIN dav_collections c ON c.id = o.collection_id
         WHERE c.kind = ?1 AND o.deleted = 0",
    )?;
    let cards = statement
        // Every card is parsed: a folded line can split an address.
        .query_map(params![Kind::AddressBook.as_str()], |row| {
            row.get::<_, String>(0)
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(cards.iter().any(|data| {
        text::parse(data).is_ok_and(|card| {
            card.properties_named("EMAIL").any(|email| {
                let value = email.value.trim();
                let value = value
                    .get(..7)
                    .filter(|scheme| scheme.eq_ignore_ascii_case("mailto:"))
                    .map_or(value, |_| &value[7..]);
                value.eq_ignore_ascii_case(address)
            })
        })
    }))
}

pub fn objects(conn: &Connection, collection: &Collection) -> Result<Vec<Object>> {
    let mut statement = conn.prepare(&format!(
        "SELECT {OBJECT_COLUMNS} FROM dav_objects WHERE collection_id = ?1 AND deleted = 0
         ORDER BY name"
    ))?;
    Ok(statement
        .query_map(params![collection.id], row_to_object)?
        .collect::<rusqlite::Result<Vec<_>>>()?)
}

pub fn object(conn: &Connection, collection: &Collection, name: &str) -> Result<Option<Object>> {
    Ok(conn
        .query_row(
            &format!(
                "SELECT {OBJECT_COLUMNS} FROM dav_objects
                 WHERE collection_id = ?1 AND name = ?2 AND deleted = 0"
            ),
            params![collection.id, name],
            row_to_object,
        )
        .optional()?)
}

/// Why a PUT was refused (the RFC 4791/6352 preconditions).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PutError {
    /// Not iCalendar/vCard, or not one object as the collection needs.
    InvalidData(String),
    /// The component type is not one the calendar accepts.
    UnsupportedComponent,
    /// Another object in the collection has this UID (its name).
    UidConflict(String),
    /// The request's If-Match/If-None-Match does not hold for the object as
    /// it is now.
    PreconditionFailed,
}

/// A request precondition, checked against the object as it is (`None`
/// when it does not exist) inside the write transaction, so a concurrent
/// change between reading and writing cannot slip past it.
pub type Precondition<'a> = &'a dyn Fn(Option<&Object>) -> bool;

/// What a conditional delete did; a deletion returns what was deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Deleted {
    Deleted(Box<Object>),
    NotFound,
    PreconditionFailed,
}

/// What becomes of an object's schedule tag on a write (RFC 6638 3.2.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduleTag {
    /// Not a scheduling object: no tag.
    None,
    /// The server merged a reply into it: the tag stays.
    Keep,
    /// The organizer or attendee changed it: a new tag.
    New,
}

/// The data a write stores, made from the object as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prepared {
    pub data: String,
    pub schedule_tag: ScheduleTag,
}

/// A stored object: its ETag and schedule tag, whether it was created, and
/// the version it replaced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    pub etag: String,
    pub schedule_tag: Option<String>,
    pub created: bool,
    pub previous: Option<Object>,
}

/// What a valid object says about itself.
struct Parsed {
    uid: String,
    component: Option<String>,
    start: Option<i64>,
    end: Option<i64>,
}

fn validate(collection: &Collection, data: &str) -> std::result::Result<Parsed, PutError> {
    let root = text::parse(data).map_err(|error| PutError::InvalidData(error.to_string()))?;
    match collection.kind {
        Kind::Calendar => {
            if root.name != "VCALENDAR" {
                return Err(PutError::InvalidData("not a VCALENDAR".to_string()));
            }
            // RFC 4791 4.1: one component type and one UID per resource,
            // besides time zones.
            let parts = root
                .components
                .iter()
                .filter(|component| component.name != "VTIMEZONE")
                .collect::<Vec<_>>();
            let Some(first) = parts.first() else {
                return Err(PutError::InvalidData("no calendar component".to_string()));
            };
            if parts.iter().any(|part| part.name != first.name) {
                return Err(PutError::InvalidData("mixed component types".to_string()));
            }
            let uid = first
                .property("UID")
                .map(|uid| uid.value.trim().to_string())
                .filter(|uid| !uid.is_empty())
                .ok_or_else(|| PutError::InvalidData("missing UID".to_string()))?;
            if parts
                .iter()
                .any(|part| part.property("UID").map(|p| p.value.trim()) != Some(uid.as_str()))
            {
                return Err(PutError::InvalidData(
                    "components with different UIDs".to_string(),
                ));
            }
            if !collection.components.is_empty()
                && !collection.components.iter().any(|kind| kind == &first.name)
            {
                return Err(PutError::UnsupportedComponent);
            }
            let (start, end) = text::time_bounds(&root);
            Ok(Parsed {
                uid,
                component: Some(first.name.clone()),
                start,
                end,
            })
        }
        Kind::AddressBook => {
            if root.name != "VCARD" {
                return Err(PutError::InvalidData("not a VCARD".to_string()));
            }
            let uid = root
                .property("UID")
                .map(|uid| uid.value.trim().to_string())
                .filter(|uid| !uid.is_empty())
                .ok_or_else(|| PutError::InvalidData("missing UID".to_string()))?;
            Ok(Parsed {
                uid,
                component: None,
                start: None,
                end: None,
            })
        }
    }
}

/// A strong ETag for stored content.
fn etag(data: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(data.as_bytes());
    format!(
        "\"{}\"",
        digest[..12]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    )
}

/// Store an object as sent; returns its new ETag and whether it was
/// created.
pub fn put(
    conn: &Connection,
    collection: &Collection,
    name: &str,
    data: &str,
    precondition: Precondition<'_>,
) -> Result<std::result::Result<(String, bool), PutError>> {
    Ok(put_with(conn, collection, name, &mut |current| {
        if !precondition(current) {
            return Err(PutError::PreconditionFailed);
        }
        Ok(Prepared {
            data: data.to_string(),
            schedule_tag: ScheduleTag::Keep,
        })
    })?
    .map(|stored| (stored.etag, stored.created)))
}

/// Store an object whose data `prepare` makes from the current version,
/// inside the write transaction: preconditions and scheduling changes see
/// exactly the version they replace.
pub fn put_with(
    conn: &Connection,
    collection: &Collection,
    name: &str,
    prepare: &mut dyn FnMut(Option<&Object>) -> std::result::Result<Prepared, PutError>,
) -> Result<std::result::Result<Stored, PutError>> {
    if !valid_name(name) {
        return Ok(Err(PutError::InvalidData(
            "invalid resource name".to_string(),
        )));
    }
    let tx = write_transaction(conn)?;
    let current = object(&tx, collection, name)?;
    let prepared = match prepare(current.as_ref()) {
        Ok(prepared) => prepared,
        Err(error) => return Ok(Err(error)),
    };
    let parsed = match validate(collection, &prepared.data) {
        Ok(parsed) => parsed,
        Err(error) => return Ok(Err(error)),
    };
    let conflict: Option<String> = tx
        .query_row(
            "SELECT name FROM dav_objects
             WHERE collection_id = ?1 AND uid = ?2 AND name != ?3 AND deleted = 0",
            params![collection.id, parsed.uid, name],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(other) = conflict {
        return Ok(Err(PutError::UidConflict(other)));
    }
    let schedule_tag = match prepared.schedule_tag {
        ScheduleTag::None => None,
        ScheduleTag::Keep => current
            .as_ref()
            .and_then(|object| object.schedule_tag.clone()),
        ScheduleTag::New => Some(format!("\"{}\"", random_token())),
    };
    let modified = write_time(&tx, collection, &parsed.uid)?;
    let tag = insert_object(
        &tx,
        collection,
        name,
        &prepared.data,
        &parsed,
        modified,
        schedule_tag.as_deref(),
    )?;
    tx.commit()?;
    Ok(Ok(Stored {
        etag: tag,
        schedule_tag,
        created: current.is_none(),
        previous: current,
    }))
}

/// The time to record for a write now: later than every other copy of the
/// event in the account's calendars, so [`copies`] can always tell which
/// was written last.
fn write_time(conn: &Connection, collection: &Collection, uid: &str) -> Result<i64> {
    let now = chrono::Utc::now().timestamp();
    if collection.kind != Kind::Calendar {
        return Ok(now);
    }
    let latest = copies(conn, uid)?
        .into_iter()
        .filter(|(other, _)| other.id != collection.id)
        .map(|(_, object)| object.modified)
        .max();
    Ok(latest.map_or(now, |latest| now.max(latest.saturating_add(1))))
}

/// Write an object's row, new or in place of what the name held; returns
/// its ETag.
fn insert_object(
    tx: &Connection,
    collection: &Collection,
    name: &str,
    data: &str,
    parsed: &Parsed,
    modified: i64,
    schedule_tag: Option<&str>,
) -> Result<String> {
    let seq = bump(tx, collection)?;
    let tag = etag(data);
    tx.execute(
        "INSERT INTO dav_objects(collection_id, name, uid, etag, data, component, start_at, end_at,
             modseq, modified, deleted, schedule_tag, created_seq)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?11, 0, ?10, ?9)
         ON CONFLICT(collection_id, name) DO UPDATE SET
             created_seq = CASE WHEN dav_objects.deleted = 1 THEN excluded.created_seq
                 ELSE dav_objects.created_seq END,
             uid = excluded.uid, etag = excluded.etag,
             data = excluded.data, component = excluded.component, start_at = excluded.start_at,
             end_at = excluded.end_at, modseq = excluded.modseq, modified = excluded.modified,
             deleted = 0, schedule_tag = excluded.schedule_tag",
        params![
            collection.id,
            name,
            parsed.uid,
            tag,
            data,
            parsed.component,
            parsed.start,
            parsed.end,
            seq,
            schedule_tag,
            modified
        ],
    )?;
    Ok(tag)
}

fn bump(conn: &Connection, collection: &Collection) -> Result<i64> {
    conn.execute(
        "UPDATE dav_collections SET sync_seq = sync_seq + 1 WHERE id = ?1",
        params![collection.id],
    )?;
    Ok(conn.query_row(
        "SELECT sync_seq FROM dav_collections WHERE id = ?1",
        params![collection.id],
        |row| row.get(0),
    )?)
}

/// Delete an object, leaving a tombstone for sync.
pub fn delete(
    conn: &Connection,
    collection: &Collection,
    name: &str,
    precondition: Precondition<'_>,
) -> Result<Deleted> {
    let tx = write_transaction(conn)?;
    let Some(current) = object(&tx, collection, name)? else {
        return Ok(Deleted::NotFound);
    };
    if !precondition(Some(&current)) {
        return Ok(Deleted::PreconditionFailed);
    }
    bury(&tx, collection, name)?;
    tx.commit()?;
    Ok(Deleted::Deleted(Box::new(current)))
}

/// Turn an object into a tombstone, and forget the oldest ones.
fn bury(tx: &Connection, collection: &Collection, name: &str) -> Result<()> {
    let seq = bump(tx, collection)?;
    tx.execute(
        "UPDATE dav_objects SET deleted = 1, data = '', uid = NULL, modseq = ?3,
             modified = strftime('%s','now')
         WHERE collection_id = ?1 AND name = ?2",
        params![collection.id, name, seq],
    )?;
    // Forget old tombstones; tokens from before them can no longer sync.
    let cutoff = chrono::Utc::now().timestamp() - TOMBSTONE_SECONDS;
    let forgotten: Option<i64> = tx.query_row(
        "SELECT MAX(modseq) FROM dav_objects WHERE collection_id = ?1 AND deleted = 1 AND modified < ?2",
        params![collection.id, cutoff],
        |row| row.get(0),
    )?;
    if let Some(forgotten) = forgotten {
        tx.execute(
            "DELETE FROM dav_objects WHERE collection_id = ?1 AND deleted = 1 AND modseq <= ?2",
            params![collection.id, forgotten],
        )?;
        tx.execute(
            "UPDATE dav_collections SET min_seq = MAX(min_seq, ?2) WHERE id = ?1",
            params![collection.id, forgotten],
        )?;
    }
    Ok(())
}

/// Where an object is: the database, the collection in it and the name.
#[derive(Clone, Copy)]
pub struct At<'a> {
    pub conn: &'a Connection,
    pub collection: &'a Collection,
    pub name: &'a str,
}

/// What a COPY or MOVE did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transferred {
    /// The object as it is at the destination, and whether nothing was there
    /// before.
    Done {
        object: Box<Object>,
        created: bool,
    },
    NotFound,
    Refused(PutError),
}

/// Copy an object to another name or collection, or move it there when
/// `remove` is set. `precondition` sees the source and what the destination
/// holds. Both changes are one transaction, and so is every check.
///
/// A share puts the two collections in different databases, which cannot
/// commit as one: the destination commits first, so a crash in between
/// leaves the object in both places and never in neither.
pub fn transfer(
    from: At<'_>,
    to: At<'_>,
    remove: bool,
    precondition: &mut dyn FnMut(&Object, Option<&Object>) -> Result<bool>,
) -> Result<Transferred> {
    if !valid_name(to.name) {
        return Ok(Transferred::Refused(PutError::InvalidData(
            "invalid resource name".to_string(),
        )));
    }
    let one_database = std::ptr::eq(from.conn, to.conn) || from.conn.path() == to.conn.path();
    // Two moves in opposite directions take the locks in the same order.
    let (source_tx, target_tx);
    if one_database {
        source_tx = write_transaction(from.conn)?;
        target_tx = None;
    } else if from.conn.path() < to.conn.path() {
        source_tx = write_transaction(from.conn)?;
        target_tx = Some(write_transaction(to.conn)?);
    } else {
        target_tx = Some(write_transaction(to.conn)?);
        source_tx = write_transaction(from.conn)?;
    }
    let target: &Connection = target_tx.as_deref().unwrap_or(&source_tx);
    let same_collection = one_database && from.collection.id == to.collection.id;

    let Some(source) = object(&source_tx, from.collection, from.name)? else {
        return Ok(Transferred::NotFound);
    };
    let replaced = object(target, to.collection, to.name)?;
    if !precondition(&source, replaced.as_ref())? {
        return Ok(Transferred::Refused(PutError::PreconditionFailed));
    }
    let parsed = match validate(to.collection, &source.data) {
        Ok(parsed) => parsed,
        Err(error) => return Ok(Transferred::Refused(error)),
    };
    // RFC 4791 5.3.2.1: neither a UID used elsewhere in the collection, nor
    // the replacement of an object with another UID.
    if let Some(replaced) = &replaced
        && replaced.uid.as_deref() != Some(parsed.uid.as_str())
    {
        return Ok(Transferred::Refused(PutError::UidConflict(
            to.name.to_string(),
        )));
    }
    let conflict: Option<String> = target
        .query_row(
            "SELECT name FROM dav_objects
             WHERE collection_id = ?1 AND uid = ?2 AND name != ?3 AND deleted = 0
                 AND (?4 IS NULL OR name != ?4)",
            params![
                to.collection.id,
                parsed.uid,
                to.name,
                (remove && same_collection).then_some(from.name)
            ],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(other) = conflict {
        return Ok(Transferred::Refused(PutError::UidConflict(other)));
    }
    if remove {
        bury(&source_tx, from.collection, from.name)?;
    }
    // The time of the last write stays: a move is not a change of the event,
    // and must not make an older copy pass for the newest one.
    insert_object(
        target,
        to.collection,
        to.name,
        &source.data,
        &parsed,
        source.modified,
        source.schedule_tag.as_deref(),
    )?;
    let Some(stored) = object(target, to.collection, to.name)? else {
        bail!("the object is not where it was moved");
    };
    if let Some(tx) = target_tx {
        tx.commit()?;
    }
    source_tx.commit()?;
    Ok(Transferred::Done {
        object: Box::new(stored),
        created: replaced.is_none(),
    })
}

/// A change for `sync-collection`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Changed(Object),
    Deleted(String),
}

/// Changes since `since` (0 for the initial sync, which lists only live
/// objects), or `None` when the token is too old or from the future.
pub fn changes_since(
    conn: &Connection,
    collection: &Collection,
    since: i64,
) -> Result<Option<Vec<Change>>> {
    if since != 0 && (since < collection.min_seq || since > collection.sync_seq) {
        return Ok(None);
    }
    let mut statement = conn.prepare(&format!(
        "SELECT {OBJECT_COLUMNS}, deleted FROM dav_objects
         WHERE collection_id = ?1 AND modseq > ?2 ORDER BY modseq"
    ))?;
    let rows = statement
        .query_map(params![collection.id, since], |row| {
            Ok((row_to_object(row)?, row.get::<_, i64>(10)? != 0))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Some(
        rows.into_iter()
            .filter(|(_, deleted)| since != 0 || !deleted)
            .map(|(object, deleted)| {
                if deleted {
                    Change::Deleted(object.name)
                } else {
                    Change::Changed(object)
                }
            })
            .collect(),
    ))
}

/// One object's change since a sequence, for JMAP `/changes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectChange {
    pub name: String,
    pub modseq: i64,
    /// The sequence the object was (last) created at.
    pub created_seq: i64,
    pub deleted: bool,
}

/// The objects changed after `since`, oldest change first, or `None`
/// when changes that long ago are no longer known.
pub fn object_changes(
    conn: &Connection,
    collection: &Collection,
    since: i64,
) -> Result<Option<Vec<ObjectChange>>> {
    if since < collection.min_seq || since > collection.sync_seq {
        return Ok(None);
    }
    let mut statement = conn.prepare(
        "SELECT name, modseq, created_seq, deleted FROM dav_objects
         WHERE collection_id = ?1 AND modseq > ?2 ORDER BY modseq",
    )?;
    let rows = statement
        .query_map(params![collection.id, since], |row| {
            Ok(ObjectChange {
                name: row.get(0)?,
                modseq: row.get(1)?,
                created_seq: row.get(2)?,
                deleted: row.get::<_, i64>(3)? != 0,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Some(rows))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn() -> (tempfile::TempDir, crate::sqlite_pool::SqliteConnection) {
        let dir = tempfile::tempdir().unwrap();
        crate::imap_state::init_account(dir.path(), "example.test", "user").unwrap();
        let conn = crate::imap_state::open_account(dir.path(), "example.test", "user").unwrap();
        (dir, conn)
    }

    fn event(uid: &str, summary: &str) -> String {
        format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:{uid}\r\nDTSTART:20261012T090000Z\r\nSUMMARY:{summary}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        )
    }

    #[test]
    fn concurrent_conditional_writes_cannot_both_win() {
        let dir = tempfile::tempdir().unwrap();
        crate::imap_state::init_account(dir.path(), "example.test", "user").unwrap();
        let conn = crate::imap_state::open_account(dir.path(), "example.test", "user").unwrap();
        let calendar = collections(&conn, Kind::Calendar).unwrap().remove(0);
        let (tag, _) = put(&conn, &calendar, "a.ics", &event("a", "Base"), &|_| true)
            .unwrap()
            .unwrap();
        drop(conn);
        // Two clients edit the version they both read.
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let handles = ["One", "Two"].map(|summary| {
            let root = dir.path().to_path_buf();
            let calendar = calendar.clone();
            let tag = tag.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let conn = crate::imap_state::open_account(&root, "example.test", "user").unwrap();
                barrier.wait();
                put(
                    &conn,
                    &calendar,
                    "a.ics",
                    &event("a", summary),
                    &|current| current.map(|o| o.etag.as_str()) == Some(tag.as_str()),
                )
                .unwrap()
            })
        });
        let outcomes = handles.map(|handle| handle.join().unwrap());
        let wins = outcomes.iter().filter(|outcome| outcome.is_ok()).count();
        assert_eq!(wins, 1, "{outcomes:?}");
        assert!(outcomes.contains(&Err(PutError::PreconditionFailed)));
    }

    #[test]
    fn older_databases_gain_the_schedule_tag() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE dav_objects(collection_id INTEGER NOT NULL, name TEXT NOT NULL,
                 uid TEXT, etag TEXT NOT NULL, data TEXT NOT NULL, component TEXT,
                 start_at INTEGER, end_at INTEGER, modseq INTEGER NOT NULL,
                 modified INTEGER NOT NULL, deleted INTEGER NOT NULL DEFAULT 0,
                 PRIMARY KEY(collection_id, name));
             INSERT INTO dav_objects VALUES(1, 'a.ics', 'a', '\"e\"', 'x', NULL, NULL, NULL, 1, 0, 0);",
        )
        .unwrap();
        ensure_schema(&conn).unwrap();
        // Running it again leaves the migrated table alone.
        ensure_schema(&conn).unwrap();
        let tag: Option<String> = conn
            .query_row(
                "SELECT schedule_tag FROM dav_objects WHERE name = 'a.ics'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(tag, None);
    }

    #[test]
    fn older_databases_count_every_calendar_as_busy() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE dav_collections(id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL,
                 name TEXT NOT NULL, displayname TEXT, description TEXT, color TEXT,
                 sort_order TEXT, timezone TEXT, components TEXT,
                 sync_seq INTEGER NOT NULL DEFAULT 1, min_seq INTEGER NOT NULL DEFAULT 0,
                 managed INTEGER NOT NULL DEFAULT 0, UNIQUE(kind, name));
             INSERT INTO dav_collections(kind, name) VALUES('calendar', 'default');",
        )
        .unwrap();
        ensure_schema(&conn).unwrap();
        ensure_schema(&conn).unwrap();
        let read = || collections(&conn, Kind::Calendar).unwrap().remove(0);
        assert!(!read().transparent);
        set_property(&conn, &read(), Setting::Transparency, Some(TRANSPARENT)).unwrap();
        assert!(read().transparent);
        set_property(&conn, &read(), Setting::Transparency, None).unwrap();
        assert!(!read().transparent);
    }

    #[test]
    fn schedule_tags_and_the_inbox() {
        let (_dir, conn) = conn();
        let calendar = collections(&conn, Kind::Calendar).unwrap().remove(0);
        let write = |data: String, schedule_tag| {
            put_with(&conn, &calendar, "m.ics", &mut |_| {
                Ok(Prepared {
                    data: data.clone(),
                    schedule_tag,
                })
            })
            .unwrap()
            .unwrap()
        };
        let first = write(event("m", "One"), ScheduleTag::New);
        let tag = first.schedule_tag.clone().unwrap();
        assert!(first.created && first.previous.is_none());
        // A merged reply keeps the tag; the user's own change replaces it.
        let kept = write(event("m", "Two"), ScheduleTag::Keep);
        assert_eq!(kept.schedule_tag.as_deref(), Some(tag.as_str()));
        assert!(kept.previous.unwrap().data.contains("SUMMARY:One"));
        let renewed = write(event("m", "Three"), ScheduleTag::New);
        assert_ne!(renewed.schedule_tag.as_deref(), Some(tag.as_str()));
        assert_eq!(
            write(event("m", "Plain"), ScheduleTag::None).schedule_tag,
            None
        );
        let (found, object) = find_by_uid(&conn, "m").unwrap().unwrap();
        assert_eq!((found.id, object.name.as_str()), (calendar.id, "m.ics"));
        assert!(find_by_uid(&conn, "nope").unwrap().is_none());

        // The inbox takes messages with the same UID and is not a calendar.
        let inbox = inbox(&conn).unwrap();
        assert!(inbox.inbox);
        inbox_add(&conn, &event("m", "Invite")).unwrap();
        inbox_add(&conn, &event("m", "Update")).unwrap();
        assert_eq!(objects(&conn, &inbox).unwrap().len(), 2);
        assert!(
            collections(&conn, Kind::Calendar)
                .unwrap()
                .iter()
                .all(|c| !c.inbox)
        );
        assert_eq!(default_calendar(&conn).unwrap().id, calendar.id);
        delete_collection(&conn, &calendar).unwrap();
        let recreated = default_calendar(&conn).unwrap();
        assert!(!recreated.inbox && recreated.id != calendar.id);
    }

    #[test]
    fn copies_list_the_last_written_first_and_moves_keep_that_order() {
        let (_dir, conn) = conn();
        let first = collections(&conn, Kind::Calendar).unwrap().remove(0);
        let second = create(&conn, Kind::Calendar, "work", None, &["VEVENT"]).unwrap();
        let third = create(&conn, Kind::Calendar, "third", None, &["VEVENT"]).unwrap();
        let feed = create_managed(&conn, Kind::Calendar, "feed", None, &["VEVENT"]).unwrap();
        let tasks = create(&conn, Kind::Calendar, "tasks", None, &["VTODO"]).unwrap();
        let write = |calendar: &Collection, summary: &str| {
            put(&conn, calendar, "a.ics", &event("a", summary), &|_| true)
                .unwrap()
                .unwrap();
        };
        let order = || {
            copies(&conn, "a")
                .unwrap()
                .into_iter()
                .map(|(collection, _)| collection.name)
                .collect::<Vec<_>>()
        };
        // All within one second.
        write(&first, "One");
        write(&second, "Two");
        write(&feed, "Published");
        assert_eq!(order(), ["work", "default"]);
        write(&first, "Three");
        assert_eq!(order(), ["default", "work"]);

        let at = |collection, name| At {
            conn: &conn,
            collection,
            name,
        };
        let go = |from, to| transfer(from, to, true, &mut |_, _| Ok(true)).unwrap();
        // Moving the older copy does not make it the newest.
        let Transferred::Done { object, created } = go(at(&second, "a.ics"), at(&third, "b.ics"))
        else {
            panic!("not moved");
        };
        assert!(created && object.name == "b.ics" && object.data.contains("SUMMARY:Two"));
        assert_eq!(order(), ["default", "third"]);
        assert_eq!(
            go(at(&second, "a.ics"), at(&third, "c.ics")),
            Transferred::NotFound
        );
        assert_eq!(
            go(at(&first, "a.ics"), at(&tasks, "a.ics")),
            Transferred::Refused(PutError::UnsupportedComponent)
        );
        assert_eq!(
            go(at(&first, "a.ics"), at(&third, "a.ics")),
            Transferred::Refused(PutError::UidConflict("b.ics".to_string()))
        );
        assert!(matches!(
            go(at(&first, "a.ics"), at(&second, "a/b.ics")),
            Transferred::Refused(PutError::InvalidData(_))
        ));
        assert_eq!(order(), ["default", "third"]);
    }

    #[test]
    fn defaults_are_made_once_and_objects_sync() {
        let (_dir, conn) = conn();
        let calendars = collections(&conn, Kind::Calendar).unwrap();
        assert_eq!(calendars.len(), 1);
        assert_eq!(calendars[0].displayname.as_deref(), Some("Calendar"));
        assert_eq!(collections(&conn, Kind::AddressBook).unwrap().len(), 1);
        let calendar = calendars[0].clone();
        let start = calendar.sync_seq;

        let any = |_: Option<&Object>| true;
        let (tag, created) = put(&conn, &calendar, "a.ics", &event("a", "One"), &any)
            .unwrap()
            .unwrap();
        assert!(created && tag.starts_with('"'));
        // A precondition naming an older version is checked under the lock.
        let stale = |current: Option<&Object>| current.is_some_and(|o| o.etag == "\"old\"");
        assert_eq!(
            put(&conn, &calendar, "a.ics", &event("a", "Lost"), &stale).unwrap(),
            Err(PutError::PreconditionFailed)
        );
        let matching = |current: Option<&Object>| current.is_some_and(|o| o.etag == tag);
        let (_, created) = put(&conn, &calendar, "a.ics", &event("a", "Two"), &matching)
            .unwrap()
            .unwrap();
        assert!(!created);
        assert_eq!(
            put(&conn, &calendar, "b.ics", &event("a", "Dup"), &any).unwrap(),
            Err(PutError::UidConflict("a.ics".to_string()))
        );
        assert!(matches!(
            put(
                &conn,
                &calendar,
                "c.ics",
                "BEGIN:VCARD\r\nUID:x\r\nEND:VCARD\r\n",
                &any
            )
            .unwrap(),
            Err(PutError::InvalidData(_))
        ));
        let calendar = collection(&conn, Kind::Calendar, "default")
            .unwrap()
            .unwrap();
        let since = changes_since(&conn, &calendar, start).unwrap().unwrap();
        assert_eq!(since.len(), 1);
        let middle = calendar.sync_seq;
        assert_eq!(
            delete(&conn, &calendar, "a.ics", &stale).unwrap(),
            Deleted::PreconditionFailed
        );
        assert!(matches!(
            delete(&conn, &calendar, "a.ics", &any).unwrap(),
            Deleted::Deleted(old) if old.data.contains("SUMMARY:Two")
        ));
        assert_eq!(
            delete(&conn, &calendar, "a.ics", &any).unwrap(),
            Deleted::NotFound
        );
        let calendar = collection(&conn, Kind::Calendar, "default")
            .unwrap()
            .unwrap();
        assert_eq!(
            changes_since(&conn, &calendar, middle).unwrap().unwrap(),
            vec![Change::Deleted("a.ics".to_string())]
        );
        assert!(
            changes_since(&conn, &calendar, 0)
                .unwrap()
                .unwrap()
                .is_empty()
        );
        assert!(
            changes_since(&conn, &calendar, calendar.sync_seq + 5)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            parse_sync_token(&calendar, &calendar.sync_token()),
            Some(calendar.sync_seq)
        );

        // Deleting the defaults does not bring them back.
        delete_collection(&conn, &calendar).unwrap();
        assert!(collections(&conn, Kind::Calendar).unwrap().is_empty());
        // A new collection at the same URL refuses the old one's tokens.
        let old_token = calendar.sync_token();
        let again = create(&conn, Kind::Calendar, "default", None, &["VEVENT"]).unwrap();
        assert_ne!(again.id, calendar.id);
        assert_eq!(parse_sync_token(&again, &old_token), None);
    }
}
