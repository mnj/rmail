//! What `/set` and the methods like it did, object by object (RFC 8620
//! sections 5.3 and 5.4).
//!
//! A method error tells an app that nothing was done, and `serverUnavailable`
//! to send the call again. So once one object may have been changed, a call
//! never ends with one: what failed is reported for the object it failed for,
//! and what was done stays reported as done, or the app does it twice.

use rmail_common::jmap::store;
use rusqlite::{Connection, Transaction, TransactionBehavior};
use serde_json::{Map, Value, json};

use super::{Account, Ctx, MethodError, server_fail, set_error};
use crate::busy;

/// Why an object was not created, updated or destroyed: its SetError.
pub(crate) struct Refused(Value);

impl From<Value> for Refused {
    fn from(error: Value) -> Self {
        Self(error)
    }
}

impl From<MethodError> for Refused {
    fn from(error: MethodError) -> Self {
        Self(server_fail(error))
    }
}

impl From<anyhow::Error> for Refused {
    fn from(error: anyhow::Error) -> Self {
        Self(server_fail(error))
    }
}

impl From<rusqlite::Error> for Refused {
    fn from(error: rusqlite::Error) -> Self {
        Self(server_fail(error))
    }
}

pub(crate) type Attempt<T> = Result<T, Refused>;

/// The maps and lists of a `/set` response.
#[derive(Default)]
pub(crate) struct Outcome {
    pub created: Map<String, Value>,
    pub updated: Map<String, Value>,
    pub destroyed: Vec<String>,
    pub not_created: Map<String, Value>,
    pub not_updated: Map<String, Value>,
    pub not_destroyed: Map<String, Value>,
}

pub(crate) fn unavailable() -> Value {
    set_error(super::UNAVAILABLE, busy::MESSAGE)
}

/// Do `work` for one object. Not once a database was busy for longer than
/// this request waits: each object would wait as long again, and the app has
/// given up before the answer that tells it what was done.
fn attempt<T>(ctx: &mut Ctx, work: impl FnOnce(&mut Ctx) -> Attempt<T>) -> Result<T, Value> {
    if ctx.busy {
        return Err(unavailable());
    }
    busy::hooks::step("object");
    let result = work(ctx).map_err(|Refused(error)| error);
    if let Err(error) = &result {
        ctx.busy |= error["type"] == super::UNAVAILABLE;
    }
    result
}

impl Outcome {
    /// Whether the response says that this object changed.
    pub fn mentions(&self, id: &str) -> bool {
        self.updated.contains_key(id)
            || self.destroyed.iter().any(|destroyed| destroyed == id)
            || self.created.values().any(|created| created["id"] == id)
    }

    /// How many changes the response tells of.
    pub fn count(&self) -> usize {
        self.created.len() + self.updated.len() + self.destroyed.len()
    }

    /// Create one object: `work` returns what the server set, `id` included.
    pub fn create(
        &mut self,
        ctx: &mut Ctx,
        creation_id: String,
        work: impl FnOnce(&mut Ctx) -> Attempt<Value>,
    ) {
        match attempt(ctx, work) {
            Ok(object) => {
                if let Some(id) = object["id"].as_str() {
                    ctx.created_ids.insert(creation_id.clone(), id.to_string());
                }
                self.created.insert(creation_id, object);
            }
            Err(error) => {
                self.not_created.insert(creation_id, error);
            }
        }
    }

    pub fn update(
        &mut self,
        ctx: &mut Ctx,
        id: String,
        work: impl FnOnce(&mut Ctx, &str) -> Attempt<()>,
    ) {
        match attempt(ctx, |ctx| work(ctx, &id)) {
            Ok(()) => {
                self.updated.insert(id, Value::Null);
            }
            Err(error) => {
                self.not_updated.insert(id, error);
            }
        }
    }

    pub fn destroy(
        &mut self,
        ctx: &mut Ctx,
        id: String,
        work: impl FnOnce(&mut Ctx, &str) -> Attempt<()>,
    ) {
        match attempt(ctx, |ctx| work(ctx, &id)) {
            Ok(()) => self.destroyed.push(id),
            Err(error) => {
                self.not_destroyed.insert(id, error);
            }
        }
    }

    pub fn response(self, account: &Account, old_state: &str, new_state: &str) -> Value {
        json!({
            "accountId": account.id,
            "oldState": old_state,
            "newState": new_state,
            "created": null_if_empty(self.created),
            "updated": null_if_empty(self.updated),
            "destroyed": if self.destroyed.is_empty() { Value::Null } else { json!(self.destroyed) },
            "notCreated": null_if_empty(self.not_created),
            "notUpdated": null_if_empty(self.not_updated),
            "notDestroyed": null_if_empty(self.not_destroyed),
        })
    }
}

/// `null` for a map with nothing in it, as the responses have it.
pub(crate) fn null_if_empty(map: Map<String, Value>) -> Value {
    if map.is_empty() {
        Value::Null
    } else {
        Value::Object(map)
    }
}

/// An argument that maps ids to objects, or nothing.
pub(crate) fn objects_arg(args: &Map<String, Value>, name: &str) -> Map<String, Value> {
    args.get(name)
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default()
}

pub(crate) fn object(value: &Value) -> Attempt<&Map<String, Value>> {
    let object = value.as_object();
    object.ok_or_else(|| set_error("invalidProperties", "not an object").into())
}

pub(crate) fn patch(value: &Value) -> Attempt<&Map<String, Value>> {
    let patch = value.as_object();
    patch.ok_or_else(|| set_error("invalidPatch", "not an object").into())
}

/// Run `work` in one write transaction: all of what it stores, change log
/// included, or none of it.
pub(crate) fn whole<T>(
    conn: &Connection,
    work: impl FnOnce(&Connection) -> Attempt<T>,
) -> Attempt<T> {
    let transaction = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    let result = work(&transaction)?;
    transaction.commit()?;
    Ok(result)
}

/// The state after a call that may have changed something. When `read` fails,
/// that is the state before the call, `old_state`: the response needs one, and
/// from there the app's next `/changes` returns all that was done. A made-up
/// or later state would hide changes from it.
pub(crate) fn state_or(
    ctx: &mut Ctx,
    old_state: &str,
    read: impl FnOnce(&mut Ctx) -> Result<String, MethodError>,
) -> String {
    if ctx.busy {
        return old_state.to_string();
    }
    busy::hooks::step("state");
    read(ctx).unwrap_or_else(|error| {
        ctx.busy |= error.is_busy();
        webmail_log!("warn", "jmap_state_not_read", { "error": format!("{error:?}") });
        old_state.to_string()
    })
}

/// [`state_or`] for the objects of `kind` in the account's change log, after
/// indexing what the call stored. An app takes the new state for its own once
/// it has the response, so when anything changed that the response does not
/// mention (a message that arrived meanwhile), the state stays the old one, and
/// the app's next `/changes` returns that as well.
pub(crate) fn state_after(
    ctx: &mut Ctx,
    account: &Account,
    old_state: &str,
    kind: &str,
    outcome: &Outcome,
) -> String {
    state_unless(ctx, account, old_state, kind, outcome, |_| false)
}

/// [`state_after`] that also stays the old one when `others` finds that
/// somebody else changed something in the steps since then, if only an object
/// that this call changed too.
pub(crate) fn state_unless(
    ctx: &mut Ctx,
    account: &Account,
    old_state: &str,
    kind: &str,
    outcome: &Outcome,
    others: impl FnOnce(u64) -> bool,
) -> String {
    ctx.touched(account);
    state_or(ctx, old_state, |ctx| {
        let account = ctx.account_by_id(&account.id)?;
        let since = account.parse_state(old_state);
        let since = since.ok_or_else(|| MethodError::new("cannotCalculateChanges"))?;
        let conn = ctx.open(&account)?;
        let changes = store::changes(&conn, kind, since, None)?;
        let changes = changes.map_err(|_| MethodError::new("cannotCalculateChanges"))?;
        let mut changed = changes
            .created
            .iter()
            .chain(&changes.updated)
            .chain(&changes.destroyed);
        let told = changed.all(|id| outcome.mentions(id));
        Ok(match told && !others(changes.new_state - since) {
            true => account.state(changes.new_state),
            false => old_state.to_string(),
        })
    })
}

/// Log a change to an object JMAP itself keeps, next to the change.
pub(crate) fn log(
    conn: &Connection,
    kind: &str,
    id: &str,
    created: bool,
    destroyed: bool,
) -> Attempt<()> {
    Ok(store::log_change(conn, kind, id, created, destroyed)?)
}
