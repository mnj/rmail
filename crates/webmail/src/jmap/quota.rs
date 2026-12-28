//! JMAP Quotas (RFC 9425): the storage limit of the user's own mail, with the
//! numbers IMAP `QUOTA` gives (RFC 9208).
//!
//! - An account without a limit has no Quota object, as it has no quota root
//!   in IMAP. The limit of an account shared with the user is not theirs to
//!   see.
//! - The state string is made of the two numbers, so nothing has to be stored
//!   or searched to tell what changed. The numbers move with every message;
//!   the account's own state would also move with every flag.

use std::path::Path;

use rmail_common::checkup::QUOTA_WARNING_PERCENT;
use rmail_common::imap_state;
use serde_json::{Map, Value, json};

use super::{
    Account, Ctx, MAIL, MethodError, MethodResult, bool_arg, ids_arg, project, properties_arg,
    query, str_arg, uint_arg,
};

pub(crate) const QUOTA: &str = "urn:ietf:params:jmap:quota";

/// The only quota there is.
const ID: &str = "mail";
const SCOPE: &str = "account";
const RESOURCE_TYPE: &str = "octets";
const TYPE: &str = "Email";
const PROPERTIES: &[&str] = &[
    "id",
    "resourceType",
    "used",
    "hardLimit",
    "warnLimit",
    "softLimit",
    "scope",
    "name",
    "description",
    "types",
];
/// The largest JMAP number (RFC 8620 section 1.3).
const MAX_NUMBER: u64 = (1 << 53) - 1;

/// The state of an account with no limit.
const NO_LIMIT: &str = "none";
/// The states of queries: whether there is a Quota is all that can change
/// what they find.
const QUERY_STATES: [&str; 2] = ["none", "limited"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Usage {
    used: u64,
    limit: u64,
}

fn usage(mail_root: &Path, account: &Account) -> anyhow::Result<Option<Usage>> {
    let (used, limit) = imap_state::storage_quota(mail_root, &account.domain, &account.localpart)?;
    Ok(limit.map(|limit| Usage {
        used: used.min(MAX_NUMBER),
        limit: limit.min(MAX_NUMBER),
    }))
}

fn state_of(usage: Option<Usage>) -> String {
    usage.map_or(NO_LIMIT.to_string(), |usage| {
        format!("{}-{}", usage.used, usage.limit)
    })
}

/// The usage a state string stands for; an error for one never given out.
fn parse_state(state: &str) -> Result<Option<Usage>, MethodError> {
    if state == NO_LIMIT {
        return Ok(None);
    }
    state
        .split_once('-')
        .and_then(|(used, limit)| {
            Some(Usage {
                used: used.parse().ok()?,
                limit: limit.parse().ok()?,
            })
        })
        .map(Some)
        .filter(|usage| state_of(*usage) == state)
        .ok_or_else(|| MethodError::new("cannotCalculateChanges"))
}

/// The state for push, of accounts that have one.
pub(crate) fn push_state(mail_root: &Path, account: &Account) -> anyhow::Result<Option<String>> {
    if !account.is_personal() {
        return Ok(None);
    }
    Ok(Some(state_of(usage(mail_root, account)?)))
}

/// The account of a call and its usage, if there is a limit. Without the mail
/// capability the client knows none of the types the limit is for, and must
/// not be told of it (RFC 9425 section 4.1).
fn visible(
    ctx: &mut Ctx,
    args: &Map<String, Value>,
) -> Result<(Account, Option<Usage>), MethodError> {
    let account = ctx.account(args)?;
    if !account.is_personal() {
        return Err(MethodError::with(
            "accountNotSupportedByMethod",
            "the quota of a shared account is its owner's",
        ));
    }
    let usage = match ctx.using.contains(MAIL) {
        true => usage(&ctx.app.mail_root, &account)?,
        false => None,
    };
    Ok((account, usage))
}

fn to_json(account: &Account, usage: Usage) -> Map<String, Value> {
    // Where the admin console starts to call the mailbox nearly full.
    let warn = (u128::from(usage.limit) * u128::from(QUOTA_WARNING_PERCENT)).div_ceil(100);
    match json!({
        "id": ID,
        "resourceType": RESOURCE_TYPE,
        "used": usage.used,
        "hardLimit": usage.limit,
        "warnLimit": warn as u64,
        "softLimit": null,
        "scope": SCOPE,
        "name": account.owner,
        "description": null,
        "types": [TYPE],
    }) {
        Value::Object(map) => map,
        _ => unreachable!(),
    }
}

pub(crate) fn get(ctx: &mut Ctx, args: Map<String, Value>) -> MethodResult {
    let (account, usage) = visible(ctx, &args)?;
    let ids = ids_arg(ctx, &args, "ids")?;
    let properties = properties_arg(&args, "properties", PROPERTIES, PROPERTIES, |_| false)?;
    let wanted = ids.as_ref().is_none_or(|ids| ids.iter().any(|id| id == ID));
    let list = usage
        .filter(|_| wanted)
        .map(|usage| project(to_json(&account, usage), &properties))
        .into_iter()
        .collect::<Vec<_>>();
    let mut not_found = ids.unwrap_or_default();
    not_found.retain(|id| usage.is_none() || id != ID);
    not_found.sort();
    not_found.dedup();
    Ok(vec![(
        "Quota/get".to_string(),
        json!({
            "accountId": account.id,
            "state": state_of(usage),
            "list": list,
            "notFound": not_found,
        }),
    )])
}

pub(crate) fn changes(ctx: &mut Ctx, args: Map<String, Value>) -> MethodResult {
    let (account, now) = visible(ctx, &args)?;
    let since = str_arg(&args, "sinceState")?
        .ok_or_else(|| MethodError::invalid("sinceState is required"))?;
    if uint_arg(&args, "maxChanges")? == Some(0) {
        return Err(MethodError::invalid("maxChanges must be positive"));
    }
    let before = parse_state(since)?;
    let (mut created, mut updated, mut destroyed) = (vec![], vec![], vec![]);
    let mut updated_properties = Value::Null;
    match (before, now) {
        (None, Some(_)) => created.push(ID),
        (Some(_), None) => destroyed.push(ID),
        (Some(before), Some(now)) if before != now => {
            updated.push(ID);
            if before.limit == now.limit {
                updated_properties = json!(["used"]);
            }
        }
        _ => {}
    }
    Ok(vec![(
        "Quota/changes".to_string(),
        json!({
            "accountId": account.id,
            "oldState": since,
            "newState": state_of(now),
            "hasMoreChanges": false,
            "updatedProperties": updated_properties,
            "created": created,
            "updated": updated,
            "destroyed": destroyed,
        }),
    )])
}

/// Whether the filter of a query picks the quota. No condition is about what
/// changes, so the answer is always the same.
fn picked(account: &Account, args: &Map<String, Value>) -> Result<bool, MethodError> {
    let filter = match args.get("filter") {
        None | Some(Value::Null) => return Ok(true),
        Some(filter) => filter,
    };
    query::matches(filter, &|condition| {
        let mut all = true;
        for (key, value) in condition {
            let value = value
                .as_str()
                .ok_or_else(|| MethodError::invalid(format!("{key} must be a string")))?;
            all &= match key.as_str() {
                "name" => account.owner.contains(value),
                "scope" => value == SCOPE,
                "resourceType" => value == RESOURCE_TYPE,
                "type" => value == TYPE,
                _ => return Err(MethodError::new("unsupportedFilter")),
            };
        }
        Ok(all)
    })
}

/// One quota is always in order, but the client learns what it cannot ask.
fn check_sort(args: &Map<String, Value>) -> Result<(), MethodError> {
    let comparators = match args.get("sort") {
        None | Some(Value::Null) => return Ok(()),
        Some(Value::Array(comparators)) => comparators,
        Some(_) => return Err(MethodError::invalid("sort must be a list")),
    };
    let known = |comparator: &Value| {
        matches!(
            comparator.get("property").and_then(Value::as_str),
            Some("name" | "used")
        )
    };
    match comparators.iter().all(known) {
        true => Ok(()),
        false => Err(MethodError::new("unsupportedSort")),
    }
}

fn query_state(usage: Option<Usage>) -> &'static str {
    QUERY_STATES[usize::from(usage.is_some())]
}

pub(crate) fn query(ctx: &mut Ctx, args: Map<String, Value>) -> MethodResult {
    let (account, usage) = visible(ctx, &args)?;
    check_sort(&args)?;
    let found = picked(&account, &args)? && usage.is_some();
    let ids = found.then(|| ID.to_string()).into_iter().collect();
    let mut response = query::page(ids, &args)?;
    response["accountId"] = json!(account.id);
    response["queryState"] = json!(query_state(usage));
    response["canCalculateChanges"] = json!(true);
    Ok(vec![("Quota/query".to_string(), response)])
}

pub(crate) fn query_changes(ctx: &mut Ctx, args: Map<String, Value>) -> MethodResult {
    let (account, usage) = visible(ctx, &args)?;
    check_sort(&args)?;
    let picked = picked(&account, &args)?;
    let since = str_arg(&args, "sinceQueryState")?
        .ok_or_else(|| MethodError::invalid("sinceQueryState is required"))?;
    if !QUERY_STATES.contains(&since) {
        return Err(MethodError::new("cannotCalculateChanges"));
    }
    let before = picked && since != query_state(None);
    let now = picked && usage.is_some();
    if before != now && uint_arg(&args, "maxChanges")? == Some(0) {
        return Err(MethodError::new("tooManyChanges"));
    }
    let mut response = json!({
        "accountId": account.id,
        "oldQueryState": since,
        "newQueryState": query_state(usage),
        "removed": if before && !now { vec![ID] } else { vec![] },
        "added": if now && !before { vec![json!({"id": ID, "index": 0})] } else { vec![] },
    });
    if bool_arg(&args, "calculateTotal")? {
        response["total"] = json!(usize::from(now));
    }
    Ok(vec![("Quota/queryChanges".to_string(), response)])
}
