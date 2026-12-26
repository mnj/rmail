//! Looking at what was recorded.

use std::path::Path;

use anyhow::Result;
use rusqlite::types::Value as Sql;
use serde::Serialize;

use super::{Detail, Kind, ensure_schema};

/// The most entries of one page.
pub const MAX_PAGE: usize = 500;
/// The most names to choose from.
const MAX_PEOPLE: usize = 100;
/// The longest text to look for.
const MAX_QUERY: usize = 200;

/// Which entries to show. All of these have to fit.
#[derive(Debug, Clone, Default)]
pub struct Filter {
    /// An administrator or system user, by the whole name.
    pub who: Option<String>,
    pub kind: Option<Kind>,
    /// A mailbox, alias or setting, by the whole name.
    pub object: Option<String>,
    /// A domain, with all addresses in it.
    pub domain: Option<String>,
    /// Anywhere in what an entry says.
    pub text: Option<String>,
    /// The first and last moment, in Unix seconds.
    pub from: Option<i64>,
    pub to: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Stored {
    pub id: i64,
    pub at: i64,
    /// Of entries that count several: when the last one was.
    pub last_at: Option<i64>,
    pub times: i64,
    /// Empty when that is not known, as for a sign-in that failed.
    pub who: String,
    pub note: Option<String>,
    pub via: String,
    pub address: Option<String>,
    pub kind: String,
    pub action: String,
    pub object: Option<String>,
    pub domain: Option<String>,
    pub summary: String,
    pub details: Vec<Detail>,
    pub result: String,
    pub reason: Option<String>,
    pub operation: String,
}

#[derive(Debug, Serialize)]
pub struct Page {
    /// Newest first.
    pub entries: Vec<Stored>,
    /// The `before` of the next page, if there is more.
    pub next: Option<i64>,
}

fn given(text: &Option<String>) -> Option<&str> {
    text.as_deref().map(str::trim).filter(|it| !it.is_empty())
}

impl Filter {
    /// The conditions, and what goes into them.
    fn conditions(&self) -> (Vec<String>, Vec<Sql>) {
        let mut conditions = Vec::new();
        let mut values: Vec<Sql> = Vec::new();
        let mut add = |condition: &str, value: Sql| {
            values.push(value);
            conditions.push(condition.replace('?', &format!("?{}", values.len())));
        };
        if let Some(who) = given(&self.who) {
            add("who = ?", who.to_string().into());
        }
        if let Some(kind) = self.kind {
            add("kind = ?", kind.as_str().to_string().into());
        }
        if let Some(object) = given(&self.object) {
            // As addresses are recorded, however the domain was typed.
            let object = crate::domain::canonicalize_mailbox_address(object)
                .unwrap_or_else(|_| object.to_string());
            add("object = ? COLLATE NOCASE", object.into());
        }
        if let Some(domain) = given(&self.domain) {
            let domain = crate::domain::canonicalize_domain(domain)
                .unwrap_or_else(|_| domain.to_ascii_lowercase());
            add("domain = ?", domain.into());
        }
        if let Some(from) = self.from {
            add("coalesce(last_at, at) >= ?", from.into());
        }
        if let Some(to) = self.to {
            add("at <= ?", to.into());
        }
        // Each word by itself: "deleted ann" is how people ask.
        for word in given(&self.text).unwrap_or("").split_whitespace().take(8) {
            let word: String = word.chars().take(MAX_QUERY).collect();
            let word = word
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            add(
                "(summary || ' ' || who || ' ' || coalesce(note, '') || ' ' || coalesce(address, '')
                   || ' ' || coalesce(object, '') || ' ' || coalesce(reason, '')
                   || ' ' || coalesce(details, '')) LIKE ? ESCAPE '\\'",
                format!("%{word}%").into(),
            );
        }
        (conditions, values)
    }
}

/// A page of entries, newest first, before the one numbered `before`.
pub fn list(db: &Path, filter: &Filter, before: Option<i64>, limit: usize) -> Result<Page> {
    let conn = crate::sqlite_pool::connection(db)?;
    ensure_schema(&conn)?;
    let limit = limit.clamp(1, MAX_PAGE);
    let (mut conditions, mut values) = filter.conditions();
    if let Some(before) = before {
        values.push(before.into());
        conditions.push(format!("id < ?{}", values.len()));
    }
    let conditions = match conditions.is_empty() {
        true => String::new(),
        false => format!("WHERE {}", conditions.join(" AND ")),
    };
    let mut statement = conn.prepare(&format!(
        "SELECT id, at, last_at, times, who, note, via, address, kind, action, object, domain,
             summary, details, result, reason, operation
         FROM activity {conditions} ORDER BY id DESC LIMIT {}",
        limit + 1
    ))?;
    let rows = statement.query_map(rusqlite::params_from_iter(values), |row| {
        let details: Option<String> = row.get(13)?;
        Ok(Stored {
            id: row.get(0)?,
            at: row.get(1)?,
            last_at: row.get(2)?,
            times: row.get(3)?,
            who: row.get(4)?,
            note: row.get(5)?,
            via: row.get(6)?,
            address: row.get(7)?,
            kind: row.get(8)?,
            action: row.get(9)?,
            object: row.get(10)?,
            domain: row.get(11)?,
            summary: row.get(12)?,
            // One that cannot be read does not hide the entry.
            details: details
                .and_then(|text| serde_json::from_str(&text).ok())
                .unwrap_or_default(),
            result: row.get(14)?,
            reason: row.get(15)?,
            operation: row.get(16)?,
        })
    })?;
    let mut entries = rows.collect::<rusqlite::Result<Vec<_>>>()?;
    let more = entries.len() > limit;
    entries.truncate(limit);
    let next = entries.last().filter(|_| more).map(|last| last.id);
    Ok(Page { entries, next })
}

/// Everybody who has an entry, by name.
pub fn people(db: &Path) -> Result<Vec<String>> {
    let conn = crate::sqlite_pool::connection(db)?;
    ensure_schema(&conn)?;
    // From one name to the next in the index, not through every entry.
    let mut statement = conn.prepare(
        "WITH RECURSIVE people(who) AS (
             SELECT min(who) FROM activity WHERE who > ''
             UNION ALL
             SELECT (SELECT min(who) FROM activity WHERE who > people.who)
             FROM people WHERE people.who IS NOT NULL
         )
         SELECT who FROM people WHERE who IS NOT NULL LIMIT ?1",
    )?;
    let rows = statement.query_map([MAX_PEOPLE as i64], |row| row.get(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub const CSV_HEADER: &str = "Time (UTC),Last time (UTC),Times,Who,Note,Via,Address,Kind,What,About,Result,Reason,Details\r\n";

/// One line of a table for a spreadsheet.
pub fn csv_row(entry: &Stored) -> String {
    let time = |at: i64| {
        chrono::DateTime::from_timestamp(at, 0)
            .map(|at| at.format("%Y-%m-%d %H:%M:%S").to_string())
            .unwrap_or_default()
    };
    let details = entry
        .details
        .iter()
        .map(|detail| match (&detail.before, &detail.after) {
            (Some(before), Some(after)) => format!("{}: {before} -> {after}", detail.name),
            (_, Some(after)) => format!("{}: {after}", detail.name),
            (Some(before), None) => format!("{}: was {before}", detail.name),
            (None, None) => detail.name.clone(),
        })
        .collect::<Vec<_>>()
        .join("; ");
    let kind = Kind::parse(&entry.kind).map_or(&*entry.kind, |kind| kind.label());
    let optional = |text: &Option<String>| text.clone().unwrap_or_default();
    let mut line = [
        time(entry.at),
        entry.last_at.map(time).unwrap_or_default(),
        entry.times.to_string(),
        entry.who.clone(),
        optional(&entry.note),
        entry.via.clone(),
        optional(&entry.address),
        kind.to_string(),
        entry.summary.clone(),
        optional(&entry.object),
        entry.result.clone(),
        optional(&entry.reason),
        details,
    ]
    .map(|text| cell(&text))
    .join(",");
    line.push_str("\r\n");
    line
}

/// `text` as one cell. A spreadsheet takes what begins with one of these for
/// a formula, and runs it; behind an apostrophe it is text.
fn cell(text: &str) -> String {
    let is_formula = text
        .trim_start()
        .starts_with(['=', '+', '-', '@', '＝', '＋', '－', '＠'])
        || text.starts_with(['\t', '\r', '\n']);
    let guard = if is_formula { "'" } else { "" };
    format!("\"{guard}{}\"", text.replace('"', "\"\""))
}
