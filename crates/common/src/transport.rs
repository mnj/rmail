//! Delivery routes: per-domain next hops for outbound mail, stored in the
//! `transport_routes` table. A route for `*` applies to every domain without
//! its own route, which makes it a smarthost. Domains without a route are
//! delivered to their MX hosts.

use std::path::Path;

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "lowercase")]
pub enum RouteAction {
    /// Hand the mail to `host:port` instead of the MX hosts.
    Relay {
        host: String,
        port: u16,
        /// TLS from the first byte (usually port 465) instead of STARTTLS.
        #[serde(default)]
        implicit_tls: bool,
        /// AUTH PLAIN credentials; sent only over TLS.
        #[serde(default)]
        username: Option<String>,
        #[serde(default, skip_serializing)]
        password: Option<String>,
    },
    /// Refuse the mail with this SMTP reply (e.g. "550 5.1.2 No such domain").
    Reject { reply: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Route {
    /// A domain, or `*` for the default route.
    pub domain: String,
    #[serde(flatten)]
    pub action: RouteAction,
    /// Whether a password is stored (the password itself is never returned).
    pub has_password: bool,
    /// Set while the relay refuses the stored credentials. Its mail waits in
    /// the queue until they are corrected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_failure: Option<AuthFailure>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuthFailure {
    /// The relay's reply to the latest refused attempt.
    pub error: String,
    /// Unix time of the first refusal since the credentials last worked.
    pub since: i64,
}

/// Relays that refuse their credentials, by route. A table of its own, so
/// that daemons work on a database from before it existed.
const AUTH_FAILURES_SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS relay_auth_failures (
        domain TEXT PRIMARY KEY,
        error TEXT NOT NULL,
        since INTEGER NOT NULL
    ) WITHOUT ROWID;
";

fn open(db_path: &Path) -> Result<Connection> {
    let conn = Connection::open(db_path)?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    conn.execute_batch(AUTH_FAILURES_SCHEMA)?;
    Ok(conn)
}

fn normalize_domain(domain: &str) -> Result<String> {
    let domain = domain.trim();
    if domain == "*" {
        return Ok(domain.to_string());
    }
    crate::domain::canonicalize_domain(domain)
}

fn validate(action: &RouteAction) -> Result<()> {
    match action {
        RouteAction::Relay {
            host,
            port,
            username,
            password,
            ..
        } => {
            crate::domain::canonicalize_domain(host)
                .or_else(|_| host.parse::<std::net::IpAddr>().map(|_| host.clone()))
                .with_context(|| format!("invalid relay host {host:?}"))?;
            if *port == 0 {
                bail!("the relay port must not be 0");
            }
            if username.is_some() != password.is_some() {
                bail!("give both a username and a password, or neither");
            }
        }
        RouteAction::Reject { reply } => {
            let code = reply.get(..3).and_then(|code| code.parse::<u16>().ok());
            if !code.is_some_and(|code| (400..600).contains(&code)) || reply.contains(['\r', '\n'])
            {
                bail!(
                    "a reject reply starts with a 4xx or 5xx code, e.g. \"550 5.1.2 No such domain\""
                );
            }
        }
    }
    Ok(())
}

/// Store the route for `domain` (or `*`), replacing any earlier one. A relay
/// route given without a password keeps the stored password when the
/// username is unchanged, so editing the host does not require retyping it.
pub fn set_route(db_path: &Path, domain: &str, mut action: RouteAction) -> Result<Route> {
    let domain = normalize_domain(domain)?;
    if matches!(
        &action,
        RouteAction::Relay {
            password: Some(_),
            ..
        }
    ) {
        crate::activity::note("Password", None, Some("set".to_string()));
    }
    if let RouteAction::Relay {
        username, password, ..
    } = &mut action
        && username.is_some()
        && password.is_none()
        && let Some(Route {
            action:
                RouteAction::Relay {
                    username: stored_user,
                    password: stored_password,
                    ..
                },
            ..
        }) = get_route_with_secret(db_path, &domain)?
        && stored_user == *username
    {
        *password = stored_password;
    }
    validate(&action)?;
    let before = match crate::activity::is_pending() {
        true => get_route(db_path, &domain)?,
        false => None,
    };
    if before.is_none() {
        crate::activity::note_new();
    }
    let mut conn = open(db_path)?;
    let tx = conn.transaction()?;
    let (kind, host, port, implicit_tls, username, password, reply) = match &action {
        RouteAction::Relay {
            host,
            port,
            implicit_tls,
            username,
            password,
        } => (
            "relay",
            Some(host.clone()),
            Some(*port),
            *implicit_tls,
            username.clone(),
            password.clone(),
            None,
        ),
        RouteAction::Reject { reply } => {
            ("reject", None, None, false, None, None, Some(reply.clone()))
        }
    };
    tx.execute(
        "INSERT OR REPLACE INTO transport_routes
           (domain, kind, host, port, implicit_tls, username, password, reply, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, strftime('%s','now'))",
        params![
            domain,
            kind,
            host,
            port,
            implicit_tls,
            username,
            password,
            reply
        ],
    )?;
    crate::activity::note(
        "Mail goes",
        before.as_ref().map(|route| described(&route.action)),
        Some(described(&action)),
    );
    crate::activity::write_in(&tx)?;
    // Whatever was refused is in the past; the next delivery tells.
    tx.execute(
        "DELETE FROM relay_auth_failures WHERE domain = ?1",
        params![domain],
    )?;
    tx.commit()?;
    get_route(db_path, &domain)?.context("stored route vanished")
}

pub fn delete_route(db_path: &Path, domain: &str) -> Result<bool> {
    let domain = normalize_domain(domain)?;
    let mut conn = open(db_path)?;
    let tx = conn.transaction()?;
    let deleted = tx.execute(
        "DELETE FROM transport_routes WHERE domain = ?1",
        params![domain],
    )?;
    tx.execute(
        "DELETE FROM relay_auth_failures WHERE domain = ?1",
        params![domain],
    )?;
    if deleted > 0 {
        crate::activity::write_in(&tx)?;
    }
    tx.commit()?;
    Ok(deleted > 0)
}

/// A route as it is recorded. Not the name it signs in with: for some relays
/// that is the secret.
fn described(action: &RouteAction) -> String {
    match action {
        RouteAction::Relay {
            host,
            port,
            username,
            ..
        } => {
            let sign_in = if username.is_some() {
                "with a sign-in"
            } else {
                "without a sign-in"
            };
            format!("through {host}:{port}, {sign_in}")
        }
        RouteAction::Reject { reply } => format!("nowhere; refused with “{reply}”"),
    }
}

/// Note that the relay of `route` refused its credentials with `error`.
/// Ignored when the route was edited since `route` was looked up, so a
/// delivery that was under way cannot blame the new credentials.
pub fn record_auth_failure(db_path: &Path, route: &Route, error: &str) -> Result<()> {
    let RouteAction::Relay {
        host,
        port,
        username,
        password,
        ..
    } = &route.action
    else {
        return Ok(());
    };
    let error: String = error.chars().take(500).collect();
    open(db_path)?.execute(
        "INSERT INTO relay_auth_failures (domain, error, since)
         SELECT domain, ?2, strftime('%s','now') FROM transport_routes
          WHERE domain = ?1 AND host IS ?3 AND port IS ?4 AND username IS ?5 AND password IS ?6
         ON CONFLICT(domain) DO UPDATE SET error = excluded.error",
        params![route.domain, error, host, port, username, password],
    )?;
    Ok(())
}

/// Note that the relay of the route for `domain` accepted its credentials.
pub fn clear_auth_failure(db_path: &Path, domain: &str) -> Result<()> {
    open(db_path)?.execute(
        "DELETE FROM relay_auth_failures WHERE domain = ?1",
        params![domain],
    )?;
    Ok(())
}

const SELECT: &str = "SELECT r.domain, kind, host, port, implicit_tls, username, password, reply,
        f.error, f.since
   FROM transport_routes r LEFT JOIN relay_auth_failures f ON f.domain = r.domain";

fn row_to_route(row: &rusqlite::Row<'_>) -> rusqlite::Result<Route> {
    let kind: String = row.get(1)?;
    let password: Option<String> = row.get(6)?;
    let action = if kind == "reject" {
        RouteAction::Reject {
            reply: row.get::<_, Option<String>>(7)?.unwrap_or_default(),
        }
    } else {
        RouteAction::Relay {
            host: row.get::<_, Option<String>>(2)?.unwrap_or_default(),
            port: row.get::<_, Option<u16>>(3)?.unwrap_or(25),
            implicit_tls: row.get(4)?,
            username: row.get(5)?,
            password: password.clone(),
        }
    };
    Ok(Route {
        domain: row.get(0)?,
        action,
        has_password: password.is_some(),
        auth_failure: row
            .get::<_, Option<String>>(8)?
            .zip(row.get(9)?)
            .map(|(error, since)| AuthFailure { error, since }),
    })
}

fn get_route_with_secret(db_path: &Path, domain: &str) -> Result<Option<Route>> {
    Ok(open(db_path)?
        .query_row(
            &format!("{SELECT} WHERE r.domain = ?1"),
            params![domain],
            row_to_route,
        )
        .optional()?)
}

fn without_secret(mut route: Route) -> Route {
    if let RouteAction::Relay { password, .. } = &mut route.action {
        *password = None;
    }
    route
}

/// The route stored for exactly `domain` (or `*`), without its password.
pub fn get_route(db_path: &Path, domain: &str) -> Result<Option<Route>> {
    Ok(get_route_with_secret(db_path, &normalize_domain(domain)?)?.map(without_secret))
}

/// Every route, without passwords.
pub fn list_routes(db_path: &Path) -> Result<Vec<Route>> {
    list_routes_in(&open(db_path)?)
}

pub(crate) fn list_routes_in(conn: &Connection) -> Result<Vec<Route>> {
    let mut statement =
        conn.prepare(&format!("{SELECT} ORDER BY r.domain = '*' DESC, r.domain"))?;
    let routes = statement
        .query_map([], row_to_route)?
        .map(|route| route.map(without_secret))
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(routes)
}

/// How to deliver mail for `domain`: its own route, else the `*` route,
/// else `None` (deliver to the MX hosts). Includes the relay password.
pub fn lookup(db_path: &Path, domain: &str) -> Result<Option<Route>> {
    let domain = crate::domain::canonicalize_domain(domain)?;
    if let Some(route) = get_route_with_secret(db_path, &domain)? {
        return Ok(Some(route));
    }
    get_route_with_secret(db_path, "*")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rmail.db");
        crate::db::init_db(&path).unwrap();
        (dir, path)
    }

    fn relay(host: &str, user: Option<&str>, password: Option<&str>) -> RouteAction {
        RouteAction::Relay {
            host: host.into(),
            port: 587,
            implicit_tls: false,
            username: user.map(Into::into),
            password: password.map(Into::into),
        }
    }

    #[test]
    fn domain_routes_win_over_the_default_route() {
        let (_dir, db) = db();
        assert_eq!(lookup(&db, "example.net").unwrap(), None);
        set_route(&db, "*", relay("smarthost.example", Some("u"), Some("p"))).unwrap();
        set_route(
            &db,
            "Blocked.Example",
            RouteAction::Reject {
                reply: "550 5.1.2 No such domain".into(),
            },
        )
        .unwrap();
        let fallback = lookup(&db, "example.net").unwrap().unwrap();
        assert_eq!(fallback.domain, "*");
        assert_eq!(
            fallback.action,
            relay("smarthost.example", Some("u"), Some("p"))
        );
        assert!(matches!(
            lookup(&db, "blocked.example").unwrap().unwrap().action,
            RouteAction::Reject { .. }
        ));
        // Listings never carry the password.
        let listed = list_routes(&db).unwrap();
        assert_eq!(listed[0].domain, "*");
        assert!(listed[0].has_password);
        assert_eq!(
            listed[0].action,
            relay("smarthost.example", Some("u"), None)
        );
        assert!(delete_route(&db, "*").unwrap());
        assert_eq!(lookup(&db, "example.net").unwrap(), None);
    }

    #[test]
    fn refused_credentials_are_noted_until_they_work_or_change() {
        let (_dir, db) = db();
        // A database from before the table existed.
        Connection::open(&db)
            .unwrap()
            .execute_batch("DROP TABLE IF EXISTS relay_auth_failures")
            .unwrap();
        let noted = || get_route(&db, "*").unwrap().unwrap().auth_failure;
        set_route(&db, "*", relay("relay.example", Some("u"), Some("old"))).unwrap();
        let route = lookup(&db, "x.example").unwrap().unwrap();
        assert_eq!(route.auth_failure, None);

        record_auth_failure(&db, &route, "535 5.7.8 bad password").unwrap();
        let first = noted().unwrap();
        assert_eq!(first.error, "535 5.7.8 bad password");
        Connection::open(&db)
            .unwrap()
            .execute("UPDATE relay_auth_failures SET since = 1000", [])
            .unwrap();
        record_auth_failure(&db, &route, "535 5.7.8 still bad").unwrap();
        assert_eq!(
            noted(),
            Some(AuthFailure {
                error: "535 5.7.8 still bad".into(),
                since: 1000
            })
        );
        assert!(list_routes(&db).unwrap()[0].auth_failure.is_some());
        clear_auth_failure(&db, "*").unwrap();
        assert_eq!(noted(), None);

        // Correcting the password clears the note, and a delivery that still
        // used the old one does not bring it back.
        record_auth_failure(&db, &route, "535").unwrap();
        set_route(&db, "*", relay("relay.example", Some("u"), Some("new"))).unwrap();
        assert_eq!(noted(), None);
        record_auth_failure(&db, &route, "535").unwrap();
        assert_eq!(noted(), None);

        let route = lookup(&db, "x.example").unwrap().unwrap();
        record_auth_failure(&db, &route, "535").unwrap();
        assert!(delete_route(&db, "*").unwrap());
        set_route(&db, "*", relay("relay.example", None, None)).unwrap();
        assert_eq!(noted(), None);
    }

    #[test]
    fn editing_a_relay_keeps_its_password_and_routes_are_validated() {
        let (_dir, db) = db();
        set_route(&db, "*", relay("old.example", Some("u"), Some("p"))).unwrap();
        set_route(&db, "*", relay("new.example", Some("u"), None)).unwrap();
        assert_eq!(
            lookup(&db, "x.example").unwrap().unwrap().action,
            relay("new.example", Some("u"), Some("p"))
        );
        // A new username needs its own password.
        assert!(set_route(&db, "*", relay("new.example", Some("v"), None)).is_err());
        assert!(set_route(&db, "*", relay("bad host", None, None)).is_err());
        assert!(
            set_route(
                &db,
                "x.example",
                RouteAction::Reject {
                    reply: "nope".into()
                }
            )
            .is_err()
        );
    }
}
