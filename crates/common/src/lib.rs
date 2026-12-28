//! rmail_common: shared utilities and types

// These data-access and protocol APIs deliberately mirror records/wire fields.
// Grouping them solely to satisfy lint thresholds would obscure their call sites.
#![allow(clippy::too_many_arguments, clippy::type_complexity)]

pub mod access;
pub mod accounts;
pub mod acl;
pub mod acme;
pub mod address_list;
pub mod admin_setup;
pub mod alerts;
pub mod auth;
pub mod backup;
mod backup_rotation;
pub mod backup_state;
pub mod backup_turn;
pub mod cancel;
pub mod checkup;
pub mod classifier_control;
pub mod classifier_models;
pub mod classifier_store;
pub mod compose;
pub mod compose_ai;
pub mod compose_html;
pub mod compose_store;
pub mod config;
pub mod conversations;
pub mod dav;
pub mod db;
pub mod deliverability;
pub mod directory;
pub mod discovery;
pub mod dkim;
pub mod dmarc_reports;
pub mod dns;
pub mod dnsbl;
pub mod dnscheck;
pub mod domain;
pub mod draft_protection;
pub mod etrn;
pub mod feedback;
pub mod folder_sync;
pub mod folder_view;
pub mod greylist;
pub mod heartbeat;
pub mod hold;
pub mod http;
pub mod imap_state;
pub mod jmap;
pub mod journal;
mod leftovers;
pub mod local_submit;
pub mod logfile;
pub mod mail_auth;
pub mod maildir;
pub mod message_size;
pub mod message_trace;
pub mod metrics;
pub mod mime;
pub mod mime_section;
pub mod net;
pub mod oauth;
pub mod offsite;
pub mod oidc;
pub mod outbound;
pub mod part_delivered;
pub mod privileges;
pub mod proxy;
pub mod recipient;
pub mod redirects;
pub mod relay_form;
mod replace_dir;
pub mod resources;
pub mod restart;
mod restored;
pub mod retention;
pub mod runtime;
pub mod scanner;
pub mod search_index;
pub mod settings;
pub mod shell;
pub mod sieve_duplicates;
pub mod signed;
pub mod sqlite_pool;
pub mod srs;
pub mod startup;
mod state_indexes;
pub mod static_files;
pub mod subject;
pub mod terminal;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
pub mod throttle;
pub mod tls;
pub mod tlsrpt;
pub mod trace_headers;
pub mod tracking;
pub mod transport;
pub mod turns;
pub mod two_factor;
pub mod urlauth;
pub mod websession;

#[doc(hidden)]
pub use serde_json;

pub fn hello() -> &'static str {
    "rmail_common"
}
