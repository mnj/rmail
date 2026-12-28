use anyhow::{Context, Result};
use argon2::{
    Argon2,
    password_hash::{PasswordHasher, SaltString},
};
use clap::{Parser, Subcommand};
use rand::rngs::OsRng;
use rmail_common::terminal::{self, printable};
use rmail_common::{
    config::{Config, StoragePaths, default_config_path, default_mail_root},
    maildir, privileges,
};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod alerts;
mod doctor;
mod messages;
mod unit_paths;

const RMAIL_SYSTEMD_UNITS: &[&str] = &[
    "rmail_smtpd.service",
    "rmail_imapd.service",
    "rmail_web.service",
    "rmail_webmail.service",
    "rmail_outbound.service",
    "rmail_classifier.service",
];

/// rmail_ctl: minimal control CLI for managing mailboxes and generating password hashes.
#[derive(Parser)]
#[command(name = "rmail_ctl")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate Argon2 password hash from plaintext password
    Hash {
        /// Password to hash (avoid passing on command line in production)
        password: String,
    },
    /// Initialize the SQLite database schema
    InitDb {
        /// optional db path (defaults to config global.db_path)
        #[arg(long)]
        db_path: Option<String>,
        /// optional config path (defaults to RMAIL_CONFIG or /etc/rmail/config.toml)
        #[arg(long)]
        config: Option<String>,
    },
    /// Create a mailbox; an address that already has one is refused
    AddMailbox {
        /// mailbox address, e.g., user@example.com
        address: String,
        /// The password. Other users of this machine can see it while the
        /// command runs; when omitted, it is asked for on a terminal or read
        /// as one line from standard input
        #[arg(long, conflicts_with_all = ["password_hash", "no_password"])]
        password: Option<String>,
        /// precomputed password hash (PHC string) — use instead of --password
        #[arg(long, conflicts_with = "no_password")]
        password_hash: Option<String>,
        /// Create it without a password; it can only receive mail until one is set
        #[arg(long)]
        no_password: bool,
        /// optional explicit maildir path
        #[arg(long)]
        maildir: Option<String>,
        /// storage quota in MiB; zero removes the limit
        #[arg(long)]
        quota_mib: Option<u64>,
        /// optional config path (defaults to RMAIL_CONFIG or /etc/rmail/config.toml)
        #[arg(long)]
        config: Option<String>,
    },
    /// Set an existing mailbox's password
    SetPassword {
        /// mailbox address, e.g., user@example.com
        address: String,
        /// New password. Other users of this machine can see it while the
        /// command runs; when omitted, it is asked for on a terminal or read
        /// as one line from standard input
        #[arg(long)]
        password: Option<String>,
        /// Leave the mailbox's app passwords and signed IMAP URLs working; by
        /// default they stop, as whoever knew the old password may have made
        /// some
        #[arg(long)]
        keep_app_passwords: bool,
        /// optional config path (defaults to RMAIL_CONFIG or /etc/rmail/config.toml)
        #[arg(long)]
        config: Option<String>,
    },
    /// Set or remove an existing mailbox's storage quota
    SetQuota {
        /// mailbox address, e.g., user@example.com
        address: String,
        /// Quota in MiB; 0 removes it
        quota_mib: u64,
        /// optional config path (defaults to RMAIL_CONFIG or /etc/rmail/config.toml)
        #[arg(long)]
        config: Option<String>,
    },
    /// Delete a mailbox: it can no longer sign in or receive mail. Its data
    /// moves to removed-accounts under the mail root; nothing stored is deleted
    DeleteMailbox {
        /// mailbox address, e.g., user@example.com
        address: String,
        /// Do not ask for confirmation
        #[arg(short = 'y', long)]
        yes: bool,
        /// optional config path (defaults to RMAIL_CONFIG or /etc/rmail/config.toml)
        #[arg(long)]
        config: Option<String>,
    },
    /// Delete a domain: its mailboxes (as delete-mailbox does), aliases,
    /// catchall and policies. DKIM keys and routes stay
    DeleteDomain {
        domain: String,
        /// Do not ask for confirmation
        #[arg(short = 'y', long)]
        yes: bool,
        /// optional config path (defaults to RMAIL_CONFIG or /etc/rmail/config.toml)
        #[arg(long)]
        config: Option<String>,
    },
    /// List mailboxes
    List {
        /// optional config path (defaults to RMAIL_CONFIG or /etc/rmail/config.toml)
        #[arg(long)]
        config: Option<String>,
    },
    /// Automatic TLS certificates (ACME / Let's Encrypt), configured with the acme.* settings
    Acme {
        #[command(subcommand)]
        action: AcmeAction,
        /// optional config path (defaults to RMAIL_CONFIG or /etc/rmail/config.toml)
        #[arg(long, global = true)]
        config: Option<String>,
    },
    /// Delivery routes: send a domain's mail (or, with `*`, all mail) via a
    /// relay host instead of its MX hosts, or refuse it
    Transport {
        #[command(subcommand)]
        action: TransportAction,
        /// optional config path (defaults to RMAIL_CONFIG or /etc/rmail/config.toml)
        #[arg(long, global = true)]
        config: Option<String>,
    },
    /// Sharing: which folders (IMAP ACL), calendars and address books an
    /// account shares, and with whom
    Share {
        #[command(subcommand)]
        action: ShareAction,
        /// optional config path (defaults to RMAIL_CONFIG or /etc/rmail/config.toml)
        #[arg(long, global = true)]
        config: Option<String>,
    },
    /// Two-factor sign-in: reset a user's, or require it for a domain
    TwoFactor {
        #[command(subcommand)]
        action: TwoFactorAction,
        /// optional config path (defaults to RMAIL_CONFIG or /etc/rmail/config.toml)
        #[arg(long, global = true)]
        config: Option<String>,
    },
    /// How long each domain keeps mail in Trash, Junk and everywhere
    Retention {
        #[command(subcommand)]
        action: RetentionAction,
        /// optional config path (defaults to RMAIL_CONFIG or /etc/rmail/config.toml)
        #[arg(long, global = true)]
        config: Option<String>,
    },
    /// Legal hold: nothing in a mailbox can be permanently deleted
    Hold {
        #[command(subcommand)]
        action: HoldAction,
        /// optional config path (defaults to RMAIL_CONFIG or /etc/rmail/config.toml)
        #[arg(long, global = true)]
        config: Option<String>,
    },
    /// Journaling: a copy of a domain's mail kept in an archive mailbox
    Journal {
        #[command(subcommand)]
        action: JournalAction,
        /// optional config path (defaults to RMAIL_CONFIG or /etc/rmail/config.toml)
        #[arg(long, global = true)]
        config: Option<String>,
    },
    /// Back up or restore the server's data, or one account
    Backup {
        #[command(subcommand)]
        action: BackupAction,
        /// optional config path (defaults to RMAIL_CONFIG or /etc/rmail/config.toml)
        #[arg(long, global = true)]
        config: Option<String>,
    },
    /// Rooms and equipment: mailboxes that answer invitations themselves
    Resource {
        #[command(subcommand)]
        action: ResourceAction,
        /// optional config path (defaults to RMAIL_CONFIG or /etc/rmail/config.toml)
        #[arg(long, global = true)]
        config: Option<String>,
    },
    /// The global address list, and free-busy visibility across domains
    Directory {
        #[command(subcommand)]
        action: DirectoryAction,
        /// optional config path (defaults to RMAIL_CONFIG or /etc/rmail/config.toml)
        #[arg(long, global = true)]
        config: Option<String>,
    },
    /// DKIM signing keys and the ARC sealing key, stored in the database
    Dkim {
        #[command(subcommand)]
        action: DkimAction,
        /// optional config path (defaults to RMAIL_CONFIG or /etc/rmail/config.toml)
        #[arg(long, global = true)]
        config: Option<String>,
    },
    /// Abuse feedback (ARF) reports received at the feedback loop addresses
    /// (security.feedback_addresses)
    Feedback {
        #[command(subcommand)]
        action: FeedbackAction,
        /// optional config path (defaults to RMAIL_CONFIG or /etc/rmail/config.toml)
        #[arg(long, global = true)]
        config: Option<String>,
    },
    /// Aggregate and enqueue DMARC RUA reports for unreported events in the DB
    SendDmarcReports {
        /// optional config path (defaults to RMAIL_CONFIG or /etc/rmail/config.toml)
        #[arg(long)]
        config: Option<String>,
    },
    /// Check that this server is safe, reachable and backed up, and say what to
    /// do about what is not
    ///
    /// Changes nothing and sends no mail. The admin console shows the same
    /// list on its Overview.
    ///
    /// Exit status: 0 when all is well or there is only advice, 1 for
    /// warnings, 2 for problems, 3 when the check could not be made.
    Doctor {
        #[command(flatten)]
        args: doctor::DoctorArgs,
        /// optional config path (defaults to RMAIL_CONFIG or /etc/rmail/config.toml)
        #[arg(long)]
        config: Option<String>,
    },
    /// What is broken now, and whether you are told
    Alerts {
        #[command(subcommand)]
        action: alerts::AlertsAction,
        /// optional config path (defaults to RMAIL_CONFIG or /etc/rmail/config.toml)
        #[arg(long, global = true)]
        config: Option<String>,
    },
    /// Show or change database-managed settings (the same ones the admin UI edits)
    Settings {
        #[command(subcommand)]
        action: SettingsAction,
        /// optional config path (defaults to RMAIL_CONFIG or /etc/rmail/config.toml)
        #[arg(long, global = true)]
        config: Option<String>,
    },
    /// Discard the full-text search index so the next search rebuilds it
    SearchReindex {
        /// Account address; omit when using --all
        address: Option<String>,
        /// Reset every account
        #[arg(long)]
        all: bool,
        /// optional config path (defaults to RMAIL_CONFIG or /etc/rmail/config.toml)
        #[arg(long)]
        config: Option<String>,
    },
    /// Show the code that creates the first admin account in the console
    SetupCode {
        /// optional config path (defaults to RMAIL_CONFIG or /etc/rmail/config.toml)
        #[arg(long)]
        config: Option<String>,
    },
    /// Set the admin console username and password
    AdminPassword {
        /// Admin username
        #[arg(long, default_value = "admin")]
        user: String,
        /// Password; read from standard input when omitted
        #[arg(long)]
        password: Option<String>,
        /// Leave the console's app passwords working; by default they stop,
        /// as whoever knew the old password may have made some
        #[arg(long)]
        keep_app_passwords: bool,
        /// optional config path (defaults to RMAIL_CONFIG or /etc/rmail/config.toml)
        #[arg(long)]
        config: Option<String>,
    },
    /// Control rMail systemd services
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
    /// Watch live inbound and outbound SMTP activity
    Watch {
        /// Mail root (defaults to RMAIL_MAIL_ROOT or the configured one)
        #[arg(long)]
        mail_root: Option<String>,
        /// Print a stream instead of opening the full-screen interface
        #[arg(long)]
        plain: bool,
        /// Number of durable events to load initially
        #[arg(long, default_value_t = 250)]
        history: usize,
    },
    /// Show durable tracking events for a message ID
    Track {
        message_id: String,
        /// Mail root (defaults to RMAIL_MAIL_ROOT or the configured one)
        #[arg(long)]
        mail_root: Option<String>,
        #[arg(long, default_value_t = 500)]
        limit: usize,
    },
    /// Find out what happened to a message
    Messages {
        #[command(subcommand)]
        action: messages::Action,
        /// Mail root (defaults to RMAIL_MAIL_ROOT or the configured one)
        #[arg(long, global = true)]
        mail_root: Option<String>,
    },
}

/// An account that was removed is out of use, but programs that had it open
/// may not know yet. The locks that keep them from its files end with this
/// process.
fn settle_removals() {
    rmail_common::accounts::settle(|| {
        println!(
            "Waiting a few seconds for running services to let go of the old data; \
             please do not interrupt this"
        );
    });
}

fn print_removed(removed: &rmail_common::accounts::Removed) {
    match &removed.kept_at {
        Some(path) => println!(
            "Removed {}; its data is in {}",
            removed.address,
            path.display()
        ),
        None => println!("Removed {}", removed.address),
    }
    if removed.unscheduled > 0 {
        println!(
            "{} scheduled messages will not be sent",
            removed.unscheduled
        );
    }
}

#[derive(Subcommand)]
enum SettingsAction {
    /// List every setting with its stored value or default
    List,
    /// Print one setting as JSON
    Get { key: String },
    /// Store a setting. VALUE is JSON (e.g. 42, true, ["0.0.0.0:25", "[::]:25"]) or plain text
    Set { key: String, value: String },
    /// Remove a stored setting so its default applies
    Unset { key: String },
}

#[derive(Subcommand)]
enum TransportAction {
    /// List routes
    List,
    /// Send mail for DOMAIN (or `*` for every domain without its own route)
    /// to a relay host
    Relay {
        domain: String,
        /// host or host:port (port 25 by default, 465 with --implicit-tls)
        relay: String,
        /// TLS from the first byte instead of STARTTLS
        #[arg(long)]
        implicit_tls: bool,
        /// Authenticate with AUTH PLAIN (only ever sent over TLS)
        #[arg(long)]
        user: Option<String>,
        /// Password for --user; read from standard input when omitted
        #[arg(long)]
        password: Option<String>,
    },
    /// Refuse mail for DOMAIN with REPLY, e.g. "550 5.1.2 No such domain"
    Reject { domain: String, reply: String },
    /// Remove DOMAIN's route; its mail goes to the MX hosts again
    Remove { domain: String },
}

#[derive(Subcommand)]
enum TwoFactorAction {
    /// Whether ADDRESS has two-factor sign-in, and its app passwords
    Status { address: String },
    /// Turn off ADDRESS's two-factor sign-in (a lost phone and no recovery
    /// codes); app passwords stay
    Reset { address: String },
    /// Turn off the admin console's two-factor sign-in (a lost phone and no
    /// recovery codes); its app passwords stay
    ResetAdmin,
    /// Require two-factor sign-in for every account in DOMAIN
    Require { domain: String },
    /// Stop requiring it for DOMAIN
    Allow { domain: String },
    /// Domains that require it
    Domains,
}

#[derive(Subcommand)]
enum ResourceAction {
    /// Mark ADDRESS as a room or equipment, or as a person again
    Set {
        address: String,
        /// room, equipment or person
        kind: String,
    },
    /// Have APPROVER (a mailbox) approve the bookings of resource ADDRESS
    /// that fit its calendar, or with "none" let it accept them itself
    Approver { address: String, approver: String },
    /// List the resources
    List,
}

#[derive(Subcommand)]
enum RetentionAction {
    /// Set DOMAIN's limits in days (leave one out to keep that mail for good)
    Set {
        domain: String,
        #[arg(long)]
        trash_days: Option<u32>,
        #[arg(long)]
        junk_days: Option<u32>,
        /// delete anything older, in every folder
        #[arg(long)]
        max_age_days: Option<u32>,
    },
    /// Remove DOMAIN's limits
    Clear { domain: String },
    /// List the domains with limits
    List,
    /// Apply the limits now (webmail does so hourly)
    Run,
}

#[derive(Subcommand)]
enum HoldAction {
    /// Put ADDRESS on legal hold
    On { address: String },
    /// Lift ADDRESS's legal hold
    Off { address: String },
    /// Whether ADDRESS is on hold
    Show { address: String },
}

#[derive(Subcommand)]
enum JournalAction {
    /// Journal DOMAIN's mail to ARCHIVE (a mailbox), or "none" to stop
    Set { domain: String, archive: String },
    /// List the journaled domains
    List,
}

#[derive(Subcommand)]
enum BackupAction {
    /// Back up everything (or one account with --account) to FILE (.tar.zst)
    Create {
        file: String,
        #[arg(long)]
        account: Option<String>,
    },
    /// A dated backup in DIR, keeping the newest of each of the last KEEP days
    /// that have one (0 keeps all; for a nightly timer)
    Rotate {
        dir: String,
        #[arg(long, default_value_t = 7)]
        keep: usize,
    },
    /// What a backup holds
    Show { file: String },
    /// Upload FILE to the configured off-site target (Backup upload settings)
    Upload { file: String },
    /// List the backups at the off-site target
    Remote,
    /// Download backup NAME from the off-site target to FILE
    Fetch { name: String, file: String },
    /// Restore a backup. A full one needs the services stopped; --force
    /// moves existing data aside first. --account takes one account out of a
    /// full backup, with the services running; one account can go to another
    /// address with --as.
    Restore {
        file: String,
        #[arg(long)]
        account: Option<String>,
        #[arg(long)]
        force: bool,
        #[arg(long = "as")]
        as_address: Option<String>,
    },
}

#[derive(Subcommand)]
enum DirectoryAction {
    /// Give everyone in DOMAIN a read-only Directory address book of its people
    Enable { domain: String },
    /// Remove it again
    Disable { domain: String },
    /// Let every domain on this server see DOMAIN's free-busy times (on),
    /// or keep them within the domain (off, the default)
    FreeBusy {
        domain: String,
        #[arg(value_parser = ["on", "off"])]
        shared: String,
    },
    /// Domains that have a directory or share free-busy times
    List,
}

#[derive(Subcommand)]
enum ShareAction {
    /// Folders, calendars and address books ADDRESS shares, and those
    /// shared with it
    List { address: String },
    /// Give GRANTEE ACCESS (read, read-write or none to stop sharing) to
    /// OWNER's calendar NAME (its URL segment, e.g. default)
    Calendar {
        owner: String,
        name: String,
        grantee: String,
        access: String,
    },
    /// Give GRANTEE ACCESS (read, read-write or none to stop sharing) to
    /// OWNER's address book NAME (its URL segment, e.g. default)
    Addressbook {
        owner: String,
        name: String,
        grantee: String,
        access: String,
    },
    /// Give GRANTEE exactly RIGHTS (RFC 4314 letters, e.g. lr to read, lrswite
    /// to read and change) on OWNER's FOLDER; `none` stops sharing
    Set {
        owner: String,
        folder: String,
        grantee: String,
        rights: String,
    },
}

#[derive(Subcommand)]
enum DkimAction {
    /// List keys with the DNS records to publish
    List,
    /// Add a key for DOMAIN under SELECTOR; generated unless --private-key is given.
    /// Every key of a domain signs its mail, so RSA and Ed25519 can run side by side.
    Add {
        domain: String,
        selector: String,
        /// rsa (2048-bit) or ed25519
        #[arg(long, default_value = "rsa")]
        algorithm: String,
        /// Import this PEM private key file instead of generating one
        #[arg(long)]
        private_key: Option<String>,
    },
    /// Delete a key; mail stops being signed with it at once
    Remove { domain: String, selector: String },
    /// Seal mail forwarded by aliases and Sieve redirects with this RSA key (ARC)
    SetArc { domain: String, selector: String },
    /// Stop ARC sealing
    ClearArc,
}

#[derive(Subcommand)]
enum FeedbackAction {
    /// Newest reports, optionally only those about one account or domain
    List {
        /// account address or domain
        #[arg(long)]
        account: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// one JSON object per line
        #[arg(long)]
        json: bool,
    },
    /// Complaints per sender: who draws the most
    Summary {
        #[arg(long, default_value_t = 30)]
        days: i64,
    },
    /// Delete one report by its id
    Delete { id: i64 },
}

#[derive(Subcommand)]
enum AcmeAction {
    /// Request a certificate now and install it; services reload it automatically
    Issue {
        /// Test against Let's Encrypt staging (or the configured CA) without installing anything
        #[arg(long)]
        test: bool,
        /// Exit with status 75 when the services need a restart to use the
        /// certificate, instead of offering one
        #[arg(long, hide = true)]
        report_restart: bool,
    },
    /// Renew the certificate if it is due (rmail_web also does this hourly)
    Renew,
    /// Show the installed certificate and the last ACME run
    Status,
}

#[derive(Subcommand)]
enum ServiceAction {
    /// Start rMail services
    Start(ServiceCommandOptions),
    /// Stop rMail services
    Stop(ServiceCommandOptions),
    /// Restart rMail services
    Restart(ServiceCommandOptions),
    /// Reload rMail services, falling back to restart when reload is unsupported
    Reload(ServiceCommandOptions),
    /// Show rMail service status
    Status(ServiceCommandOptions),
    /// Let the services write where the data is: after moving the mail root or
    /// the database out of /opt/rmail, and once when upgrading such a server
    /// (the package does it)
    Paths {
        /// Also a directory that a link in the mail root or a certificate
        /// setting leads to. These are not opened up by themselves, because
        /// the services can change them; the approval is remembered
        #[arg(long, value_name = "DIRECTORY")]
        allow: Vec<PathBuf>,
        /// Print the certificate directories outside the mail root that
        /// renewals write to, instead
        #[arg(long, hide = true)]
        certificates: bool,
    },
    /// Restart the services named in a request file written by the admin console
    /// (run by rmail_restart.service; the file is consumed)
    ApplyRequest {
        /// Request file, normally <mail_root>/restart-request
        #[arg(long)]
        file: String,
    },
}

#[derive(clap::Args, Clone)]
struct ServiceCommandOptions {
    /// Restrict operation to one or more unit names or short names, e.g. smtpd or rmail_smtpd.service
    #[arg(long = "unit", value_name = "UNIT")]
    units: Vec<String>,
    /// Print systemctl commands without running them
    #[arg(long)]
    dry_run: bool,
}

/// How long a backup waits for another one, or for a restore, to end.
const PATIENCE: std::time::Duration = std::time::Duration::from_secs(6 * 60 * 60);

/// What there is to note about the backup at `path`.
fn made(path: &Path, contents: u64) -> rmail_common::backup_state::Made<'_> {
    rmail_common::backup_state::Made {
        name: path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(""),
        bytes: std::fs::metadata(path).map_or(0, |meta| meta.len()),
        contents,
    }
}

/// The off-site backup target, or an error saying it is not set up.
fn offsite_target(
    cfg: &Config,
    sources: &rmail_common::backup::Sources,
) -> Result<rmail_common::offsite::Target> {
    rmail_common::offsite::target(&cfg.backup_upload, &sources.mail_root)?.ok_or_else(|| {
        anyhow::anyhow!("no backup upload target is set (Backup upload settings in the console)")
    })
}

/// The exit status of a run that got its first certificate installed and
/// leaves restarting the services to the run that started it.
const RESTART_WANTED: i32 = 75;

fn main() -> std::process::ExitCode {
    // The statuses of these two mean something to monitoring, so a mistake in
    // their arguments must not look like a finding.
    let checking = std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "doctor" || arg == "alerts");
    let failure = if checking { doctor::COULD_NOT_RUN } else { 1 };
    let cli = Cli::try_parse().unwrap_or_else(|error| {
        if checking && error.use_stderr() {
            let _ = error.print();
            std::process::exit(i32::from(failure));
        }
        error.exit()
    });
    match start(cli.command) {
        Ok(status) => status.into(),
        Err(error) => {
            // It may quote a server that refused something.
            eprintln!(
                "Error: {}",
                terminal::printable_lines(&format!("{error:?}"))
            );
            failure.into()
        }
    }
}

/// Carry the command out and return the exit status.
fn start(command: Commands) -> Result<u8> {
    if let Commands::Acme {
        action:
            AcmeAction::Issue {
                test: false,
                report_restart: false,
            },
        ..
    } = &command
        && privileges::is_root()
    {
        return issue_as_root().map(|()| 0);
    }
    // A key to import may be one only root can read.
    let import = match &command {
        Commands::Dkim {
            action:
                DkimAction::Add {
                    private_key: Some(path),
                    ..
                },
            ..
        } => Some(std::fs::read_to_string(path).with_context(|| format!("reading {path}"))?),
        _ => None,
    };
    let switched = match command.data()? {
        Some(data) => privileges::become_data_owner(
            data.mail_root.as_deref().map(Path::new),
            data.db_path.as_deref().map(Path::new),
        )?,
        None => false,
    };
    let backup_file = command.backup_file();
    let result = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(command, import));
    if !rmail_common::tracking::finish_notes(Duration::from_secs(30)) {
        eprintln!(
            "Warning: the message history is locked, so it does not say what this did to scheduled messages"
        );
    }
    match result {
        Err(error) if switched && permission_denied(&error) => {
            Err(error.context(denied_hint(backup_file.as_deref())))
        }
        result => result,
    }
}

fn permission_denied(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|error| error.kind() == std::io::ErrorKind::PermissionDenied)
    })
}

/// Why root, having become the owner of the data, was denied something. The
/// error itself names the path; only when that is the backup file the command
/// was given is choosing another place the answer.
fn denied_hint(backup_file: Option<&Path>) -> String {
    let user = std::env::var("USER").unwrap_or_else(|_| "another user".into());
    let mut hint = format!(
        "run by root, this works as {user}, the owner of the mail data, who was denied access"
    );
    if backup_file.is_some_and(|path| !privileges::can_read_or_create(path)) {
        hint.push_str(
            "; keep backup files where that user can reach them, such as /var/backups/rmail",
        );
    }
    hint
}

/// Request a certificate in a process of its own, which gives up root for the
/// owner of the data, and stay root here to restart the services after it.
fn issue_as_root() -> Result<()> {
    let status = Command::new(std::env::current_exe()?)
        .args(std::env::args_os().skip(1))
        .arg("--report-restart")
        .status()
        .context("starting the certificate request")?;
    match status.code() {
        Some(0) => Ok(()),
        Some(RESTART_WANTED) => restart_for_tls(),
        // It has printed why.
        code => std::process::exit(code.unwrap_or(1)),
    }
}

/// The data a command works on.
struct Data {
    mail_root: Option<String>,
    db_path: Option<String>,
}

impl Commands {
    /// The backup file or directory a command names.
    fn backup_file(&self) -> Option<PathBuf> {
        let Commands::Backup { action, .. } = self else {
            return None;
        };
        match action {
            BackupAction::Create { file, .. }
            | BackupAction::Upload { file }
            | BackupAction::Fetch { file, .. }
            | BackupAction::Show { file }
            | BackupAction::Restore { file, .. } => Some(file.into()),
            BackupAction::Rotate { dir, .. } => Some(dir.into()),
            BackupAction::Remote => None,
        }
    }

    /// The data this command reads or writes, whose owner it runs as when
    /// started by root. `None` for the ones that touch none, among them the
    /// service commands, which need root for systemctl.
    fn data(&self) -> Result<Option<Data>> {
        let config = match self {
            Commands::Service {
                action:
                    ServiceAction::Paths {
                        certificates: true, ..
                    },
            } => &None,
            Commands::Hash { .. } | Commands::Service { .. } => return Ok(None),
            Commands::InitDb {
                db_path: Some(path),
                ..
            } => {
                return Ok(Some(Data {
                    mail_root: None,
                    db_path: Some(path.clone()),
                }));
            }
            Commands::Watch { mail_root, .. }
            | Commands::Track { mail_root, .. }
            | Commands::Messages { mail_root, .. } => {
                return Ok(Some(Data {
                    mail_root: Some(mail_root_or_default(mail_root.clone())?),
                    db_path: None,
                }));
            }
            Commands::InitDb { config, .. }
            | Commands::AddMailbox { config, .. }
            | Commands::SetPassword { config, .. }
            | Commands::SetQuota { config, .. }
            | Commands::DeleteMailbox { config, .. }
            | Commands::DeleteDomain { config, .. }
            | Commands::List { config }
            | Commands::Acme { config, .. }
            | Commands::Transport { config, .. }
            | Commands::Share { config, .. }
            | Commands::TwoFactor { config, .. }
            | Commands::Retention { config, .. }
            | Commands::Hold { config, .. }
            | Commands::Journal { config, .. }
            | Commands::Backup { config, .. }
            | Commands::Resource { config, .. }
            | Commands::Directory { config, .. }
            | Commands::Dkim { config, .. }
            | Commands::Feedback { config, .. }
            | Commands::SendDmarcReports { config }
            | Commands::Doctor { config, .. }
            | Commands::Alerts { config, .. }
            | Commands::Settings { config, .. }
            | Commands::SearchReindex { config, .. }
            | Commands::AdminPassword { config, .. }
            | Commands::SetupCode { config } => config,
        };
        let paths = StoragePaths::read(&config.clone().unwrap_or_else(default_config_path))?;
        Ok(Some(Data {
            mail_root: Some(paths.mail_root),
            db_path: Some(paths.db_path),
        }))
    }
}

fn mail_root_or_default(mail_root: Option<String>) -> Result<String> {
    mail_root.map_or_else(default_mail_root, Ok)
}

async fn run(command: Commands, import: Option<String>) -> Result<u8> {
    match command {
        Commands::Doctor { args, config } => {
            return doctor::run(args, &config.unwrap_or_else(default_config_path)).await;
        }
        Commands::Alerts { action, config } => {
            return alerts::run(action, &config.unwrap_or_else(default_config_path)).await;
        }
        Commands::Hash { password } => {
            let mut rng = OsRng;
            let salt = SaltString::generate(&mut rng);
            let argon2 = Argon2::default();
            let ph = argon2
                .hash_password(password.as_bytes(), &salt)
                .map_err(|e| anyhow::anyhow!(e.to_string()))?
                .to_string();
            println!("{}", ph);
        }
        Commands::Settings { action, config } => {
            let cfg_path = config.unwrap_or_else(default_config_path);
            let cfg = Config::load(&cfg_path)?;
            let mut conn = rmail_common::settings::open(&cfg.global.db_path)?;
            run_settings(&mut conn, action)?;
        }
        Commands::SetupCode { config } => {
            let cfg_path = config.unwrap_or_else(default_config_path);
            let cfg = Config::load(&cfg_path)?;
            let conn = rmail_common::settings::open(&cfg.global.db_path)?;
            match rmail_common::admin_setup::code(&conn)? {
                Some(code) => println!("{code}"),
                None if cfg.global.web_admin_password_hash.is_some() => {
                    anyhow::bail!("an admin account exists already; see `rmail_ctl admin-password`")
                }
                None => {
                    anyhow::bail!("start the admin console (rmail-web) first; it makes the code")
                }
            }
        }
        Commands::AdminPassword {
            user,
            password,
            keep_app_passwords,
            config,
        } => {
            let cfg_path = config.unwrap_or_else(default_config_path);
            let cfg = Config::load(&cfg_path)?;
            let db_path = cfg.global.db_path.clone();
            let password = match password {
                Some(password) => password,
                None => terminal::read_new_password("New admin password")?,
            };
            let policy = rmail_common::settings::admin_password_policy(
                &rmail_common::settings::open(&db_path)?,
            )?;
            policy
                .check(user.trim(), &password)
                .map_err(|message| anyhow::anyhow!("admin {message}"))?;
            let salt = SaltString::generate(&mut OsRng);
            let hash = Argon2::default()
                .hash_password(password.as_bytes(), &salt)
                .map_err(|e| anyhow::anyhow!(e.to_string()))?
                .to_string();
            let revoked = rmail_common::admin_setup::change(
                Path::new(&db_path),
                user.trim(),
                &hash,
                keep_app_passwords,
            )?;
            println!("Admin credentials updated for {}", user.trim());
            if revoked > 0 {
                println!("Removed {revoked} app passwords");
            }
        }
        Commands::InitDb { db_path, config } => {
            let dbp = if let Some(p) = db_path {
                p
            } else {
                let cfg_path = config.unwrap_or_else(default_config_path);
                let cfg = Config::load(&cfg_path)?;
                cfg.global.db_path
            };
            rmail_common::db::init_db(&dbp)?;
            println!("Initialized DB at {}", dbp);
        }
        Commands::AddMailbox {
            address,
            password,
            password_hash,
            no_password,
            maildir: maildir_opt,
            quota_mib,
            config,
        } => {
            let cfg_path = config.unwrap_or_else(default_config_path);
            let cfg = Config::load(&cfg_path)?;
            let password = match (password_hash, password) {
                (Some(hash), _) => rmail_common::db::StoredPassword {
                    password_hash: Some(hash),
                    scram: None,
                },
                (None, Some(password)) => store_password(&password)?,
                (None, None) if no_password => rmail_common::db::StoredPassword::default(),
                (None, None) => {
                    let address = mailbox_address(&address)?;
                    // Before a password is typed twice for nothing.
                    rmail_common::db::init_db(&cfg.global.db_path)?;
                    if rmail_common::db::mailbox_exists(&cfg.global.db_path, &address)? {
                        return Err(mailbox_taken(&address));
                    }
                    store_password(&terminal::read_new_password(&format!(
                        "Password for {address}"
                    ))?)
                    .context("a mailbox without a password needs --no-password")?
                }
            };
            add_mailbox(&cfg, &address, &password, maildir_opt, quota_mib)?;
            println!("Added mailbox {address} into DB at {}", cfg.global.db_path);
        }
        Commands::SetPassword {
            address,
            password,
            keep_app_passwords,
            config,
        } => {
            let cfg = Config::load(config.unwrap_or_else(default_config_path))?;
            // Before asking, so that a typing error in the address is not
            // reported only after a password was typed twice.
            let address = existing_mailbox(&cfg, &address)?;
            let password = match password {
                Some(password) => password,
                None => terminal::read_new_password(&format!("New password for {address}"))?,
            };
            let revoked = set_mailbox_password(&cfg, &address, &password, keep_app_passwords)?;
            println!("Password changed for {address}");
            if revoked > 0 {
                println!("Removed {revoked} app passwords");
            }
        }
        Commands::SetQuota {
            address,
            quota_mib,
            config,
        } => {
            let cfg = Config::load(config.unwrap_or_else(default_config_path))?;
            set_mailbox_quota(&cfg, &address, quota_mib)?;
            match quota_mib {
                0 => println!("{address} has no storage quota"),
                quota => println!("{address} may store {quota} MiB"),
            }
        }
        Commands::DeleteMailbox {
            address,
            yes,
            config,
        } => {
            let cfg = Config::load(config.unwrap_or_else(default_config_path))?;
            let mut address = mailbox_address(&address)?;
            let db = Path::new(&cfg.global.db_path);
            // One that was interrupted can be finished.
            if !rmail_common::accounts::removal_unfinished(db, &address)? {
                // What is asked about below is what gets deleted.
                address = rmail_common::db::mailbox_address(db, &address)?
                    .with_context(|| format!("{address} has no mailbox"))?;
            }
            if !yes
                && !confirm_deletion(
                    &address,
                    &format!(
                        "Delete the mailbox {address}? It can no longer sign in or receive mail; \
                     its data is set aside, not destroyed."
                    ),
                )?
            {
                println!("Nothing was deleted");
                return Ok(0);
            }
            let removed = rmail_common::accounts::remove(
                Path::new(&cfg.global.db_path),
                Path::new(&cfg.global.mail_root),
                &address,
            )?;
            print_removed(&removed);
            settle_removals();
        }
        Commands::DeleteDomain {
            domain,
            yes,
            config,
        } => {
            let cfg = Config::load(config.unwrap_or_else(default_config_path))?;
            let domain = rmail_common::domain::canonicalize_domain(domain.trim())?;
            if !yes
                && !confirm_deletion(
                    &domain,
                    &format!(
                        "Delete {domain} with all its mailboxes and aliases? The mailboxes' \
                         data is set aside, not destroyed."
                    ),
                )?
            {
                println!("Nothing was deleted");
                return Ok(0);
            }
            let removed = rmail_common::accounts::remove_domain(
                Path::new(&cfg.global.db_path),
                Path::new(&cfg.global.mail_root),
                &domain,
            );
            if let Ok(removed) = &removed {
                removed.iter().for_each(print_removed);
                println!("Deleted {domain} with {} mailboxes", removed.len());
            }
            // Some may be gone when another could not be removed.
            settle_removals();
            removed?;
        }
        Commands::List { config } => {
            let cfg_path = config.unwrap_or_else(default_config_path);
            let cfg = Config::load(&cfg_path)?;
            for m in rmail_common::db::list_mailboxes(&cfg.global.db_path)? {
                match m.quota_bytes {
                    Some(limit) => println!("{} quota={} MiB", m.address, limit / 1024 / 1024),
                    None => println!("{} quota=unlimited", m.address),
                }
            }
        }
        Commands::SearchReindex {
            address,
            all,
            config,
        } => {
            let cfg_path = config.unwrap_or_else(default_config_path);
            let cfg = Config::load(&cfg_path)?;
            let root = Path::new(&cfg.global.mail_root);
            let mut removed = 0usize;
            match (address, all) {
                (Some(address), false) => {
                    let address = rmail_common::db::mailbox_address(&cfg.global.db_path, &address)?
                        .unwrap_or(address);
                    let (local, domain) = address
                        .rsplit_once('@')
                        .ok_or_else(|| anyhow::anyhow!("not a mailbox address: {address}"))?;
                    removed += usize::from(rmail_common::search_index::remove_index(
                        root, domain, local,
                    )?);
                }
                (None, true) => {
                    for (domain, local, _) in rmail_common::imap_state::list_accounts(root)? {
                        removed += usize::from(rmail_common::search_index::remove_index(
                            root, &domain, &local,
                        )?);
                    }
                }
                _ => anyhow::bail!("give an account address, or --all (not both)"),
            }
            println!("removed {removed} search index(es); they rebuild on the next search");
        }
        Commands::Watch {
            mail_root,
            plain,
            history,
        } => {
            let root = mail_root_or_default(mail_root)?;
            #[cfg(unix)]
            rmail_queuectl::watch::run(Path::new(&root), plain, history)?;
            #[cfg(not(unix))]
            anyhow::bail!("watch requires Unix-domain sockets");
        }
        Commands::Track {
            message_id,
            mail_root,
            limit,
        } => {
            let root = mail_root_or_default(mail_root)?;
            for event in
                rmail_common::tracking::recent_events(Path::new(&root), limit, Some(&message_id))?
            {
                println!(
                    "{}",
                    terminal::printable_json(&serde_json::to_string(&event)?)
                );
            }
        }
        Commands::Messages { action, mail_root } => {
            messages::run(Path::new(&mail_root_or_default(mail_root)?), action)?;
        }
        Commands::SendDmarcReports { config } => {
            let cfg_path = config.unwrap_or_else(default_config_path);
            let cfg = Config::load(&cfg_path)?;
            let dbp = cfg.global.db_path.to_string();
            // Reports are DKIM-signed like other queued mail.
            rmail_common::dkim::use_database(&dbp);
            let domains = rmail_common::db::get_unreported_dmarc_domains(&dbp)?;
            if domains.is_empty() {
                println!("No unreported DMARC events");
            } else {
                for domain in domains {
                    let events =
                        rmail_common::db::fetch_unreported_dmarc_events_for_domain(&dbp, &domain)?;
                    if events.is_empty() {
                        continue;
                    }
                    // Build a simple aggregate XML report
                    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
                    let begin = events.first().map(|e| e.7).unwrap_or(now - 86400);
                    let end = events.last().map(|e| e.7).unwrap_or(now);
                    let report_id = format!("rmail-{}-{}", domain, now);
                    let org_name = "rMail";
                    let org_email = "dmarc-reports@localhost";
                    let policy = rmail_common::mail_auth::get_dmarc_policy(&domain)
                        .await
                        .unwrap_or(None)
                        .unwrap_or_else(|| "none".to_string());

                    let mut records = String::new();
                    for ev in events.iter() {
                        // ev: (id, header_from, envelope_from, source_ip, dkim, spf, dmarc, created_at)
                        let source_ip = ev.3.clone().unwrap_or_else(|| "0.0.0.0".to_string());
                        let header_from = ev.1.clone().unwrap_or_else(|| domain.clone());
                        let dkim_res = ev.4.clone().unwrap_or_else(|| "none".to_string());
                        let spf_res = ev.5.clone().unwrap_or_else(|| "none".to_string());
                        let disposition = ev.6.clone().unwrap_or_else(|| "none".to_string());
                        records.push_str(&format!(
                            r#"  <record>
    <row>
      <source_ip>{}</source_ip>
      <count>1</count>
      <policy_evaluated>
        <disposition>{}</disposition>
        <dkim>{}</dkim>
        <spf>{}</spf>
      </policy_evaluated>
    </row>
    <identifiers>
      <header_from>{}</header_from>
    </identifiers>
  </record>
"#,
                            source_ip, disposition, dkim_res, spf_res, header_from
                        ));
                    }

                    let xml = format!(
                        r#"<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<feedback>
  <report_metadata>
    <org_name>{}</org_name>
    <email>{}</email>
    <report_id>{}</report_id>
    <date_range>
      <begin>{}</begin>
      <end>{}</end>
    </date_range>
  </report_metadata>
  <policy_published>
    <domain>{}</domain>
    <adkim>r</adkim>
    <aspf>r</aspf>
    <p>{}</p>
    <sp>{}</sp>
    <pct>100</pct>
  </policy_published>
{}
</feedback>
"#,
                        org_name, org_email, report_id, begin, end, domain, policy, policy, records
                    );

                    // enqueue to each rua recipient
                    let ruas = rmail_common::mail_auth::get_dmarc_rua(&domain).await?;
                    if ruas.is_empty() {
                        eprintln!("No rua recipients found for {}", printable(&domain));
                        continue;
                    }
                    for rua in ruas.iter() {
                        // Build a simple email with XML body
                        let email = dmarc_report_email(
                            org_email,
                            rua,
                            &domain,
                            &cfg.global.server_hostname(),
                            &xml,
                        );
                        // enqueue via on-disk queue (avoid SQLite for queues)
                        let mail_root = cfg.global.mail_root.clone();
                        let options = rmail_common::outbound::QueueOptions {
                            sign_as: rmail_common::outbound::SignAs::own(org_email),
                            ..Default::default()
                        };
                        let _ = rmail_common::outbound::queue_outbound_with_options(
                            std::path::Path::new(&mail_root),
                            rua,
                            email.as_bytes(),
                            Some(org_email),
                            options,
                        )?;
                    }

                    // mark events reported
                    let ids: Vec<i64> = events.iter().map(|e| e.0).collect();
                    rmail_common::db::mark_dmarc_events_reported(&dbp, &ids)?;
                    println!(
                        "Enqueued DMARC report for {} -> {} recipients",
                        printable(&domain),
                        ruas.len()
                    );
                }
            }
        }
        Commands::Service { action } => match action {
            ServiceAction::Start(opts) => run_service_action("start", opts)?,
            ServiceAction::Stop(opts) => run_service_action("stop", opts)?,
            ServiceAction::Restart(opts) => run_service_action("restart", opts)?,
            ServiceAction::Reload(opts) => reload_services(opts)?,
            ServiceAction::Status(opts) => run_service_action("status", opts)?,
            ServiceAction::ApplyRequest { file } => apply_restart_request(&file)?,
            ServiceAction::Paths {
                certificates: true, ..
            } => {
                let db_path = StoragePaths::read(&default_config_path())?.db_path;
                use std::io::Write;
                use std::os::unix::ffi::OsStrExt;
                for dir in rmail_common::acme::own_certificate_directories(db_path.as_ref())? {
                    // A setting can hold a line break.
                    let mut out = std::io::stdout();
                    out.write_all(dir.as_os_str().as_bytes())?;
                    out.write_all(b"\0")?;
                }
            }
            ServiceAction::Paths { allow, .. } => allow_data_paths(&allow)?,
        },
        Commands::Transport { action, config } => {
            let cfg_path = config.unwrap_or_else(default_config_path);
            let cfg = Config::load(&cfg_path)?;
            run_transport(action, std::path::Path::new(&cfg.global.db_path))?;
        }
        Commands::Share { action, config } => {
            let cfg_path = config.unwrap_or_else(default_config_path);
            let cfg = Config::load(&cfg_path)?;
            run_share(
                action,
                std::path::Path::new(&cfg.global.mail_root),
                std::path::Path::new(&cfg.global.db_path),
            )?;
        }
        Commands::TwoFactor { action, config } => {
            let cfg_path = config.unwrap_or_else(default_config_path);
            let cfg = Config::load(&cfg_path)?;
            run_two_factor(
                action,
                std::path::Path::new(&cfg.global.db_path),
                &mut std::io::stdout(),
            )?;
        }
        Commands::Retention { action, config } => {
            let cfg_path = config.unwrap_or_else(default_config_path);
            let cfg = Config::load(&cfg_path)?;
            let db = std::path::Path::new(&cfg.global.db_path);
            let days = |d: Option<u32>| d.map_or("keep".to_string(), |d| format!("{d} days"));
            match action {
                RetentionAction::Set {
                    domain,
                    trash_days,
                    junk_days,
                    max_age_days,
                } => {
                    let policy = rmail_common::retention::Policy {
                        trash_days,
                        junk_days,
                        max_age_days,
                    };
                    rmail_common::retention::set(db, &domain, &policy)?;
                    println!(
                        "{domain}: Trash {}, Junk {}, all mail {}",
                        days(trash_days),
                        days(junk_days),
                        days(max_age_days)
                    );
                }
                RetentionAction::Clear { domain } => {
                    rmail_common::retention::set(db, &domain, &Default::default())?;
                    println!("{domain} keeps all mail");
                }
                RetentionAction::List => {
                    for (domain, policy) in rmail_common::retention::list(db)? {
                        println!(
                            "{domain}\ttrash {}\tjunk {}\tall mail {}",
                            days(policy.trash_days),
                            days(policy.junk_days),
                            days(policy.max_age_days)
                        );
                    }
                }
                RetentionAction::Run => {
                    let report = rmail_common::retention::sweep(
                        db,
                        std::path::Path::new(&cfg.global.mail_root),
                        chrono::Utc::now().timestamp(),
                    )?;
                    println!(
                        "deleted {} messages; {} accounts on hold left alone",
                        report.deleted, report.held
                    );
                    for error in report.errors {
                        eprintln!("{error}");
                    }
                }
            }
        }
        Commands::Hold { action, config } => {
            let cfg_path = config.unwrap_or_else(default_config_path);
            let cfg = Config::load(&cfg_path)?;
            let db = std::path::Path::new(&cfg.global.db_path);
            let root = std::path::Path::new(&cfg.global.mail_root);
            let (address, on) = match &action {
                HoldAction::On { address } => (address.clone(), Some(true)),
                HoldAction::Off { address } => (address.clone(), Some(false)),
                HoldAction::Show { address } => (address.clone(), None),
            };
            let address = rmail_common::db::mailbox_address(db, address.trim())?
                .with_context(|| format!("no mailbox {address}"))?;
            let (local, domain) = address
                .split_once('@')
                .ok_or_else(|| anyhow::anyhow!("invalid address"))?;
            rmail_common::imap_state::init_account(root, domain, local)?;
            if let Some(on) = on {
                rmail_common::imap_state::set_legal_hold(root, domain, local, on)?;
            }
            let held = rmail_common::imap_state::legal_hold(root, domain, local)?;
            println!(
                "{address} is {}",
                if held { "on legal hold" } else { "not on hold" }
            );
        }
        Commands::Journal { action, config } => {
            let cfg_path = config.unwrap_or_else(default_config_path);
            let cfg = Config::load(&cfg_path)?;
            let db = std::path::Path::new(&cfg.global.db_path);
            match action {
                JournalAction::Set { domain, archive } => {
                    let archive = Some(archive.trim()).filter(|a| !a.eq_ignore_ascii_case("none"));
                    rmail_common::journal::set(db, &domain, archive)?;
                    match archive {
                        Some(archive) => println!("{domain}'s mail is journaled to {archive}"),
                        None => println!("{domain}'s mail is not journaled"),
                    }
                }
                JournalAction::List => {
                    for (domain, archive) in rmail_common::journal::list(db)? {
                        println!("{domain}\t{archive}");
                    }
                }
            }
        }
        Commands::Backup { action, config } => {
            let cfg_path = config.unwrap_or_else(default_config_path);
            // A restore, and a fetch on a machine without a database yet,
            // read the configuration file alone: loading it would create the
            // database a restore is about to write. (A fresh machine then
            // takes the upload settings from a [backup_upload] section.)
            let fresh = {
                let raw: Option<Config> = std::fs::read_to_string(&cfg_path)
                    .ok()
                    .and_then(|text| toml::from_str(&text).ok());
                raw.is_some_and(|raw| !std::path::Path::new(&raw.global.db_path).exists())
            };
            let cfg = if matches!(action, BackupAction::Restore { .. })
                || (fresh && matches!(action, BackupAction::Fetch { .. } | BackupAction::Remote))
            {
                let raw: Config = toml::from_str(
                    &std::fs::read_to_string(&cfg_path)
                        .with_context(|| format!("reading {cfg_path}"))?,
                )
                .with_context(|| format!("parsing {cfg_path}"))?;
                raw
            } else {
                Config::load(&cfg_path)?
            };
            let sources = rmail_common::backup::Sources {
                // Files this user cannot read (a root-owned config) are left out.
                config: Some(std::path::PathBuf::from(&cfg_path))
                    .filter(|p| std::fs::File::open(p).is_ok()),
                db: std::path::PathBuf::from(&cfg.global.db_path),
                mail_root: std::path::PathBuf::from(&cfg.global.mail_root),
                // Always certificate then key: a backup's tls/<n> is matched by
                // position, and an unset one is an empty placeholder.
                tls: [&cfg.global.tls_cert, &cfg.global.tls_key]
                    .into_iter()
                    .map(|p| std::path::PathBuf::from(p.as_deref().unwrap_or_default()))
                    .collect(),
            };
            let size = |bytes: u64| format!("{:.1} MB", bytes as f64 / 1_000_000.0);
            // For the setup check. The backup is what matters, so failing to
            // note how it went does not fail it.
            let note = |kind, place: &str, went: Result<Made<'_>, Reason>| {
                let noted =
                    rmail_common::backup_state::record(&sources.db, kind, place, went, now_secs());
                if let Err(error) = noted {
                    eprintln!("Could not note the outcome of the backup: {error:#}");
                }
            };
            use rmail_common::backup::Phase;
            use rmail_common::backup_state::{Kind, Made, Reason};
            let turn = |phase| {
                rmail_common::backup_turn::Turn::take(&sources.mail_root, phase, PATIENCE, || {
                    eprintln!("Another backup or restore is running; waiting for it to end.");
                })
            };
            // About as much as last time, for whoever looks at the progress.
            let last_contents = || {
                let conn = rmail_common::settings::open(&cfg.global.db_path).ok()?;
                let last = rmail_common::backup_state::load(&conn, Kind::Local).ok()??;
                last.contents
            };
            match action {
                BackupAction::Create { file, account } => {
                    let out = std::path::Path::new(&file);
                    let mut turn = turn(Phase::Copying)?;
                    let summary = match &account {
                        Some(address) => {
                            let address = account_in_backup(&sources.db, address);
                            rmail_common::backup::create_account(&sources.mail_root, &address, out)?
                        }
                        None => {
                            turn.expect(last_contents());
                            rmail_common::backup::create_full_watched(
                                &sources,
                                out,
                                &mut |phase, done| {
                                    turn.step(phase, done);
                                    Ok(())
                                },
                            )?
                        }
                    };
                    println!(
                        "{file}: {} files, {}, read back and in order",
                        summary.files,
                        size(summary.bytes)
                    );
                    if account.is_none() {
                        let dir = out.parent().filter(|dir| !dir.as_os_str().is_empty());
                        let dir = dir.unwrap_or(Path::new(".")).display().to_string();
                        note(Kind::Local, &dir, Ok(made(out, summary.bytes)));
                    }
                }
                BackupAction::Rotate { dir, keep } => {
                    let mut turn = match turn(Phase::Copying) {
                        Ok(turn) => turn,
                        Err(error) => {
                            note(Kind::Local, &dir, Err(Reason::of(&error)));
                            return Err(error);
                        }
                    };
                    turn.expect(last_contents());
                    let made_one = rmail_common::backup::create_in_dir(
                        &sources,
                        std::path::Path::new(&dir),
                        keep,
                        &mut |phase, done| {
                            turn.step(phase, done);
                            Ok(())
                        },
                    );
                    let (out, summary) = match made_one {
                        Ok(it) => it,
                        Err(error) => {
                            note(Kind::Local, &dir, Err(Reason::of(&error)));
                            return Err(error);
                        }
                    };
                    let made = made(&out, summary.bytes);
                    note(Kind::Local, &dir, Ok(made));
                    println!(
                        "{}: {} files, {}, read back and in order",
                        out.display(),
                        summary.files,
                        size(summary.bytes)
                    );
                    // A copy off the machine, when set up. The local backup
                    // stands even if this fails (the exit status says so).
                    if let Some(target) =
                        rmail_common::offsite::target(&cfg.backup_upload, &sources.mail_root)?
                    {
                        turn.upload();
                        let uploaded = target.upload_and_prune(&out, cfg.backup_upload.keep).await;
                        let went = uploaded.as_ref().map(|_| made).map_err(Reason::of);
                        note(Kind::Offsite, &target.describe(), went);
                        let pruned = uploaded
                            .with_context(|| format!("uploading to {}", target.describe()))?;
                        println!("uploaded to {}", target.describe());
                        for name in pruned {
                            println!("deleted the older {name} there");
                        }
                    }
                }
                BackupAction::Upload { file } => {
                    let target = offsite_target(&cfg, &sources)?;
                    let path = std::path::Path::new(&file);
                    let name = target.upload(path).await?;
                    note(Kind::Offsite, &target.describe(), Ok(made(path, 0)));
                    println!("uploaded {name} to {}", target.describe());
                }
                BackupAction::Remote => {
                    let target = offsite_target(&cfg, &sources)?;
                    for name in target.list().await? {
                        println!("{name}");
                    }
                }
                BackupAction::Fetch { name, file } => {
                    let target = offsite_target(&cfg, &sources)?;
                    target.download(&name, std::path::Path::new(&file)).await?;
                    println!("downloaded {name} to {file}");
                }
                BackupAction::Show { file } => {
                    let manifest =
                        rmail_common::backup::read_manifest(std::path::Path::new(&file))?;
                    let when = chrono::DateTime::from_timestamp(manifest.created, 0)
                        .map(|t| t.to_rfc3339())
                        .unwrap_or_default();
                    match manifest.account {
                        Some(account) => println!(
                            "account backup of {account}, made {when} by rMail {}",
                            manifest.version
                        ),
                        None => println!("full backup, made {when} by rMail {}", manifest.version),
                    }
                }
                BackupAction::Restore {
                    file,
                    force,
                    as_address,
                    account,
                } => {
                    let path = std::path::Path::new(&file);
                    let manifest = rmail_common::backup::read_manifest(path)?;
                    let summary = if let Some(account) = account {
                        let mut turn = turn(Phase::Restoring)?;
                        let account = account_in_backup(&sources.db, &account);
                        let to = as_address.map(|to| account_in_backup(&sources.db, &to));
                        rmail_common::backup::restore_account_from(
                            path,
                            &sources.mail_root,
                            &account,
                            to.as_deref().unwrap_or(&account),
                            force,
                            &mut |phase, done| {
                                turn.step(phase, done);
                                Ok(())
                            },
                        )?
                    } else if manifest.kind == "account" {
                        let _turn = turn(Phase::Restoring)?;
                        let address = as_address
                            .or(manifest.account)
                            .map(|address| account_in_backup(&sources.db, &address));
                        rmail_common::backup::restore_account(
                            path,
                            &sources.mail_root,
                            address.as_deref(),
                            force,
                        )?
                    } else {
                        if as_address.is_some() {
                            anyhow::bail!("--as is for one account; say which with --account");
                        }
                        rmail_common::backup::restore_full(path, &sources, force)?
                    };
                    println!("restored {} files, {}", summary.files, size(summary.bytes));
                    if !summary.moved_aside.is_empty() {
                        println!(
                            "The previous data was moved aside. Mail that arrived after the backup \
                             was made is only there, and backups leave it out:"
                        );
                        for path in &summary.moved_aside {
                            println!("  {}", path.display());
                        }
                    }
                    for (belongs, instead) in &summary.set_aside {
                        println!(
                            "{} could not be written; it is in {}",
                            belongs.display(),
                            instead.display()
                        );
                    }
                }
            }
        }
        Commands::Resource { action, config } => {
            let cfg_path = config.unwrap_or_else(default_config_path);
            let cfg = Config::load(&cfg_path)?;
            let db = std::path::Path::new(&cfg.global.db_path);
            match action {
                ResourceAction::Set { address, kind } => {
                    let parsed = match kind.as_str() {
                        "person" | "none" => None,
                        other => Some(
                            rmail_common::resources::ResourceKind::parse(other).ok_or_else(
                                || anyhow::anyhow!("kind must be room, equipment or person"),
                            )?,
                        ),
                    };
                    rmail_common::resources::set(db, &address, parsed)?;
                    println!(
                        "{address} is now a {}",
                        parsed.map_or("person", |k| k.as_str())
                    );
                }
                ResourceAction::Approver { address, approver } => {
                    let approver =
                        Some(approver.trim()).filter(|a| !a.eq_ignore_ascii_case("none"));
                    rmail_common::resources::set_approver(db, &address, approver)?;
                    match approver {
                        Some(approver) => println!("{approver} now approves bookings of {address}"),
                        None => println!("{address} answers its bookings itself"),
                    }
                }
                ResourceAction::List => {
                    let approvers: std::collections::HashMap<String, String> =
                        rmail_common::resources::approvers(db)?
                            .into_iter()
                            .collect();
                    for (address, kind) in rmail_common::resources::list(db, None)? {
                        match approvers.get(&address) {
                            Some(approver) => {
                                println!("{address}\t{}\tapproved by {approver}", kind.as_str())
                            }
                            None => println!("{address}\t{}", kind.as_str()),
                        }
                    }
                }
            }
        }
        Commands::Directory { action, config } => {
            let cfg_path = config.unwrap_or_else(default_config_path);
            let cfg = Config::load(&cfg_path)?;
            let db = std::path::Path::new(&cfg.global.db_path);
            let root = std::path::Path::new(&cfg.global.mail_root);
            match action {
                DirectoryAction::Enable { domain } => {
                    rmail_common::directory::set_enabled(db, &domain, true)?;
                    let failed = rmail_common::directory::sync_all(db, root)?;
                    println!("{domain} now has a directory");
                    report_directory_failures(&failed);
                }
                DirectoryAction::Disable { domain } => {
                    rmail_common::directory::set_enabled(db, &domain, false)?;
                    let failed = rmail_common::directory::sync_all(db, root)?;
                    println!("{domain} no longer has a directory");
                    report_directory_failures(&failed);
                }
                DirectoryAction::FreeBusy { domain, shared } => {
                    let shared = shared == "on";
                    let domain = domain.trim().to_ascii_lowercase();
                    rmail_common::directory::set_freebusy_shared(db, &domain, shared)?;
                    if shared {
                        println!("{domain}'s free-busy times are visible to every domain here");
                    } else {
                        println!("{domain}'s free-busy times stay within it");
                    }
                }
                DirectoryAction::List => {
                    let directory = rmail_common::directory::enabled_domains(db)?;
                    let freebusy = rmail_common::directory::freebusy_shared_domains(db)?;
                    let mut domains: Vec<&String> = directory.iter().chain(&freebusy).collect();
                    domains.sort();
                    domains.dedup();
                    for domain in domains {
                        let on = |list: &[String]| if list.contains(domain) { "on" } else { "off" };
                        println!(
                            "{domain}\tdirectory={}\tfree-busy={}",
                            on(&directory),
                            on(&freebusy)
                        );
                    }
                }
            }
        }
        Commands::Feedback { action, config } => {
            let cfg_path = config.unwrap_or_else(default_config_path);
            let cfg = Config::load(&cfg_path)?;
            let db_path = std::path::Path::new(&cfg.global.db_path);
            // Creates the table on databases from before feedback reports.
            rmail_common::db::init_db(db_path)?;
            run_feedback(action, db_path, &mut std::io::stdout())?;
        }
        Commands::Dkim { action, config } => {
            let cfg_path = config.unwrap_or_else(default_config_path);
            let cfg = Config::load(&cfg_path)?;
            let db_path = cfg.global.db_path.as_str();
            run_dkim(action, std::path::Path::new(db_path), import.as_deref())?;
        }
        Commands::Acme { action, config } => {
            let cfg_path = config.unwrap_or_else(default_config_path);
            let cfg = Config::load(&cfg_path)?;
            run_acme(action, &cfg).await?;
        }
    }
    Ok(0)
}

/// Accounts whose directory book a sync could not update; webmail's
/// background sync tries them again.
fn report_directory_failures(failed: &[String]) {
    for account in failed {
        eprintln!("warning: directory not updated for {account}");
    }
    if !failed.is_empty() {
        eprintln!("webmail retries these every 30 minutes");
    }
}

fn run_share(
    action: ShareAction,
    mail_root: &std::path::Path,
    db_path: &std::path::Path,
) -> Result<()> {
    use rmail_common::dav::{share, store};
    use rmail_common::{acl, imap_state};
    let account = |address: &str| -> Result<(String, String)> {
        let address = rmail_common::db::mailbox_address(db_path, address)?
            .with_context(|| format!("no mailbox {address}"))?;
        let (local, domain) = address.split_once('@').context("invalid address")?;
        Ok((local.to_string(), domain.to_string()))
    };
    match action {
        ShareAction::List { address } => {
            let (local, domain) = account(&address)?;
            let folders = imap_state::list_folders(mail_root, &domain, &local)?;
            let grants = acl::granted_by(db_path, &address)?;
            let mut shown = false;
            for (mailbox_id, grantee, rights) in &grants {
                // Grants left on folders that no longer exist are skipped.
                if let Some(folder) = folders.iter().find(|f| &f.mailbox_id == mailbox_id) {
                    println!(
                        "shares   {:<24} with {grantee} ({rights})",
                        printable(&folder.name)
                    );
                    shown = true;
                }
            }
            for shared in acl::shared_mailboxes(mail_root, db_path, &address)? {
                println!(
                    "receives {:<24} from {} ({})",
                    printable(&shared.folder.name),
                    shared.owner,
                    shared.rights
                );
                shown = true;
            }
            let collection_label = |collection: &store::Collection| {
                let kind = match collection.kind {
                    store::Kind::Calendar => "calendar",
                    store::Kind::AddressBook => "addressbook",
                };
                format!("{kind} {}", printable(&collection.name))
            };
            let granted =
                share::with_collections(mail_root, share::granted_by(db_path, &address)?)?;
            for (grant, collection) in granted {
                println!(
                    "shares   {:<24} with {} ({})",
                    collection_label(&collection),
                    grant.grantee,
                    grant.access.as_str()
                );
                shown = true;
            }
            let received =
                share::with_collections(mail_root, share::shared_with(db_path, &address)?)?;
            for (grant, collection) in received {
                println!(
                    "receives {:<24} from {} ({})",
                    collection_label(&collection),
                    grant.owner,
                    grant.access.as_str()
                );
                shown = true;
            }
            if !shown {
                println!("Nothing shared by or with {address}.");
            }
        }
        ShareAction::Set {
            owner,
            folder,
            grantee,
            rights,
        } => {
            let (local, domain) = account(&owner)?;
            let found = imap_state::find_folder(mail_root, &domain, &local, &folder)?
                .with_context(|| format!("{owner} has no folder {folder}"))?;
            let rights = if rights == "none" {
                acl::Rights::NONE
            } else {
                acl::Rights::parse(&rights)?
            };
            acl::set_rights(db_path, &owner, &found.mailbox_id, &grantee, rights)?;
            if rights.is_empty() {
                println!("{folder} of {owner} is no longer shared with {grantee}");
            } else {
                println!("{grantee} now has {rights} on {folder} of {owner}");
            }
        }
        ShareAction::Calendar {
            owner,
            name,
            grantee,
            access,
        } => share_collection(
            mail_root,
            db_path,
            store::Kind::Calendar,
            &owner,
            &name,
            &grantee,
            &access,
        )?,
        ShareAction::Addressbook {
            owner,
            name,
            grantee,
            access,
        } => share_collection(
            mail_root,
            db_path,
            store::Kind::AddressBook,
            &owner,
            &name,
            &grantee,
            &access,
        )?,
    }
    Ok(())
}

/// `rmail_ctl share calendar|addressbook`: grant or stop sharing one of
/// OWNER's collections.
fn share_collection(
    mail_root: &std::path::Path,
    db_path: &std::path::Path,
    kind: rmail_common::dav::store::Kind,
    owner: &str,
    name: &str,
    grantee: &str,
    access: &str,
) -> Result<()> {
    use rmail_common::dav::share;
    let owner = rmail_common::db::mailbox_address(db_path, owner)?
        .with_context(|| format!("no mailbox {owner}"))?;
    let collection = share::own_collections(mail_root, &owner, kind)?
        .into_iter()
        .find(|collection| collection.name == name)
        .with_context(|| format!("{owner} has no such collection {name}"))?;
    let access = match access {
        "none" => None,
        access => {
            Some(share::Access::parse(access).context("access must be read, read-write or none")?)
        }
    };
    share::set_access(db_path, &owner, collection.id, grantee, access)?;
    match access {
        None => println!("{name} of {owner} is no longer shared with {grantee}"),
        Some(access) => println!(
            "{grantee} now has {} access to {name} of {owner}",
            access.as_str()
        ),
    }
    Ok(())
}

/// The message that carries an aggregate report to a `rua` address.
fn dmarc_report_email(from: &str, to: &str, domain: &str, host: &str, xml: &str) -> String {
    format!(
        "From: {from}\r\nTo: {to}\r\nSubject: DMARC aggregate report for {domain}\r\nDate: {date}\r\nMessage-ID: {message_id}\r\nMIME-Version: 1.0\r\nContent-Type: application/xml; charset=utf-8\r\n\r\n{xml}",
        date = chrono::Utc::now().to_rfc2822(),
        message_id = rmail_common::outbound::new_message_id(host),
    )
}

fn run_transport(action: TransportAction, db_path: &std::path::Path) -> Result<()> {
    use rmail_common::transport::{self, RouteAction};
    let describe = |route: &transport::Route| match &route.action {
        RouteAction::Relay {
            host,
            port,
            implicit_tls,
            username,
            ..
        } => format!(
            "{:<24} relay {host}:{port}{}{}",
            route.domain,
            if *implicit_tls { " (implicit TLS)" } else { "" },
            username
                .as_ref()
                .map(|user| format!(" as {user}"))
                .unwrap_or_default()
        ),
        RouteAction::Reject { reply } => format!("{:<24} reject {reply}", route.domain),
    };
    match action {
        TransportAction::List => {
            let routes = transport::list_routes(db_path)?;
            if routes.is_empty() {
                println!("No routes; mail goes to each domain's MX hosts.");
            }
            for route in &routes {
                println!("{}", describe(route));
            }
        }
        TransportAction::Relay {
            domain,
            relay,
            implicit_tls,
            user,
            password,
        } => {
            let (host, port) = match relay.rsplit_once(':') {
                Some((host, port)) if !host.contains(':') => (
                    host.to_string(),
                    port.parse::<u16>()
                        .with_context(|| format!("invalid port in {relay}"))?,
                ),
                _ => (relay.clone(), if implicit_tls { 465 } else { 25 }),
            };
            let password = match (&user, password) {
                (Some(_), None) => Some(terminal::read_new_password("Relay password")?),
                (_, password) => password,
            };
            if password.as_deref() == Some("") {
                anyhow::bail!("the relay password is empty; nothing was changed");
            }
            let route = transport::set_route(
                db_path,
                &domain,
                RouteAction::Relay {
                    host,
                    port,
                    implicit_tls,
                    username: user,
                    password,
                },
            )?;
            println!("{}", describe(&route));
        }
        TransportAction::Reject { domain, reply } => {
            let route = transport::set_route(db_path, &domain, RouteAction::Reject { reply })?;
            println!("{}", describe(&route));
        }
        TransportAction::Remove { domain } => {
            if !transport::delete_route(db_path, &domain)? {
                anyhow::bail!("no route for {domain}");
            }
        }
    }
    Ok(())
}

fn run_feedback(
    action: FeedbackAction,
    db_path: &std::path::Path,
    out: &mut impl std::io::Write,
) -> Result<()> {
    use rmail_common::feedback;
    match action {
        FeedbackAction::List {
            account,
            limit,
            json,
        } => {
            let reports = feedback::list(db_path, account.as_deref(), limit.clamp(1, 10_000))?;
            if reports.is_empty() && !json {
                writeln!(out, "No feedback reports")?;
            }
            for report in reports {
                if json {
                    let json = serde_json::to_string(&report)?;
                    writeln!(out, "{}", terminal::printable_json(&json))?;
                    continue;
                }
                let received = chrono::DateTime::from_timestamp(report.received_at, 0)
                    .map(|time| time.format("%Y-%m-%d %H:%M").to_string())
                    .unwrap_or_default();
                let sender = report
                    .account
                    .or(report.domain)
                    .unwrap_or_else(|| "(not local)".to_string());
                // Whoever sent the report wrote it, and the subject.
                let line = format!(
                    "{:>6}  {received}  {:<12} {sender}  from {}{}  {}",
                    report.id,
                    report.feedback_type,
                    report.reporter.as_deref().unwrap_or("?"),
                    if report.authenticated {
                        ""
                    } else {
                        " (unverified)"
                    },
                    report.original_subject.as_deref().unwrap_or(""),
                );
                writeln!(out, "{}", printable(&line))?;
            }
        }
        FeedbackAction::Summary { days } => {
            let days = days.clamp(1, 3650);
            let since = chrono::Utc::now().timestamp() - days * 24 * 3600;
            let senders = feedback::summary(db_path, since)?;
            if senders.is_empty() {
                writeln!(out, "No complaints in the last {days} days")?;
            }
            for row in senders {
                let sender = if row.sender.is_empty() {
                    "(not local)"
                } else {
                    row.sender.as_str()
                };
                writeln!(
                    out,
                    "{}  complaints={} unverified={}",
                    printable(sender),
                    row.complaints,
                    row.unverified
                )?;
            }
        }
        FeedbackAction::Delete { id } => {
            if !feedback::delete(db_path, id)? {
                anyhow::bail!("no feedback report {id}");
            }
            writeln!(out, "Deleted feedback report {id}")?;
        }
    }
    Ok(())
}

/// `import` is the private key an `add` names, already read.
fn run_dkim(action: DkimAction, db_path: &std::path::Path, import: Option<&str>) -> Result<()> {
    use rmail_common::dkim;
    let print = |key: &dkim::DkimKey| {
        println!(
            "{}  {}{}\n  TXT {}",
            key.dns_name(),
            key.algorithm.as_str(),
            if key.arc { "  (ARC)" } else { "" },
            key.dns_record
        );
    };
    match action {
        DkimAction::List => {
            let keys = dkim::list_keys(db_path)?;
            if keys.is_empty() {
                println!("No DKIM keys; outbound mail is not signed.");
            }
            keys.iter().for_each(print);
        }
        DkimAction::Add {
            domain,
            selector,
            algorithm,
            private_key: _,
        } => {
            let key = dkim::add_key(
                db_path,
                &domain,
                &selector,
                dkim::Algorithm::parse(&algorithm)?,
                import,
            )?;
            println!(
                "Publish this record, then mail from {} is signed with it:",
                key.domain
            );
            print(&key);
        }
        DkimAction::Remove { domain, selector } => {
            if !dkim::delete_key(db_path, &domain, &selector)? {
                anyhow::bail!("no key {selector}._domainkey.{domain}");
            }
        }
        DkimAction::SetArc { domain, selector } => {
            dkim::set_arc_key(db_path, Some((&domain, &selector)))?
        }
        DkimAction::ClearArc => dkim::set_arc_key(db_path, None)?,
    }
    Ok(())
}

async fn run_acme(action: AcmeAction, cfg: &Config) -> Result<()> {
    use rmail_common::acme;
    // Progress is printed as text; keep the JSON log for problems only.
    rmail_common::runtime::set_log_level(Some("warn"));
    match action {
        AcmeAction::Issue {
            test,
            report_restart,
        } => {
            if !test && !cfg.acme.enabled {
                anyhow::bail!(
                    "automatic certificates are off; enable them with `rmail_ctl settings set acme.enabled true` (or run with --test)"
                );
            }
            let outcome = acme::run(
                cfg,
                acme::RunOptions {
                    trigger: "cli".into(),
                    dry_run: test,
                    echo: true,
                },
            )
            .await?;
            if outcome.settings_updated {
                if report_restart {
                    std::process::exit(RESTART_WANTED);
                }
                restart_for_tls()?;
            }
        }
        AcmeAction::Renew => match acme::renew_if_due(cfg, "cli").await? {
            Some(outcome) => {
                println!(
                    "Renewed; valid until {}",
                    acme::format_time(outcome.not_after)
                );
                if outcome.settings_updated {
                    println!(
                        "The TLS settings now name new files. {}",
                        acme::RESTART_NEEDED
                    );
                }
            }
            None if !cfg.acme.enabled => println!("Automatic certificates are off"),
            None => {
                let db_path = cfg.global.db_path.as_str();
                let status = acme::load_status(db_path)?;
                match status.retry_after {
                    Some(at) if at > now_secs() => println!(
                        "Waiting until {} after {} failed attempt(s); use `rmail_ctl acme issue` to retry now",
                        acme::format_time(at),
                        status.consecutive_failures
                    ),
                    _ => println!("Not due: {}", acme::renewal_check(cfg, &status).reason),
                }
            }
        },
        AcmeAction::Status => {
            let (cert_path, key_path, _) = acme::certificate_paths(cfg);
            println!(
                "Automatic certificates: {}",
                if cfg.acme.enabled { "on" } else { "off" }
            );
            match acme::certificate_names(cfg) {
                Ok(names) => println!("Names: {}", names.join(", ")),
                Err(error) => println!("Names: {error:#}"),
            }
            println!("Certificate: {}", cert_path.display());
            println!("Private key: {}", key_path.display());
            match acme::cert::inspect_file(&cert_path) {
                Ok(info) => {
                    println!("  names:   {}", info.names.join(", "));
                    println!("  issuer:  {}", info.issuer);
                    println!("  expires: {}", acme::format_time(info.not_after));
                }
                Err(error) => println!("  {error:#}"),
            }
            let db_path = cfg.global.db_path.as_str();
            let status = acme::load_status(db_path)?;
            if cfg.acme.enabled {
                println!("Renewal: {}", acme::renewal_check(cfg, &status).reason);
            }
            if let Some(run) = status.last_run {
                println!(
                    "Last run ({}{}): {} at {}",
                    run.trigger,
                    if run.dry_run { ", test" } else { "" },
                    match run.ok {
                        Some(true) => "succeeded".to_string(),
                        Some(false) => {
                            format!("failed: {}", printable(&run.error.unwrap_or_default()))
                        }
                        None => "in progress".to_string(),
                    },
                    acme::format_time(run.started_at)
                );
            }
        }
    }
    Ok(())
}

/// The address as mailboxes are stored: canonical domain, lower case.
fn mailbox_address(address: &str) -> Result<String> {
    let address = rmail_common::domain::canonicalize_mailbox_address(address.trim())
        .with_context(|| format!("invalid address {address:?}"))?;
    let valid = address.split_once('@').is_some_and(|(local, domain)| {
        !local.is_empty() && !domain.is_empty() && !address.contains(['/', '\\'])
    });
    if !valid {
        anyhow::bail!("invalid address {address:?}");
    }
    Ok(address)
}

/// Hash a password for storage, with the SCRAM verifier mail apps use.
fn store_password(password: &str) -> Result<rmail_common::db::StoredPassword> {
    if password.is_empty() {
        anyhow::bail!("the password is empty");
    }
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!(e.to_string()))?
        .to_string();
    Ok(rmail_common::db::StoredPassword {
        password_hash: Some(hash),
        // SASLprep rejects some passwords (e.g. control characters); those
        // get no SCRAM verifier but can still use PLAIN/LOGIN.
        scram: rmail_common::auth::create_scram_verifier(password, 4096).ok(),
    })
}

/// A quota option in bytes; zero means none.
fn quota_bytes(quota_mib: u64) -> Result<Option<u64>> {
    if quota_mib == 0 {
        return Ok(None);
    }
    quota_mib
        .checked_mul(1024 * 1024)
        .filter(|bytes| i64::try_from(*bytes).is_ok())
        .map(Some)
        .context("quota is too large")
}

fn mailbox_taken(address: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "{address} already has a mailbox and was not changed; \
         use `rmail_ctl set-password` or `rmail_ctl set-quota` to change it"
    )
}

fn add_mailbox(
    cfg: &Config,
    address: &str,
    password: &rmail_common::db::StoredPassword,
    maildir_path: Option<String>,
    quota_mib: Option<u64>,
) -> Result<()> {
    // As it is stored, for the directory below.
    let address = mailbox_address(address)?.to_ascii_lowercase();
    let (local, domain) = address.split_once('@').expect("validated address");
    let quota_bytes = quota_bytes(quota_mib.unwrap_or(0))?;
    let mail_root = Path::new(&cfg.global.mail_root);
    let maildir_path = maildir_path.unwrap_or_else(|| {
        format!(
            "{}/{domain}/{local}/Maildir",
            cfg.global.mail_root.trim_end_matches('/')
        )
    });
    let db = &cfg.global.db_path;
    rmail_common::db::init_db(db)?;
    if !rmail_common::db::create_mailbox(db, &address, password, &maildir_path, quota_bytes)? {
        return Err(mailbox_taken(&address));
    }
    maildir::ensure_maildir(Path::new(&maildir_path))?;
    if quota_mib.is_some() {
        rmail_common::imap_state::set_storage_quota(mail_root, domain, local, quota_bytes)?;
    }
    Ok(())
}

/// The address whose directory a backup of one account is about. It need not
/// have a mailbox, and there need not be a database.
fn account_in_backup(db: &Path, address: &str) -> String {
    let stored = db
        .is_file()
        .then(|| rmail_common::db::mailbox_address(db, address.trim()).ok())
        .flatten()
        .flatten();
    stored.unwrap_or_else(|| address.trim().to_ascii_lowercase())
}

/// The address of a mailbox as it is stored.
fn existing_mailbox(cfg: &Config, address: &str) -> Result<String> {
    let address = mailbox_address(address)?;
    rmail_common::db::mailbox_address(&cfg.global.db_path, &address)?.with_context(|| {
        format!("{address} has no mailbox; create it with `rmail_ctl add-mailbox`")
    })
}

/// Returns how many app passwords stopped working.
fn set_mailbox_password(
    cfg: &Config,
    address: &str,
    password: &str,
    keep_app_passwords: bool,
) -> Result<usize> {
    let address = existing_mailbox(cfg, address)?;
    let change = rmail_common::db::MailboxChange {
        password: Some(store_password(password)?),
        quota_bytes: None,
    };
    if !rmail_common::db::update_mailbox(&cfg.global.db_path, &address, &change)? {
        anyhow::bail!("{address} has no mailbox; create it with `rmail_ctl add-mailbox`");
    }
    if keep_app_passwords {
        return Ok(0);
    }
    // After the change, so that the old password cannot make another.
    rmail_common::accounts::revoke_access(
        Path::new(&cfg.global.db_path),
        Path::new(&cfg.global.mail_root),
        &address,
    )
}

fn set_mailbox_quota(cfg: &Config, address: &str, quota_mib: u64) -> Result<()> {
    let address = existing_mailbox(cfg, address)?;
    let quota_bytes = quota_bytes(quota_mib)?;
    let change = rmail_common::db::MailboxChange {
        password: None,
        quota_bytes: Some(quota_bytes),
    };
    if !rmail_common::db::update_mailbox(&cfg.global.db_path, &address, &change)? {
        anyhow::bail!("{address} has no mailbox; create it with `rmail_ctl add-mailbox`");
    }
    let (local, domain) = address.split_once('@').expect("validated address");
    rmail_common::imap_state::set_storage_quota(
        Path::new(&cfg.global.mail_root),
        domain,
        local,
        quota_bytes,
    )
}

/// Ask before `name` is deleted. Without a terminal there is nobody to
/// ask, so scripts have to say `--yes`.
fn confirm_deletion(name: &str, question: &str) -> Result<bool> {
    use std::io::{IsTerminal, Write};
    if !std::io::stdin().is_terminal() {
        anyhow::bail!("not deleting {name} without confirmation; pass --yes");
    }
    print!("{question} [y/N] ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

fn selected_units(opts: &ServiceCommandOptions, reverse: bool) -> Result<Vec<&'static str>> {
    let mut units = if opts.units.is_empty() {
        RMAIL_SYSTEMD_UNITS.to_vec()
    } else {
        opts.units
            .iter()
            .map(|u| normalize_unit_name(u))
            .collect::<Result<Vec<_>>>()?
    };
    if reverse {
        units.reverse();
    }
    Ok(units)
}

fn normalize_unit_name(name: &str) -> Result<&'static str> {
    let trimmed = name.trim();
    for unit in RMAIL_SYSTEMD_UNITS {
        if trimmed == *unit {
            return Ok(unit);
        }
        if let Some(short) = unit
            .strip_prefix("rmail_")
            .and_then(|s| s.strip_suffix(".service"))
            && trimmed == short
        {
            return Ok(unit);
        }
    }
    Err(anyhow::anyhow!(
        "unknown rMail service {trimmed:?}; expected one of: {}",
        RMAIL_SYSTEMD_UNITS.join(", ")
    ))
}

/// Consume an admin-console request and return its units in restart order, the
/// web console last so its own restart cannot cut the others short, and whether
/// a backup is wanted. The file
/// is removed first so a failing unit cannot make the path unit re-trigger.
fn take_restart_request(file: &str) -> Result<(Vec<&'static str>, bool)> {
    use rmail_common::restart::BACKUP;
    let path = std::path::Path::new(file);
    let services = rmail_common::restart::read_request(path);
    std::fs::remove_file(path).ok();
    let services = services?;
    let backup = services.iter().any(|name| name == BACKUP);
    let mut units = services
        .iter()
        .filter(|name| *name != BACKUP)
        .map(|name| normalize_unit_name(name))
        .collect::<Result<Vec<_>>>()?;
    units.sort_by_key(|unit| *unit == "rmail_web.service");
    Ok((units, backup))
}

fn apply_restart_request(file: &str) -> Result<()> {
    let (units, backup) = take_restart_request(file)?;
    start_requested(&units, backup, &mut systemctl, &mut std::thread::sleep)
}

fn start_requested(
    units: &[&str],
    backup: bool,
    systemctl: &mut dyn FnMut(&[&str]) -> std::result::Result<String, String>,
    pause: &mut dyn FnMut(Duration),
) -> Result<()> {
    // The backup of the night, now, before the services, which can take
    // minutes. It can take hours itself: nobody waits for it.
    let started = match backup {
        true => systemctl(&["--no-block", "start", "rmail_backup.service"]),
        false => Ok(String::new()),
    };
    let restarted = act_together("restart", units, systemctl, pause);
    if let Err(reason) = started {
        eprintln!("rmail_backup.service was not started: {reason}");
    }
    restarted
}

/// A certificate in a new place needs one restart of the TLS services; offer it
/// (or print the command when there is nobody to ask).
fn restart_for_tls() -> Result<()> {
    use std::io::{IsTerminal, Write};
    let command = "sudo rmail_ctl service restart";
    if !std::io::stdin().is_terminal() {
        println!("Restart the services once to use the new certificate: {command}");
        return Ok(());
    }
    print!("Restart the rMail services now to use the new certificate? [y/N] ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        run_service_action(
            "restart",
            ServiceCommandOptions {
                units: Vec::new(),
                dry_run: false,
            },
        )
    } else {
        println!("Restart later with: {command}");
        Ok(())
    }
}

fn run_service_action(action: &str, opts: ServiceCommandOptions) -> Result<()> {
    let units = selected_units(&opts, action == "stop")?;
    if opts.dry_run {
        for unit in units {
            println!("systemctl {action} {unit}");
        }
        return Ok(());
    }
    run_together(action, &units)
}

/// Start, stop or restart `units`, all at the same time: each can take a
/// minute. Says which of them did not do it, and why.
fn run_together(action: &str, units: &[&str]) -> Result<()> {
    act_together(action, units, &mut systemctl, &mut std::thread::sleep)
}

/// Run systemctl. Returns what it printed, or why it failed.
fn systemctl(arguments: &[&str]) -> std::result::Result<String, String> {
    let output = Command::new("systemctl")
        .args(arguments)
        .output()
        .map_err(|error| format!("running systemctl: {error}"))?;
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
    }
    let said = String::from_utf8_lossy(&output.stderr);
    let said = said.split_whitespace().collect::<Vec<_>>().join(" ");
    if said.is_empty() {
        return Err(format!("systemctl exited with {}", output.status));
    }
    Err(said)
}

fn act_together(
    action: &str,
    units: &[&str],
    systemctl: &mut dyn FnMut(&[&str]) -> std::result::Result<String, String>,
    pause: &mut dyn FnMut(Duration),
) -> Result<()> {
    // A command for each: systemd does nothing at all for one that names a
    // unit it refuses, because that is masked, missing or has a bad setting.
    // None of them waits, and systemd keeps the order that the units ask for.
    let mut errors = Vec::new();
    let mut asked = Vec::new();
    for unit in units {
        match systemctl(&["--no-block", action, unit]) {
            Ok(_) => asked.push(*unit),
            Err(reason) => errors.push(reason),
        }
    }
    for unit in &asked {
        // systemd itself limits how long this takes.
        while systemctl(&["show", "-p", "Job", "--value", unit])
            .is_ok_and(|job| !job.trim().is_empty())
        {
            pause(Duration::from_millis(200));
        }
    }
    let stopping = action == "stop";
    let looks: &[u64] = if stopping {
        &[0]
    } else {
        // One that starts may stop again soon. One that failed is started
        // again by systemd after five seconds, and may run then: two services
        // that swap their ports for example.
        &[3, 6]
    };
    let mut wrong = asked.clone();
    for seconds in looks {
        if !wrong.is_empty() {
            pause(Duration::from_secs(*seconds));
        }
        wrong.retain(|unit| systemctl(&["is-active", "--quiet", unit]).is_ok() == stopping);
    }
    for unit in asked.iter().filter(|unit| !wrong.contains(unit)) {
        println!("{action} {unit}: ok");
    }
    if !wrong.is_empty() {
        let state = if stopping {
            "still running"
        } else {
            "not running"
        };
        errors.push(format!(
            "{state}: {}. To see why: sudo journalctl -n 30 -u {}",
            wrong.join(", "),
            wrong.join(" -u ")
        ));
    }
    anyhow::ensure!(errors.is_empty(), errors.join("\n"));
    Ok(())
}

fn allow_data_paths(allow: &[PathBuf]) -> Result<()> {
    // The services' configuration, which is not always this process's.
    let environment = std::fs::read_to_string("/etc/default/rmail").unwrap_or_default();
    let config = unit_paths::environment_value(&environment, "RMAIL_CONFIG")
        .unwrap_or_else(|| rmail_common::config::INSTALLED_CONFIG.to_string());
    let paths = StoragePaths::read(&config)?;
    let mut mail_roots = vec![PathBuf::from(&paths.mail_root)];
    // rmail_outbound takes it from there.
    mail_roots
        .extend(unit_paths::environment_value(&environment, "RMAIL_MAIL_ROOT").map(PathBuf::from));
    let db_path = Path::new(&paths.db_path);
    // The settings are in the database, which root must not open: SQLite
    // would leave files there. A process that becomes its owner does.
    let mut certificates = Vec::new();
    if db_path.exists() {
        let output = Command::new(std::env::current_exe()?)
            .args(["service", "paths", "--certificates"])
            .env("RMAIL_CONFIG", &config)
            .output()
            .context("reading the certificate settings")?;
        if output.status.success() {
            let list = String::from_utf8_lossy(&output.stdout);
            certificates.extend(list.split_terminator('\0').map(PathBuf::from));
        } else {
            eprint!(
                "Certificate directories were not checked. {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
    let (uid, gid) = privileges::service_ids()?.context("there is no rmail user")?;
    let mut backups = vec![PathBuf::from("/var/backups/rmail")];
    backups.extend(
        unit_paths::environment_value(&environment, "RMAIL_BACKUP_DIR")
            .map(PathBuf::from)
            .map(|dir| dir.canonicalize().unwrap_or(dir)),
    );
    let rules = unit_paths::Rules {
        uid,
        gid,
        config: Path::new(&config).canonicalize()?,
        backups,
        owner: unit_paths::owner,
    };
    let outcome = unit_paths::apply(
        Path::new("/etc/systemd/system"),
        RMAIL_SYSTEMD_UNITS,
        &unit_paths::Data::of(&mail_roots, db_path),
        &certificates,
        allow,
        &rules,
    )?;
    if outcome.changed {
        let _ = Command::new("systemctl").arg("daemon-reload").status();
        println!("Restart the services to apply this: sudo rmail_ctl service restart");
    } else if outcome.closed.is_empty() {
        println!("The services can write where the data is; nothing to change");
    }
    Ok(())
}

fn reload_services(opts: ServiceCommandOptions) -> Result<()> {
    let units = selected_units(&opts, false)?;
    let mut restarted = Vec::new();
    for unit in units {
        if opts.dry_run {
            println!("systemctl reload {unit}");
            println!("systemctl restart {unit} # fallback if reload fails");
            continue;
        }
        let status = Command::new("systemctl").arg("reload").arg(unit).status();
        match status {
            Ok(s) if s.success() => println!("reloaded {unit}"),
            Ok(_) | Err(_) => {
                eprintln!("reload unsupported or failed for {unit}; restarting");
                restarted.push(unit);
            }
        }
    }
    run_together("restart", &restarted)
}

fn run_settings(
    conn: &mut rmail_common::settings::Connection,
    action: SettingsAction,
) -> Result<()> {
    use rmail_common::settings;
    match action {
        SettingsAction::List => {
            let view = settings::describe(conn)?;
            println!("settings revision {}", view.revision);
            for group in view.groups {
                println!("\n[{}]", group.label);
                for setting in view.settings.iter().filter(|s| s.spec.group == group.id) {
                    let shown = match (&setting.value, setting.is_set) {
                        (Some(value), _) => value.to_string(),
                        (None, true) => "<secret set>".to_string(),
                        (None, false) => match &setting.default {
                            Some(default) => format!("{default} (default)"),
                            None => "(unset)".to_string(),
                        },
                    };
                    println!("  {:<48} {}", setting.spec.key, shown);
                }
            }
            for service in &view.services {
                if service.restart_required {
                    println!(
                        "\nrestart {} to apply: {}",
                        service.service,
                        service.pending_changes.join(", ")
                    );
                }
            }
        }
        SettingsAction::Get { key } => {
            if settings::RESERVED_KEYS.contains(&key.as_str())
                || key.starts_with(settings::INTERNAL_PREFIX)
                || settings::spec_for(&key)
                    .is_some_and(|spec| matches!(spec.kind, settings::SettingKind::Secret))
            {
                anyhow::bail!("{key} is write-only");
            }
            match settings::get(conn, &key)? {
                Some(value) => println!("{value}"),
                None => println!("null"),
            }
        }
        SettingsAction::Set { key, value } => {
            let parsed = serde_json::from_str(&value)
                .unwrap_or_else(|_| serde_json::Value::String(value.clone()));
            let revision = settings::update(
                conn,
                &std::collections::BTreeMap::from([(key.clone(), parsed)]),
            )?;
            match settings::spec_for(&key).map(|spec| spec.services) {
                Some([]) => println!("{key} updated (revision {revision}); applies immediately"),
                _ => println!(
                    "{key} updated (revision {revision}); restart affected services to apply"
                ),
            }
        }
        SettingsAction::Unset { key } => {
            let revision = settings::update(
                conn,
                &std::collections::BTreeMap::from([(key.clone(), serde_json::Value::Null)]),
            )?;
            println!("{key} reset to default (revision {revision})");
        }
    }
    Ok(())
}

fn run_two_factor(
    action: TwoFactorAction,
    db: &std::path::Path,
    out: &mut impl std::io::Write,
) -> anyhow::Result<()> {
    use rmail_common::two_factor;
    match action {
        TwoFactorAction::Status { address } => {
            let status = two_factor::status(db, &address)?;
            writeln!(
                out,
                "two-factor: {}",
                if status.enabled {
                    format!("on, {} recovery codes left", status.recovery_left)
                } else if two_factor::setup_required(db, &address)? {
                    "off (required by its domain; set up at next webmail sign-in)".to_string()
                } else {
                    "off".to_string()
                }
            )?;
            for app in two_factor::app_passwords(db, &address)? {
                writeln!(
                    out,
                    "app password {}: {} (last used {})",
                    app.id,
                    printable(&app.name),
                    app.last_used_at
                        .map_or("never".to_string(), |at| at.to_string())
                )?;
            }
        }
        TwoFactorAction::Reset { address } => {
            if !rmail_common::db::mailbox_exists(db, &address)? {
                anyhow::bail!("{address} has no mailbox");
            }
            if two_factor::disable(db, &address)? {
                writeln!(out, "two-factor sign-in turned off for {address}")?;
            } else {
                writeln!(out, "{address} did not have two-factor sign-in")?;
            }
        }
        TwoFactorAction::ResetAdmin => {
            if two_factor::disable(db, &two_factor::Admin)? {
                writeln!(out, "two-factor sign-in turned off for the admin console")?;
            } else {
                writeln!(out, "the admin console did not have two-factor sign-in")?;
            }
        }
        TwoFactorAction::Require { domain } => {
            two_factor::set_required(db, &domain, true)?;
            writeln!(out, "{domain} now requires two-factor sign-in")?;
        }
        TwoFactorAction::Allow { domain } => {
            two_factor::set_required(db, &domain, false)?;
            writeln!(out, "{domain} no longer requires two-factor sign-in")?;
        }
        TwoFactorAction::Domains => {
            for domain in two_factor::required_domains(db)? {
                writeln!(out, "{domain}")?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        Cli, ServiceCommandOptions, normalize_unit_name, selected_units, start_requested,
        take_restart_request,
    };

    #[test]
    fn the_setup_check_prints_commands_that_exist() {
        for command in rmail_common::test_support::PRINTED_COMMANDS {
            if command.starts_with("rmail_ctl ")
                && let Err(error) = <Cli as clap::Parser>::try_parse_from(command.split(' '))
            {
                panic!("{command}: {error}");
            }
        }
        assert!(normalize_unit_name("backup").is_err());
        for service in rmail_common::settings::SERVICES {
            normalize_unit_name(service).unwrap();
        }
    }

    #[test]
    fn normalizes_service_short_names() {
        assert_eq!(normalize_unit_name("smtpd").unwrap(), "rmail_smtpd.service");
        assert_eq!(
            normalize_unit_name("rmail_webmail.service").unwrap(),
            "rmail_webmail.service"
        );
        assert!(normalize_unit_name("unknown").is_err());
    }

    #[test]
    fn restart_request_is_consumed_with_web_last() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("restart-request");
        std::fs::write(&file, "web\nsmtpd\nwebmail\n").unwrap();
        let (units, backup) = take_restart_request(file.to_str().unwrap()).unwrap();
        assert!(!backup);
        assert_eq!(
            units,
            [
                "rmail_smtpd.service",
                "rmail_webmail.service",
                "rmail_web.service"
            ]
        );
        assert!(!file.exists());

        rmail_common::restart::request_backup(dir.path()).unwrap();
        assert_eq!(
            take_restart_request(file.to_str().unwrap()).unwrap(),
            (Vec::new(), true)
        );
        assert!(!file.exists());

        // An invalid request is removed too, so it cannot re-trigger the path unit.
        std::fs::write(&file, "sshd\n").unwrap();
        assert!(take_restart_request(file.to_str().unwrap()).is_err());
        assert!(!file.exists());
    }

    #[test]
    fn a_requested_backup_starts_its_unit_and_no_other() {
        // Also when systemd refuses it, the services are restarted.
        for refused in [false, true] {
            for units in [
                &[] as &[&str],
                &["rmail_smtpd.service", "rmail_web.service"],
            ] {
                let mut asked = Vec::new();
                let mut systemctl = |arguments: &[&str]| {
                    if !["show", "is-active"].contains(&arguments[0]) {
                        asked.push(arguments.join(" "));
                    }
                    match refused && arguments.contains(&"rmail_backup.service") {
                        true => Err("Unit rmail_backup.service is masked.".to_string()),
                        false => Ok(String::new()),
                    }
                };
                start_requested(units, true, &mut systemctl, &mut |_| ()).unwrap();
                let restarts = units
                    .iter()
                    .map(|unit| format!("--no-block restart {unit}"));
                let backup = "--no-block start rmail_backup.service".to_string();
                assert_eq!(
                    asked,
                    std::iter::once(backup).chain(restarts).collect::<Vec<_>>()
                );
            }
        }
        let mut systemctl = |arguments: &[&str]| -> std::result::Result<String, String> {
            assert!(!arguments.contains(&"rmail_backup.service"));
            Ok(String::new())
        };
        start_requested(&["rmail_web.service"], false, &mut systemctl, &mut |_| ()).unwrap();
    }

    #[test]
    fn adding_a_mailbox_refuses_an_existing_one_and_set_password_changes_it() {
        use super::{add_mailbox, set_mailbox_password, set_mailbox_quota, store_password};
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("rmail.db");
        let file = dir.path().join("config.toml");
        std::fs::write(
            &file,
            format!(
                "[global]\nmail_root = {:?}\ndb_path = {db:?}\n",
                dir.path().join("mail")
            ),
        )
        .unwrap();
        let cfg = super::Config::load(file.to_str().unwrap()).unwrap();
        let first = store_password("first").unwrap();
        add_mailbox(&cfg, "Ann@Example.test", &first, None, Some(3)).unwrap();
        assert!(dir.path().join("mail/example.test/ann/Maildir").is_dir());

        let second = store_password("second").unwrap();
        let error = add_mailbox(&cfg, "ann@example.test", &second, None, Some(9)).unwrap_err();
        assert!(error.to_string().contains("set-password"), "{error}");
        let stored = || {
            rmail_common::db::get_mailbox(&db, "ann@example.test")
                .unwrap()
                .unwrap()
        };
        assert_eq!(stored().password_hash, first.password_hash);
        assert_eq!(stored().scram, first.scram);
        assert_eq!(stored().quota_bytes, Some(3 * 1024 * 1024));

        let app_password = || {
            rmail_common::two_factor::create_app_password(&db, "ann@example.test", "Phone")
                .unwrap()
                .1
        };
        let works = |password: &str| {
            rmail_common::two_factor::check_app_password(&db, "ann@example.test", password).unwrap()
        };
        let phone = app_password();
        let change =
            |password, keep| set_mailbox_password(&cfg, "ANN@example.test", password, keep);
        assert_eq!(change("second", true).unwrap(), 0);
        assert!(works(&phone));
        assert_eq!(change("third", false).unwrap(), 1);
        assert!(!works(&phone));
        let hash = stored().password_hash.unwrap();
        assert!(rmail_common::auth::verify_password("third", &hash).unwrap());
        assert_ne!(stored().scram, first.scram);
        assert_eq!(stored().quota_bytes, Some(3 * 1024 * 1024));

        let hash = stored().password_hash;
        set_mailbox_quota(&cfg, "ann@example.test", 0).unwrap();
        assert_eq!(stored().quota_bytes, None);
        assert_eq!(stored().password_hash, hash);
        assert!(set_mailbox_quota(&cfg, "ann@example.test", u64::MAX).is_err());
        assert!(set_mailbox_quota(&cfg, "bob@example.test", 1).is_err());

        assert!(set_mailbox_password(&cfg, "ann@example.test", "", false).is_err());
        assert!(set_mailbox_password(&cfg, "bob@example.test", "x", false).is_err());
        assert!(add_mailbox(&cfg, "no-domain", &first, None, None).is_err());
    }

    #[test]
    fn dmarc_report_mail_identifies_itself() {
        let mail = super::dmarc_report_email(
            "dmarc@mail.example.test",
            "rua@example.net",
            "example.net",
            "mail.example.test",
            "<feedback/>",
        );
        let (headers, body) = mail.split_once("\r\n\r\n").unwrap();
        assert!(headers.contains("\r\nDate: "), "{headers}");
        assert!(headers.contains("\r\nMessage-ID: <"), "{headers}");
        assert!(headers.contains("@mail.example.test>\r\n"), "{headers}");
        assert_eq!(body, "<feedback/>");
    }

    #[test]
    fn stop_order_is_reversed() {
        let opts = ServiceCommandOptions {
            units: Vec::new(),
            dry_run: false,
        };
        let units = selected_units(&opts, true).unwrap();
        assert_eq!(units.first().copied(), Some("rmail_classifier.service"));
        assert_eq!(units.last().copied(), Some("rmail_smtpd.service"));
    }

    #[test]
    fn feedback_lists_summarizes_and_deletes_reports() {
        use super::{FeedbackAction, run_feedback};
        use rmail_common::feedback;
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("rmail.db");
        rmail_common::db::init_db(&db).unwrap();
        let report = feedback::FeedbackReport {
            feedback_type: "abuse".into(),
            reporter: Some("fbl@provider.example \u{1b}[2J\u{9b}31m".into()),
            report_message_id: Some("r1@provider.example".into()),
            incidents: 1,
            ..Default::default()
        };
        let attribution = feedback::Attribution {
            account: Some("alice@example.test".into()),
            domain: Some("example.test".into()),
            method: Some("from".into()),
        };
        let now = chrono::Utc::now().timestamp();
        let id = feedback::record(&db, "fbl@example.test", &report, &attribution, false, now)
            .unwrap()
            .unwrap();
        let run = |action| {
            let mut out = Vec::new();
            run_feedback(action, &db, &mut out).map(|()| String::from_utf8(out).unwrap())
        };
        let listed = run(FeedbackAction::List {
            account: None,
            limit: 10,
            json: false,
        })
        .unwrap();
        assert!(listed.contains("alice@example.test"), "{listed}");
        assert!(listed.contains("(unverified)"), "{listed}");
        assert!(
            listed.contains("fbl@provider.example  [2J 31m"),
            "{listed:?}"
        );
        let json = run(FeedbackAction::List {
            account: None,
            limit: 10,
            json: true,
        })
        .unwrap();
        for shown in [&listed, &json] {
            assert!(
                !shown.trim_end().contains(char::is_control),
                "a report cannot send the terminal escapes: {shown:?}"
            );
        }
        let summary = run(FeedbackAction::Summary { days: 30 }).unwrap();
        assert_eq!(summary, "alice@example.test  complaints=0 unverified=1\n");
        assert!(run(FeedbackAction::Delete { id }).is_ok());
        assert!(run(FeedbackAction::Delete { id }).is_err());
    }
}

#[cfg(test)]
mod two_factor_tests {
    use super::*;

    #[test]
    fn two_factor_commands() {
        let td = tempfile::tempdir().unwrap();
        let db = td.path().join("accounts.sqlite");
        rmail_common::db::init_db(&db).unwrap();
        rmail_common::db::add_mailbox(&db, "ann@example.test", None, None, None).unwrap();
        let run = |action| {
            let mut out = Vec::new();
            run_two_factor(action, &db, &mut out).unwrap();
            String::from_utf8(out).unwrap()
        };
        assert!(
            run(TwoFactorAction::Require {
                domain: "Example.test".into()
            })
            .contains("now requires")
        );
        assert_eq!(run(TwoFactorAction::Domains), "example.test\n");
        assert!(
            run(TwoFactorAction::Status {
                address: "ann@example.test".into()
            })
            .contains("required by its domain")
        );
        fn turn_on(db: &Path, holder: &(impl rmail_common::two_factor::Holder + ?Sized)) {
            let secret = rmail_common::two_factor::begin(db, holder).unwrap();
            let key = rmail_common::two_factor::base32_decode(&secret).unwrap();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
            let code = format!("{:06}", rmail_common::two_factor::code_at(&key, now / 30));
            rmail_common::two_factor::confirm(db, holder, &code)
                .unwrap()
                .unwrap();
        }
        turn_on(&db, "ann@example.test");
        turn_on(&db, &rmail_common::two_factor::Admin);
        // The administrator is not reached by name.
        for name in ["admin console", "admin", "nobody@example.test"] {
            let reset = TwoFactorAction::Reset {
                address: name.into(),
            };
            assert!(
                run_two_factor(reset, &db, &mut Vec::new()).is_err(),
                "{name}"
            );
        }
        assert!(run(TwoFactorAction::ResetAdmin).contains("turned off"));
        assert!(run(TwoFactorAction::ResetAdmin).contains("did not have"));
        assert!(
            run(TwoFactorAction::Status {
                address: "ann@example.test".into()
            })
            .contains("on, 10 recovery codes left")
        );
        assert!(
            run(TwoFactorAction::Reset {
                address: "ann@example.test".into()
            })
            .contains("turned off")
        );
        assert!(
            run(TwoFactorAction::Reset {
                address: "ann@example.test".into()
            })
            .contains("did not have")
        );
        run(TwoFactorAction::Allow {
            domain: "example.test".into(),
        });
        assert_eq!(run(TwoFactorAction::Domains), "");
    }
}

#[cfg(test)]
mod message_tests {
    use super::*;

    /// The services that `action` was asked for, in order, and how it ended.
    /// systemd refuses some, and finds others stopped so many times.
    fn act(
        action: &str,
        refused: &[(&str, &str)],
        found_stopped: &[(&str, usize)],
    ) -> (Vec<String>, std::result::Result<(), String>) {
        let units = ["smtpd", "imapd", "web", "outbound"];
        let mut log = Vec::new();
        let mut jobs = [2; 4];
        let mut stopped = found_stopped.to_vec();
        let mut systemctl = |arguments: &[&str]| {
            let unit = *arguments.last().unwrap();
            if arguments[0] == "--no-block" {
                assert_eq!(arguments[1], action);
                log.push(unit.to_string());
                return match refused.iter().find(|(name, _)| *name == unit) {
                    Some((_, reason)) => Err(reason.to_string()),
                    None => Ok(String::new()),
                };
            }
            // Asked for all before anyone is waited for.
            assert_eq!(log.len(), units.len());
            assert!(refused.iter().all(|(name, _)| *name != unit));
            let index = units.iter().position(|name| *name == unit).unwrap();
            if arguments[0] == "show" {
                assert_ne!(jobs[index], 0, "{unit} was done");
                jobs[index] -= 1;
                let job = if jobs[index] == 0 { "\n" } else { "4711\n" };
                return Ok(job.to_string());
            }
            assert_eq!(arguments[..2], ["is-active", "--quiet"]);
            assert_eq!(jobs[index], 0, "{unit} still has a job");
            match stopped.iter_mut().find(|(name, _)| *name == unit) {
                Some((_, times)) if *times > 0 => {
                    *times -= 1;
                    Err("systemctl exited with 3".to_string())
                }
                _ => Ok(String::new()),
            }
        };
        let result = act_together(action, &units, &mut systemctl, &mut |_| ());
        (log, result.map_err(|error| error.to_string()))
    }

    #[test]
    fn a_service_that_does_not_start_keeps_no_other_from_starting() {
        let all = ["smtpd", "imapd", "web", "outbound"];
        for action in ["start", "restart"] {
            assert_eq!(
                act(action, &[], &[]),
                (all.map(String::from).into(), Ok(()))
            );
            let (asked, result) = act(action, &[], &[("smtpd", 9), ("web", 9)]);
            assert_eq!(asked, all);
            assert_eq!(
                result.unwrap_err(),
                "not running: smtpd, web. \
                 To see why: sudo journalctl -n 30 -u smtpd -u web"
            );
        }
    }

    #[test]
    fn a_service_that_systemd_refuses_keeps_no_other_from_its_turn() {
        for reason in [
            "Failed to restart imapd: Unit imapd is masked.",
            "Failed to restart imapd: Unit imapd not found.",
            "Failed to restart imapd: Unit imapd has a bad unit file setting.",
        ] {
            for action in ["start", "stop", "restart"] {
                // All that are asked to stop have stopped.
                let stopped = ["smtpd", "web", "outbound"].map(|unit| (unit, 9));
                let stopped = if action == "stop" { &stopped[..] } else { &[] };
                let (asked, result) = act(action, &[("imapd", reason)], stopped);
                assert_eq!(asked, ["smtpd", "imapd", "web", "outbound"]);
                assert_eq!(result.unwrap_err(), reason);
            }
        }
        let refused = [("web", "Unit web is masked.")];
        let (_, result) = act("restart", &refused, &[("imapd", 9)]);
        assert_eq!(
            result.unwrap_err(),
            "Unit web is masked.\n\
             not running: imapd. To see why: sudo journalctl -n 30 -u imapd"
        );
    }

    #[test]
    fn a_service_that_comes_up_by_itself_is_no_failure() {
        assert_eq!(act("restart", &[], &[("imapd", 1), ("web", 1)]).1, Ok(()));
        // One that should have stopped is.
        let (_, result) = act("stop", &[], &[("smtpd", 1), ("web", 1), ("outbound", 1)]);
        assert!(result.unwrap_err().starts_with("still running: imapd. "));
    }

    #[test]
    fn only_an_unreachable_backup_file_is_blamed_on_its_place() {
        use std::os::unix::fs::PermissionsExt;
        if privileges::is_root() {
            return; // root can reach anything
        }
        let td = tempfile::tempdir().unwrap();
        let closed = td.path().join("root");
        std::fs::create_dir(&closed).unwrap();
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
        let about_the_file = |path: &Path| denied_hint(Some(path)).contains("/var/backups/rmail");
        assert!(about_the_file(&closed.join("x.tar.zst")));
        assert!(!about_the_file(&td.path().join("new/x.tar.zst")));
        assert!(!denied_hint(None).contains("/var/backups/rmail"));
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
}

/// The files under `packaging/` and `config/` have to agree with each other
/// and with this program; nothing else checks them before an installation.
#[cfg(test)]
mod packaging_tests {
    use super::RMAIL_SYSTEMD_UNITS;
    use std::path::PathBuf;

    fn root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    fn read(path: &str) -> String {
        let path = root().join(path);
        std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
    }

    fn unit(name: &str) -> String {
        read(&format!("packaging/systemd/{name}"))
    }

    fn has(unit: &str, line: &str) -> bool {
        unit.lines().any(|candidate| candidate == line)
    }

    #[test]
    fn every_unit_file_is_packaged() {
        let build = read("packaging/debian/build-deb.sh");
        for entry in std::fs::read_dir(root().join("packaging/systemd")).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            assert!(
                build.contains(&format!("packaging/systemd/{name}\"")),
                "{name} is not in the package"
            );
        }
        for name in RMAIL_SYSTEMD_UNITS {
            assert!(build.contains(name), "{name} is not enabled");
        }
    }

    /// systemd deletes a `RuntimeDirectory` when its service stops. Shared by
    /// all of them, it goes while the next one is being set up, which fails.
    #[test]
    fn the_units_share_no_directory_that_systemd_deletes() {
        for unit in RMAIL_SYSTEMD_UNITS {
            assert!(!self::unit(unit).contains("RuntimeDirectory="), "{unit}");
        }
    }

    #[test]
    fn only_the_listening_services_may_bind_low_ports() {
        let bind = "AmbientCapabilities=CAP_NET_BIND_SERVICE";
        for name in RMAIL_SYSTEMD_UNITS {
            let text = unit(name);
            let listens = !matches!(*name, "rmail_outbound.service" | "rmail_classifier.service");
            assert_eq!(has(&text, bind), listens, "{name}");
            // An ambient capability outside the bounding set is dropped.
            let bounds = if listens {
                "CapabilityBoundingSet=CAP_NET_BIND_SERVICE"
            } else {
                "CapabilityBoundingSet="
            };
            assert!(has(&text, bounds), "{name} needs {bounds}");
        }
    }

    /// Runs what the package does after an upgrade, with a stand-in for systemd:
    /// `answers` is the part of a shell `case` on the arguments of systemctl.
    fn restart_after_upgrade(answers: &str) -> (String, String) {
        use std::os::unix::fs::PermissionsExt;
        let build = read("packaging/debian/build-deb.sh");
        let start = build.find("\nrestart_services() {").unwrap();
        let length = build[start..].find("\n}\n").unwrap() + 3;
        let function = &build[start..start + length];
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("systemctl.log");
        let stand_in = |name: &str, body: String| {
            let path = dir.path().join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        stand_in("sleep", String::new());
        stand_in(
            "systemctl",
            format!(
                "echo \"$*\" >> '{}'\ncase \"$*\" in\n{answers}\nesac",
                log.display()
            ),
        );
        let path = std::env::var("PATH").unwrap_or_default();
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!(
                "set -e\n{function}\nrestart_services rmail_smtpd rmail_web rmail_outbound\n\
                 echo \"failed:$failed\""
            ))
            .env("PATH", format!("{}:{path}", dir.path().display()))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let said = [output.stdout, output.stderr].concat();
        (
            String::from_utf8(said).unwrap(),
            std::fs::read_to_string(log).unwrap(),
        )
    }

    #[test]
    fn an_upgrade_restarts_every_service_that_systemd_accepts() {
        let restarts = "--no-block restart rmail_smtpd.service\n\
                        --no-block restart rmail_web.service\n\
                        --no-block restart rmail_outbound.service\n";
        let (said, asked) = restart_after_upgrade("*) ;;");
        assert_eq!(said, "failed:\n");
        assert!(asked.starts_with(restarts), "{asked}");

        for reason in ["is masked.", "not found.", "has a bad unit file setting."] {
            let (said, asked) = restart_after_upgrade(&format!(
                "'--no-block restart rmail_web.service') echo 'Unit rmail_web.service {reason}' >&2; exit 1;;\n\
                 'is-active --quiet rmail_outbound.service') exit 3;;"
            ));
            assert!(asked.starts_with(restarts), "{asked}");
            assert!(said.contains("failed: rmail_outbound\n"), "{said}");
            assert!(
                said.contains(&format!(
                    "rmail: WARNING: rmail_web was not restarted: Unit rmail_web.service {reason}\n"
                )),
                "{said}"
            );
        }
    }

    #[test]
    fn a_service_that_runs_after_a_second_try_is_no_failure_of_the_upgrade() {
        // The first look finds it stopped, the second running.
        let once = "'is-active --quiet rmail_web.service') \
                    [ \"$(grep -c 'is-active --quiet rmail_web' \"$0.log\")\" -gt 1 ];;\n\
                    'show -p NRestarts --value rmail_web.service') echo TIMES;;";
        let (said, _) = restart_after_upgrade(&once.replace("TIMES", "1"));
        assert_eq!(said, "failed:\n");
        // One that stops again and again is found running by chance.
        let (said, _) = restart_after_upgrade(&once.replace("TIMES", "2"));
        assert_eq!(said, "failed: rmail_web\n");
    }

    #[test]
    fn an_upgrade_does_not_wait_for_ever() {
        let (said, asked) =
            restart_after_upgrade("'show -p Job --value rmail_web.service') echo 4711;;");
        assert_eq!(
            said,
            "failed:\nrmail: WARNING: rmail_web is still starting; \
             see systemctl status rmail_web.service\n"
        );
        assert!(asked.lines().count() < 500);
    }

    /// systemd ends a start that takes too long, and gives up on a service that
    /// it had to start again too often in ten seconds.
    #[test]
    fn a_start_may_wait_for_the_database_and_is_tried_again() {
        for name in RMAIL_SYSTEMD_UNITS {
            let text = unit(name);
            for line in ["Type=notify", "NotifyAccess=all", "Restart=on-failure"] {
                assert!(has(&text, line), "{name} needs {line}");
            }
            let value = |key: &str| {
                text.lines()
                    .find_map(|line| line.strip_prefix(key))
                    .unwrap()
            };
            let minutes = value("TimeoutStartSec=").strip_suffix("min").unwrap();
            let limit = 60 * minutes.parse::<u64>().unwrap();
            assert!(2 * rmail_common::startup::DATABASE_WAIT.as_secs() <= limit);
            let pause = value("RestartSec=").strip_suffix('s').unwrap();
            assert!(5 * pause.parse::<u64>().unwrap() > 10, "{name}");
            assert!(!text.contains("StartLimit"), "{name}");
        }
    }

    #[test]
    fn scheduled_mail_has_smtpd_before_it_and_time_to_finish() {
        let text = unit("rmail_outbound.service");
        let value = |name: &str| {
            text.lines()
                .find_map(|line| line.strip_prefix(name))
                .unwrap()
        };
        assert!(value("After=").contains("rmail_smtpd.service"));
        assert!(!text.contains("Requires="));
        let limit: u64 = value("TimeoutStopSec=")
            .trim_end_matches('s')
            .parse()
            .unwrap();
        assert!(rmail_common::hold::STOP_GRACE.as_secs() + 5 <= limit);
    }

    #[test]
    fn the_units_can_write_where_the_configuration_puts_the_data() {
        let paths = rmail_common::config::StoragePaths::read(
            root().join("config/example.toml").to_str().unwrap(),
        )
        .unwrap();
        for name in RMAIL_SYSTEMD_UNITS {
            let text = unit(name);
            let writable = text
                .lines()
                .find_map(|line| line.strip_prefix("ReadWritePaths="))
                .unwrap_or_else(|| panic!("{name} may write nowhere"));
            for path in [&paths.mail_root, &paths.db_path] {
                assert!(
                    writable.split(' ').any(|allowed| path.starts_with(allowed)),
                    "{name} cannot write {path}"
                );
            }
            assert!(
                has(&text, "Environment=RMAIL_CONFIG=/etc/rmail/config.toml"),
                "{name}"
            );
        }
        let request = format!("{}/restart-request", paths.mail_root);
        assert!(unit("rmail_restart.path").contains(&format!("PathExists={request}")));
        assert!(unit("rmail_restart.service").contains(&format!("--file {request}")));
        let environment = format!("RMAIL_MAIL_ROOT={}", paths.mail_root);
        assert!(has(&unit("rmail.env"), &environment));
        assert!(unit("rmail_outbound.service").contains(&environment));
    }
}
