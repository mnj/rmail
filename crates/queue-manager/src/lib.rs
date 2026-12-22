//! rmail_queue_manager: small queue manager helpers (claiming, backoff, per-destination limits, dead-letter, metrics)

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use rmail_common::outbound::QueueControl;

pub mod spool;
use spool::lock_spool;

/// Seconds until the next attempt: a minute, doubling with each attempt up
/// to `longest`.
pub fn next_backoff_seconds(attempts: u32, longest: i64) -> i64 {
    let base: i64 = 60;
    let exp = if attempts == 0 {
        0
    } else {
        attempts.saturating_sub(1)
    };
    let mul = 2i64.checked_pow(exp).unwrap_or(i64::MAX);
    base.saturating_mul(mul).min(longest)
}

#[derive(Debug, Clone)]
pub struct QueueMetrics {
    pub queued: usize,
    pub inflight: usize,
    pub sent: usize,
    pub failed: usize,
    pub dead: usize,
    pub per_destination_inflight: HashMap<String, usize>,
}

fn find_json_for_eml(eml_path: &Path) -> Option<PathBuf> {
    let sidecar = rmail_common::outbound::control_path_for_eml(eml_path);
    if sidecar.exists() {
        return Some(sidecar);
    }
    None
}

fn read_envelope_to(eml_path: &Path) -> Result<Option<String>> {
    let f = fs::File::open(eml_path).with_context(|| format!("opening eml {:?}", eml_path))?;
    let mut r = BufReader::new(f);
    let mut line = String::new();
    loop {
        line.clear();
        let n = r.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some(rest) = line.strip_prefix("X-RMail-Envelope-To:") {
            return Ok(Some(rest.trim().to_string()));
        }
    }
    Ok(None)
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
struct QueueEntry {
    pub filename: String,
    pub eml_path: PathBuf,
    pub json_path: Option<PathBuf>,
    pub control: QueueControl,
    pub created_at: i64,
    pub envelope_to: Option<String>,
    pub domain: Option<String>,
}

fn list_queue_entries(maildrop_dir: &Path) -> Result<Vec<QueueEntry>> {
    let queue_dir = maildrop_dir.join("queue");
    let mut out: Vec<QueueEntry> = Vec::new();
    let read_dir = match fs::read_dir(&queue_dir) {
        Ok(rd) => rd,
        Err(_) => return Ok(out),
    };
    for e in read_dir.filter_map(|r| r.ok()) {
        let p = e.path();
        if !p.is_file() {
            continue;
        }
        if p.extension()
            .and_then(|s| s.to_str())
            .map(|s| s == "eml")
            .unwrap_or(false)
        {
            let filename = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_string();
            let json_path = find_json_for_eml(&p);
            let control = if let Some(ref jp) = json_path {
                match fs::read_to_string(jp) {
                    Ok(s) => serde_json::from_str::<QueueControl>(&s)
                        .unwrap_or_else(|_| QueueControl::default_with_timestamp(0)),
                    Err(_) => QueueControl::default_with_timestamp(0),
                }
            } else {
                QueueControl::default_with_timestamp(0)
            };
            let created_at = if control.created_at != 0 {
                control.created_at
            } else {
                match fs::metadata(&p).and_then(|m| m.modified()) {
                    Ok(t) => t
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0),
                    Err(_) => 0,
                }
            };
            let envelope_to = read_envelope_to(&p).ok().flatten();
            let domain = envelope_to.as_ref().and_then(|recipient| {
                recipient
                    .rfind('@')
                    .map(|index| recipient[index + 1..].to_lowercase())
            });

            out.push(QueueEntry {
                filename,
                eml_path: p,
                json_path,
                control,
                created_at,
                envelope_to,
                domain,
            });
        }
    }
    Ok(out)
}

fn count_inflight_by_domain(maildrop_dir: &Path) -> Result<HashMap<String, usize>> {
    let inflight_dir = maildrop_dir.join("inflight");
    let mut counts: HashMap<String, usize> = HashMap::new();
    let rd = match fs::read_dir(&inflight_dir) {
        Ok(r) => r,
        Err(_) => return Ok(counts),
    };
    for e in rd.filter_map(|r| r.ok()) {
        let p = e.path();
        if !p.is_file() {
            continue;
        }
        if p.extension()
            .and_then(|s| s.to_str())
            .map(|s| s == "eml")
            .unwrap_or(false)
        {
            let to = read_envelope_to(&p).ok().flatten();
            if let Some(t) = to
                && let Some(at) = t.rfind('@')
            {
                let dom = t[at + 1..].to_lowercase();
                *counts.entry(dom).or_insert(0) += 1;
            }
        }
    }
    Ok(counts)
}

/// Move a message and its control sidecar between spool directories.
///
/// The sidecar is moved first and rolled back if the message rename fails. This
/// makes the `.eml` file the commit marker: queue readers never observe a
/// message in the destination before its existing control data is there.
fn move_pair(
    eml_src: &Path,
    json_src: Option<&Path>,
    eml_dst: &Path,
    allow_existing_destination_sidecar: bool,
) -> Result<PathBuf> {
    let destination_dir = eml_dst
        .parent()
        .ok_or_else(|| anyhow::anyhow!("destination message has no parent directory"))?;
    fs::create_dir_all(destination_dir)?;
    let json_dst = rmail_common::outbound::control_path_for_eml(eml_dst);
    if eml_dst.exists() {
        anyhow::bail!("destination message already exists: {:?}", eml_dst);
    }
    if json_src.is_some() && json_dst.exists() {
        anyhow::bail!("destination control sidecar already exists: {:?}", json_dst);
    }

    enum SidecarMove {
        Moved,
        Created,
        AlreadyPresent,
    }

    let sidecar_move = match json_src {
        Some(src) => {
            fs::rename(src, &json_dst)
                .with_context(|| format!("moving control sidecar {:?} to {:?}", src, json_dst))?;
            SidecarMove::Moved
        }
        None if json_dst.exists() && allow_existing_destination_sidecar => {
            SidecarMove::AlreadyPresent
        }
        None if json_dst.exists() => {
            anyhow::bail!("destination control sidecar already exists: {:?}", json_dst);
        }
        None => {
            let encoded = serde_json::to_vec(&QueueControl::new(0))?;
            fs::write(&json_dst, encoded)
                .with_context(|| format!("creating control sidecar {:?}", json_dst))?;
            SidecarMove::Created
        }
    };

    if let Err(error) = fs::rename(eml_src, eml_dst) {
        match sidecar_move {
            SidecarMove::Moved => {
                if let Some(src) = json_src {
                    let _ = fs::rename(&json_dst, src);
                }
            }
            SidecarMove::Created => {
                let _ = fs::remove_file(&json_dst);
            }
            SidecarMove::AlreadyPresent => {}
        }
        return Err(error)
            .with_context(|| format!("moving message {:?} to {:?}", eml_src, eml_dst));
    }
    Ok(json_dst)
}

/// Move a message and its queue-control sidecar as one recoverable spool transition.
///
/// The sidecar is committed at the destination before the message. If the process
/// stops between the two renames, recovery can complete or roll back the transition
/// without losing the control record.
pub fn move_message_and_control(eml_src: &Path, eml_dst: &Path) -> Result<PathBuf> {
    let json_src = find_json_for_eml(eml_src);
    move_pair(eml_src, json_src.as_deref(), eml_dst, false)
}

/// Atomically replace a queue-control sidecar after syncing its contents.
///
/// A worker writes the updated retry state before changing spool locations. A
/// crash can therefore leave either the old valid JSON or the complete new JSON,
/// never a partially written control record.
pub fn write_control_atomic(path: &Path, control: &QueueControl) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("control sidecar has no parent directory"))?;
    fs::create_dir_all(parent)?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow::anyhow!("control sidecar has an invalid filename"))?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let temporary = parent.join(format!(".{name}.{}.{}.tmp", std::process::id(), nonce));
    let encoded = serde_json::to_vec(control)?;
    let mut file = fs::File::create(&temporary)?;
    file.write_all(&encoded)?;
    file.sync_all()?;
    fs::rename(&temporary, path)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

/// Complete queue publications interrupted after their sidecar was published.
///
/// A producer writes both files in `tmp`, moves the sidecar to `queue`, then
/// moves the message as the commit marker. Only the middle state is safe to
/// recover here: it has a synced destination sidecar and an intact temp message.
/// It may also be a producer that is at work right now; either side may do the
/// last step, and the other takes it as done.
fn recover_pending_queue_publications(tmp_dir: &Path, queue_dir: &Path) -> Result<usize> {
    let entries = match fs::read_dir(tmp_dir) {
        Ok(entries) => entries,
        Err(_) => return Ok(0),
    };
    let mut recovered = 0;
    for entry in entries.filter_map(|entry| entry.ok()) {
        let temporary_eml = entry.path();
        if temporary_eml
            .extension()
            .and_then(|extension| extension.to_str())
            != Some("eml")
        {
            continue;
        }
        let Some(filename) = temporary_eml.file_name() else {
            continue;
        };
        let queue_eml = queue_dir.join(filename);
        let queue_json = rmail_common::outbound::control_path_for_eml(&queue_eml);
        let temporary_json = rmail_common::outbound::control_path_for_eml(&temporary_eml);
        if !queue_eml.exists() && queue_json.exists() && !temporary_json.exists() {
            match fs::rename(&temporary_eml, &queue_eml) {
                Ok(()) => recovered += 1,
                // Not interrupted: its producer was at work and finished.
                Err(_) if queue_eml.exists() => {}
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!(
                            "completing interrupted queue publication {:?} to {:?}",
                            temporary_eml, queue_eml
                        )
                    });
                }
            }
        }
    }
    Ok(recovered)
}

/// Complete a sidecar-first transition when the destination contains only its
/// `.eml.json` sidecar and exactly one other spool contains the message file.
///
/// This covers terminal moves (`inflight` -> `sent`/`failed`), administrative
/// queuectl moves, and failed -> dead-letter cleanup. The inflight destination
/// itself is intentionally left to its dedicated claim recovery below.
///
/// A sidecar whose message is in no spool at all is what an interrupted
/// deletion leaves behind; it is removed.
fn recover_sidecar_only_destinations(
    destinations: &[PathBuf],
    all_spools: &[PathBuf],
) -> Result<usize> {
    let mut recovered = 0;
    for destination_dir in destinations {
        let entries = match fs::read_dir(destination_dir) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        for entry in entries.filter_map(|entry| entry.ok()) {
            let sidecar = entry.path();
            let Some(name) = sidecar.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let Some(eml_name) = name.strip_suffix(".eml.json") else {
                continue;
            };
            let eml_name = format!("{eml_name}.eml");
            let destination_eml = destination_dir.join(&eml_name);
            if destination_eml.exists() {
                continue;
            }
            let sources = all_spools
                .iter()
                .filter(|source_dir| *source_dir != destination_dir)
                .map(|source_dir| source_dir.join(&eml_name))
                .filter(|source_eml| source_eml.exists())
                .collect::<Vec<_>>();
            // Looked at again: a producer may have moved the message here
            // from `tmp` since the first check.
            if sources.is_empty() && !destination_eml.exists() {
                fs::remove_file(&sidecar)
                    .with_context(|| format!("removing stray control sidecar {sidecar:?}"))?;
                continue;
            }
            if sources.len() != 1 {
                continue;
            }
            let source_eml = &sources[0];
            // A second sidecar would be an ambiguous, externally-corrupted
            // state. Leave it untouched for operator inspection rather than
            // picking one record and overwriting the other.
            if find_json_for_eml(source_eml).is_some() {
                continue;
            }
            match move_pair(source_eml, None, &destination_eml, true) {
                Ok(_) => recovered += 1,
                // Its producer finished publishing it first.
                Err(_) if destination_eml.exists() && !source_eml.exists() => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(recovered)
}

/// Recover interrupted queue publications and messages left in `inflight` by a
/// terminated worker.
///
/// This is intended to run once during worker startup, before claims begin. It
/// recognizes which destination already has a control sidecar, then completes
/// that specific transition rather than guessing that every inflight message
/// should return to `queue`.
pub fn recover_abandoned_inflight(maildrop_dir: &Path) -> Result<usize> {
    let queue_dir = maildrop_dir.join("queue");
    let inflight_dir = maildrop_dir.join("inflight");
    let tmp_dir = maildrop_dir.join("tmp");
    let outbound_root = maildrop_dir
        .parent()
        .unwrap_or_else(|| Path::new("./outbound"));
    let sent_dir = outbound_root.join("sent");
    let failed_dir = outbound_root.join("failed");
    let dead_dir = outbound_root.join("dead");
    fs::create_dir_all(&queue_dir)?;
    fs::create_dir_all(&inflight_dir)?;
    let _lock = lock_spool(maildrop_dir)?;
    let mut recovered = recover_pending_queue_publications(&tmp_dir, &queue_dir)?;
    let all_spools = vec![
        tmp_dir.clone(),
        queue_dir.clone(),
        inflight_dir.clone(),
        sent_dir.clone(),
        failed_dir.clone(),
        dead_dir.clone(),
    ];
    recovered += recover_sidecar_only_destinations(
        &[
            queue_dir.clone(),
            sent_dir.clone(),
            failed_dir.clone(),
            dead_dir,
        ],
        &all_spools,
    )?;

    // Repair an interrupted queue -> inflight claim (sidecar moved first).
    for entry in fs::read_dir(&inflight_dir)?.filter_map(|entry| entry.ok()) {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if !name.ends_with(".eml.json") {
            continue;
        }
        let eml_name = name.strip_suffix(".json").unwrap();
        let queue_eml = queue_dir.join(eml_name);
        let queue_json = queue_dir.join(name);
        let inflight_eml = inflight_dir.join(eml_name);
        if queue_eml.exists() && !queue_json.exists() && !inflight_eml.exists() {
            fs::rename(&path, &queue_json)?;
        }
    }

    for entry in fs::read_dir(&inflight_dir)?.filter_map(|entry| entry.ok()) {
        let eml_src = entry.path();
        if eml_src.extension().and_then(|ext| ext.to_str()) != Some("eml") {
            continue;
        }
        let filename = eml_src.file_name().unwrap();
        let queue_eml = queue_dir.join(filename);
        if queue_eml.exists() {
            continue;
        }
        let json_src = find_json_for_eml(&eml_src);
        let sent_eml = sent_dir.join(filename);
        let failed_eml = failed_dir.join(filename);
        if sent_eml.exists() || failed_eml.exists() {
            anyhow::bail!(
                "inconsistent spool state for {:?}: message exists in inflight and a terminal spool",
                eml_src
            );
        }

        // The following state means the source sidecar was already moved, but
        // the message rename did not happen. Finish that intended transition.
        let destinations = [&sent_eml, &failed_eml, &queue_eml];
        let mut completed = false;
        if json_src.is_none() {
            for destination in destinations {
                let destination_json = rmail_common::outbound::control_path_for_eml(destination);
                if destination_json.exists() && !destination.exists() {
                    move_pair(&eml_src, None, destination, true)?;
                    recovered += 1;
                    completed = true;
                    break;
                }
            }
        }
        if completed {
            continue;
        }

        // No destination sidecar exists, so this is a normal abandoned delivery.
        // Preserve an inflight control record if present, otherwise create one.
        move_pair(&eml_src, json_src.as_deref(), &queue_eml, false)?;
        recovered += 1;
    }
    Ok(recovered)
}

/// Claim an eligible message respecting per-destination concurrency limits.
/// Returns the inflight eml/json paths if a claim succeeded.
pub fn claim_one_with_limit(
    maildrop_dir: &Path,
    per_destination_limit: usize,
) -> Result<Option<(PathBuf, PathBuf)>> {
    let _queue_dir = maildrop_dir.join("queue");
    let inflight_dir = maildrop_dir.join("inflight");
    fs::create_dir_all(&inflight_dir)
        .with_context(|| format!("creating inflight dir {:?}", inflight_dir))?;

    let mut entries = list_queue_entries(maildrop_dir)?;
    // filter by next_try
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    entries.retain(|e| {
        if let Some(nt) = e.control.next_try {
            nt <= now
        } else {
            true
        }
    });

    // sort by priority desc, created_at asc
    entries.sort_by(|a, b| {
        b.control
            .priority
            .cmp(&a.control.priority)
            .then_with(|| a.created_at.cmp(&b.created_at))
    });

    let mut inflight_counts = count_inflight_by_domain(maildrop_dir)?;

    for ent in entries {
        let domain = ent.domain.clone().unwrap_or_else(|| "".to_string());
        let cur = *inflight_counts.get(&domain).unwrap_or(&0);
        if cur >= per_destination_limit {
            continue;
        }

        let eml_src = ent.eml_path.clone();
        let eml_dst = inflight_dir.join(eml_src.file_name().unwrap());

        let _lock = lock_spool(maildrop_dir)?;
        if !eml_src.exists() {
            continue; // deleted since it was listed
        }
        // determine json src (if any) and destination name
        let json_src_opt = find_json_for_eml(&eml_src);
        let inflight_json_dst = match move_pair(&eml_src, json_src_opt.as_deref(), &eml_dst, false)
        {
            Ok(path) => path,
            Err(_) => continue, // contention or an incomplete competing claim
        };

        // increment inflight count for domain
        *inflight_counts.entry(domain).or_insert(0) += 1;

        return Ok(Some((eml_dst, inflight_json_dst)));
    }

    Ok(None)
}

/// Start a queue run for each ETRN node (RFC 1985): queued messages for
/// it that wait for a retry become due now. Attempts are left alone, so a
/// run never extends a message's life. Returns the messages made due.
///
/// Called by the outbound worker between claims, so a message is never
/// claimed while its sidecar is rewritten here.
pub fn start_queue_runs(maildrop_dir: &Path, nodes: &[rmail_common::etrn::Node]) -> Result<usize> {
    if nodes.is_empty() {
        return Ok(0);
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let mut started = 0;
    for entry in list_queue_entries(maildrop_dir)? {
        let Some(domain) = entry.domain.as_deref() else {
            continue;
        };
        if entry.control.next_try.is_some_and(|next| next > now)
            && nodes.iter().any(|node| node.matches(domain))
            && make_due(maildrop_dir, &entry.eml_path, now)?
        {
            started += 1;
        }
    }
    Ok(started)
}

/// Let a queued message that waits for a retry go now. Its record is read
/// under the lock: an administrator may have changed or deleted the message
/// since it was listed.
fn make_due(maildrop_dir: &Path, eml: &Path, now: i64) -> Result<bool> {
    let _lock = lock_spool(maildrop_dir)?;
    if !eml.exists() {
        return Ok(false);
    }
    let Some(json) = find_json_for_eml(eml) else {
        return Ok(false);
    };
    let Ok(mut control) = serde_json::from_slice::<QueueControl>(&fs::read(&json)?) else {
        return Ok(false); // left for the claim to deal with
    };
    if control.next_try.is_none_or(|next| next <= now) {
        return Ok(false);
    }
    control.next_try = None;
    write_control_atomic(&json, &control)?;
    Ok(true)
}

pub fn collect_metrics(maildrop_dir: &Path) -> Result<QueueMetrics> {
    let queue_dir = maildrop_dir.join("queue");
    let inflight_dir = maildrop_dir.join("inflight");
    let outbound_root = maildrop_dir
        .parent()
        .unwrap_or_else(|| Path::new("./outbound"))
        .to_path_buf();
    let sent_dir = outbound_root.join("sent");
    let failed_dir = outbound_root.join("failed");
    let dead_dir = outbound_root.join("dead");

    let queued = fs::read_dir(&queue_dir)
        .map(|r| {
            r.filter_map(|e| e.ok())
                .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("eml"))
                .count()
        })
        .unwrap_or(0);
    let inflight = fs::read_dir(&inflight_dir)
        .map(|r| {
            r.filter_map(|e| e.ok())
                .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("eml"))
                .count()
        })
        .unwrap_or(0);
    let sent = fs::read_dir(&sent_dir)
        .map(|r| {
            r.filter_map(|e| e.ok())
                .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("eml"))
                .count()
        })
        .unwrap_or(0);
    let failed = fs::read_dir(&failed_dir)
        .map(|r| {
            r.filter_map(|e| e.ok())
                .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("eml"))
                .count()
        })
        .unwrap_or(0);
    let dead = fs::read_dir(&dead_dir)
        .map(|r| {
            r.filter_map(|e| e.ok())
                .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("eml"))
                .count()
        })
        .unwrap_or(0);

    let per_dest = count_inflight_by_domain(maildrop_dir)?;

    Ok(QueueMetrics {
        queued,
        inflight,
        sent,
        failed,
        dead,
        per_destination_inflight: per_dest,
    })
}

/// Seconds since the last delivery attempt of a message in `sent` or
/// `failed`. The control sidecar is written with every attempt, so its
/// modification time tells; the message file keeps the time it was queued
/// and is only used when there is no sidecar.
fn seconds_since_last_attempt(eml: &Path) -> Option<i64> {
    find_json_for_eml(eml)
        .and_then(|sidecar| file_age(&sidecar))
        .or_else(|| file_age(eml))
}

fn file_age(path: &Path) -> Option<i64> {
    let modified = fs::metadata(path).and_then(|file| file.modified()).ok()?;
    // A time in the future counts as just now.
    Some(
        SystemTime::now()
            .duration_since(modified)
            .map_or(0, |age| age.as_secs() as i64),
    )
}

/// Delete delivered messages from the `sent` spool once they were delivered
/// `older_than_secs` ago. Returns the number of messages deleted.
pub fn remove_old_sent(maildrop_dir: &Path, older_than_secs: i64) -> Result<usize> {
    /// A sidecar without a message may be a move into `sent` in progress.
    const ORPHAN_SECS: i64 = 3600;
    let sent_dir = maildrop_dir
        .parent()
        .unwrap_or_else(|| Path::new("./outbound"))
        .join("sent");
    let entries = match fs::read_dir(&sent_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error).with_context(|| format!("reading {sent_dir:?}")),
    };
    let expired = |eml: &Path| {
        eml.is_file() && seconds_since_last_attempt(eml).is_some_and(|age| age >= older_than_secs)
    };
    let orphaned = |sidecar: &Path| {
        !sidecar.with_extension("").exists()
            && file_age(sidecar).is_some_and(|age| age >= older_than_secs.max(ORPHAN_SECS))
    };
    let mut removed = 0;
    for path in entries.filter_map(|entry| entry.ok().map(|entry| entry.path())) {
        let name = path.file_name().and_then(|name| name.to_str());
        if name.is_some_and(|name| name.ends_with(".eml")) {
            if !expired(&path) {
                continue;
            }
            let _lock = lock_spool(maildrop_dir)?;
            if !expired(&path) {
                continue; // deleted or sent again since it was looked at
            }
            // The message goes first: a sidecar left behind by a crash is
            // recognized below, a message without one would look unsent.
            fs::remove_file(&path).with_context(|| format!("deleting {path:?}"))?;
            removed += 1;
            if let Some(sidecar) = find_json_for_eml(&path) {
                let _ = fs::remove_file(sidecar);
            }
        } else if name.is_some_and(|name| name.ends_with(".eml.json")) && orphaned(&path) {
            let _lock = lock_spool(maildrop_dir)?;
            if orphaned(&path) {
                let _ = fs::remove_file(&path);
            }
        }
    }
    Ok(removed)
}

/// Move messages that failed longer than `older_than_secs` ago to the
/// dead-letter directory. Returns number moved.
///
/// Counted from the failure, not from when the message was queued: by the
/// time it is given up on it may be older than this already, and would leave
/// the failed list before anyone could look at it.
pub fn dead_letter_cleanup(maildrop_dir: &Path, older_than_secs: i64) -> Result<usize> {
    let outbound_root = maildrop_dir
        .parent()
        .unwrap_or_else(|| Path::new("./outbound"))
        .to_path_buf();
    let failed_dir = outbound_root.join("failed");
    let dead_dir = outbound_root.join("dead");
    fs::create_dir_all(&dead_dir)?;

    let mut moved = 0usize;
    let rd = match fs::read_dir(&failed_dir) {
        Ok(r) => r,
        Err(_) => return Ok(moved),
    };
    for e in rd.filter_map(|r| r.ok()) {
        let p = e.path();
        if !p.is_file() {
            continue;
        }
        if p.extension().and_then(|s| s.to_str()) != Some("eml") {
            continue;
        }

        let Some(age) = seconds_since_last_attempt(&p) else {
            continue;
        };
        if age >= older_than_secs {
            let dst_eml = dead_dir.join(p.file_name().unwrap());
            let _lock = lock_spool(maildrop_dir)?;
            if !p.exists() {
                continue; // deleted or queued again since it was listed
            }
            if let Err(e) = move_message_and_control(&p, &dst_eml) {
                rmail_common::structured_log!("warn", "outbound", "dead_letter_move_failed", { "message": p.file_name().map(|name| name.to_string_lossy().into_owned()), "error": e.to_string() });
                continue;
            }
            moved += 1;
        }
    }
    Ok(moved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn test_next_backoff_seconds() {
        assert_eq!(next_backoff_seconds(0, 7200), 60);
        assert_eq!(next_backoff_seconds(1, 7200), 60);
        assert_eq!(next_backoff_seconds(2, 7200), 120);
        assert_eq!(next_backoff_seconds(5, 7200), 960);
        // The interval is capped, so days of retries stay regular.
        assert_eq!(next_backoff_seconds(9, 7200), 7200);
        assert_eq!(next_backoff_seconds(u32::MAX, 7200), 7200);
    }

    #[test]
    fn test_claim_with_limit() -> Result<()> {
        let td = tempdir()?;
        let outbound = td.path().join("outbound");
        let maildrop = outbound.join("maildrop");
        let queue = maildrop.join("queue");
        fs::create_dir_all(&queue)?;
        fs::create_dir_all(maildrop.join("inflight"))?;

        // create 3 messages to same domain
        for i in 0..3 {
            let filename = format!("msg{}.eml", i);
            let eml_path = queue.join(&filename);
            let mut f = fs::File::create(&eml_path)?;
            writeln!(f, "X-RMail-Envelope-To: user@example.com\r\n\r\nBody {}", i)?;
            f.sync_all()?;
            let ctl = QueueControl::new(0);
            let json_path = rmail_common::outbound::control_path_for_eml(&eml_path);
            fs::write(&json_path, serde_json::to_string(&ctl)?)?;
        }

        // claim with limit 1 - first call should return Some, second should return None because inflight has one
        let claimed = claim_one_with_limit(&maildrop, 1)?;
        assert!(claimed.is_some());
        let (inflight_eml, inflight_json) = claimed.unwrap();
        assert_eq!(
            inflight_json,
            rmail_common::outbound::control_path_for_eml(&inflight_eml)
        );
        assert!(inflight_json.exists());
        let claimed2 = claim_one_with_limit(&maildrop, 1)?;
        assert!(claimed2.is_none());
        Ok(())
    }

    fn queue_message(queue: &Path, name: &str, recipient: &str, control: &QueueControl) {
        let eml_path = queue.join(name);
        fs::write(
            &eml_path,
            format!("X-RMail-Envelope-To: {recipient}\r\n\r\nBody\r\n"),
        )
        .unwrap();
        fs::write(
            rmail_common::outbound::control_path_for_eml(&eml_path),
            serde_json::to_string(control).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn higher_mt_priority_is_claimed_first() -> Result<()> {
        let td = tempdir()?;
        let maildrop = td.path().join("maildrop");
        let queue = maildrop.join("queue");
        fs::create_dir_all(&queue)?;
        // Older but non-urgent, normal, then the newest urgent message.
        for (name, priority, created_at) in [
            ("low.eml", -4, 100),
            ("normal.eml", 0, 200),
            ("urgent.eml", 4, 300),
        ] {
            let mut control = QueueControl::new(priority);
            control.created_at = created_at;
            queue_message(&queue, name, &format!("{name}@example.com"), &control);
        }
        let order = (0..3)
            .map(|_| {
                let (eml, _) = claim_one_with_limit(&maildrop, 10).unwrap().unwrap();
                eml.file_name().unwrap().to_string_lossy().into_owned()
            })
            .collect::<Vec<_>>();
        assert_eq!(order, ["urgent.eml", "normal.eml", "low.eml"]);
        Ok(())
    }

    #[test]
    fn etrn_queue_runs_make_waiting_messages_for_the_node_due() -> Result<()> {
        use rmail_common::etrn::Node;
        let td = tempdir()?;
        let maildrop = td.path().join("maildrop");
        let queue = maildrop.join("queue");
        fs::create_dir_all(&queue)?;
        let mut waiting = QueueControl::new(0);
        waiting.attempts = 2;
        waiting.next_try = Some(i64::MAX);
        queue_message(&queue, "a.eml", "user@example.com", &waiting);
        queue_message(&queue, "b.eml", "user@mx.example.com", &waiting);
        queue_message(&queue, "c.eml", "user@example.org", &waiting);

        assert_eq!(start_queue_runs(&maildrop, &[])?, 0);
        assert!(claim_one_with_limit(&maildrop, 10)?.is_none());
        assert_eq!(
            start_queue_runs(&maildrop, &[Node::Domain("example.com".into())])?,
            1
        );
        let (claimed, json) = claim_one_with_limit(&maildrop, 10)?.unwrap();
        assert_eq!(claimed.file_name().unwrap(), "a.eml");
        let control: QueueControl = serde_json::from_str(&fs::read_to_string(json)?)?;
        assert_eq!(control.attempts, 2, "a queue run keeps the attempt count");
        assert!(claim_one_with_limit(&maildrop, 10)?.is_none());

        assert_eq!(
            start_queue_runs(&maildrop, &[Node::Subdomains("example.com".into())])?,
            1
        );
        let (claimed, _) = claim_one_with_limit(&maildrop, 10)?.unwrap();
        assert_eq!(claimed.file_name().unwrap(), "b.eml");
        assert!(claim_one_with_limit(&maildrop, 10)?.is_none());
        Ok(())
    }

    #[test]
    fn a_queue_run_keeps_what_an_admin_just_changed() -> Result<()> {
        let td = tempdir()?;
        let maildrop = td.path().join("maildrop");
        let queue = maildrop.join("queue");
        fs::create_dir_all(&queue)?;
        let eml = queue.join("a.eml");
        let json = rmail_common::outbound::control_path_for_eml(&eml);
        fs::write(&eml, b"X-RMail-Envelope-To: a@example.com\r\n\r\nbody")?;
        // Since the run listed the message, an admin gave it a priority.
        let mut control = QueueControl::new(9);
        control.next_try = Some(2_000);
        fs::write(&json, serde_json::to_vec(&control)?)?;
        assert!(make_due(&maildrop, &eml, 1_000)?);
        let control: QueueControl = serde_json::from_slice(&fs::read(&json)?)?;
        assert_eq!((control.priority, control.next_try), (9, None));
        // It is due by now, or gone.
        assert!(!make_due(&maildrop, &eml, 1_000)?);
        fs::remove_file(&eml)?;
        assert!(!make_due(&maildrop, &eml, 1_000)?);
        Ok(())
    }

    #[test]
    fn a_worker_that_starts_during_a_publication_neither_loses_nor_doubles_it() -> Result<()> {
        use rmail_common::outbound::{control_path_for_eml, publish};
        let td = tempdir()?;
        let maildrop = td.path().join("maildrop");
        let (tmp, queue) = (maildrop.join("tmp"), maildrop.join("queue"));
        fs::create_dir_all(&tmp)?;
        fs::create_dir_all(&queue)?;
        let (written, queued) = (tmp.join("a.eml"), queue.join("a.eml"));
        fs::write(&written, b"X-RMail-Envelope-To: a@example.com\r\n\r\nbody")?;
        fs::write(
            control_path_for_eml(&written),
            serde_json::to_vec(&QueueControl::new(7))?,
        )?;
        // The worker starts between the producer's two steps, and claims it.
        let mut claimed = None;
        publish(&written, &queued, || {
            assert_eq!(recover_abandoned_inflight(&maildrop).unwrap(), 1);
            claimed = claim_one_with_limit(&maildrop, 5).unwrap();
        })?;
        let (_, json) = claimed.expect("the worker finished the publication");
        let control: QueueControl = serde_json::from_slice(&fs::read(json)?)?;
        assert_eq!(control.priority, 7);
        assert!(claim_one_with_limit(&maildrop, 5)?.is_none());
        assert!(!control_path_for_eml(&queued).exists());
        Ok(())
    }

    #[test]
    fn mail_and_bounces_can_be_queued_while_a_worker_starts() {
        use rmail_common::outbound::{QueueOptions, queue_bounce, queue_outbound};
        use std::sync::atomic::{AtomicBool, Ordering};
        let td = tempdir().unwrap();
        let maildrop = td.path().join("outbound/maildrop");
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    recover_abandoned_inflight(&maildrop).unwrap();
                }
            });
            let text = b"From: postmaster@example.test\r\n\r\nbody\r\n";
            let queued = (0..100).try_for_each(|_| {
                queue_outbound(td.path(), "a@far.test", text, Some("b@example.test"))?;
                queue_bounce(td.path(), "b@far.test", text, QueueOptions::default())?;
                anyhow::Ok(())
            });
            done.store(true, Ordering::Relaxed);
            worker.join().unwrap();
            queued.unwrap();
        });
        let entries = list_queue_entries(&maildrop).unwrap();
        assert_eq!(entries.len(), 200);
        assert!(entries.iter().all(|entry| entry.json_path.is_some()));
        assert_eq!(fs::read_dir(maildrop.join("tmp")).unwrap().count(), 0);
    }

    #[test]
    fn claim_limit_allows_parallel_destinations() -> Result<()> {
        let td = tempdir()?;
        let maildrop = td.path().join("outbound/maildrop");
        let queue = maildrop.join("queue");
        fs::create_dir_all(&queue)?;

        for (filename, recipient) in [
            ("first.eml", "one@alpha.example"),
            ("second.eml", "two@alpha.example"),
            ("third.eml", "three@beta.example"),
        ] {
            let eml = queue.join(filename);
            fs::write(
                &eml,
                format!("X-RMail-Envelope-To: {recipient}\r\n\r\nbody").as_bytes(),
            )?;
            fs::write(
                rmail_common::outbound::control_path_for_eml(&eml),
                serde_json::to_vec(&QueueControl::new(0))?,
            )?;
        }

        let first = claim_one_with_limit(&maildrop, 1)?.unwrap().0;
        let second = claim_one_with_limit(&maildrop, 1)?.unwrap().0;
        let first_domain = read_envelope_to(&first)?
            .unwrap()
            .split('@')
            .nth(1)
            .unwrap()
            .to_string();
        let second_domain = read_envelope_to(&second)?
            .unwrap()
            .split('@')
            .nth(1)
            .unwrap()
            .to_string();
        assert_ne!(first_domain, second_domain);
        Ok(())
    }

    #[test]
    fn delivered_messages_are_deleted_by_when_they_were_sent() -> Result<()> {
        let td = tempdir()?;
        let outbound = td.path().join("outbound");
        let sent = outbound.join("sent");
        let failed = outbound.join("failed");
        fs::create_dir_all(&sent)?;
        fs::create_dir_all(&failed)?;
        let day = std::time::Duration::from_secs(86_400);
        let put = |path: &Path, days: u32| -> Result<()> {
            fs::write(path, "x")?;
            fs::File::options()
                .write(true)
                .open(path)?
                .set_modified(SystemTime::now() - day * days)?;
            Ok(())
        };
        // Queued five days ago but only delivered today.
        put(&sent.join("late.eml"), 5)?;
        put(&sent.join("late.eml.json"), 0)?;
        put(&sent.join("old.eml"), 5)?;
        put(&sent.join("old.eml.json"), 4)?;
        put(&sent.join("bare.eml"), 4)?;
        put(&sent.join("orphan.eml.json"), 4)?;
        put(&sent.join("moving.eml.json"), 0)?;
        put(&sent.join("notes.txt"), 9)?;
        put(&failed.join("failed.eml"), 9)?;

        let maildrop = outbound.join("maildrop");
        assert_eq!(remove_old_sent(&maildrop, 3 * 86_400)?, 2);
        let mut left = fs::read_dir(&sent)?
            .map(|entry| Ok(entry?.file_name().into_string().unwrap()))
            .collect::<Result<Vec<_>>>()?;
        left.sort();
        assert_eq!(
            left,
            ["late.eml", "late.eml.json", "moving.eml.json", "notes.txt"]
        );
        assert!(failed.join("failed.eml").exists());

        // Zero days keeps nothing, but still not a move in progress.
        assert_eq!(remove_old_sent(&maildrop, 0)?, 1);
        assert!(!sent.join("late.eml.json").exists());
        assert!(sent.join("moving.eml.json").exists());
        Ok(())
    }

    #[test]
    fn sent_cleanup_waits_for_an_admin_action_and_looks_again() {
        let td = tempdir().unwrap();
        let maildrop = td.path().join("outbound/maildrop");
        let sent = td.path().join("outbound/sent");
        fs::create_dir_all(&sent).unwrap();
        let eml = sent.join("1.eml");
        let sidecar = rmail_common::outbound::control_path_for_eml(&eml);
        fs::write(&eml, "x").unwrap();
        fs::write(&sidecar, "{}").unwrap();
        let set_age = |days: u64| {
            fs::File::options()
                .write(true)
                .open(&sidecar)
                .unwrap()
                .set_modified(SystemTime::now() - std::time::Duration::from_secs(days * 86_400))
                .unwrap();
        };
        set_age(4);
        let lock = lock_spool(&maildrop).unwrap();
        let cleanup = {
            let maildrop = maildrop.clone();
            std::thread::spawn(move || remove_old_sent(&maildrop, 3 * 86_400).unwrap())
        };
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(eml.exists());
        // The message was sent again meanwhile and has a fresh record.
        set_age(0);
        drop(lock);
        assert_eq!(cleanup.join().unwrap(), 0);
        assert!(eml.exists());
    }

    #[test]
    fn test_dead_letter_cleanup_moves_old() -> Result<()> {
        let td = tempdir()?;
        let outbound = td.path().join("outbound");
        let failed = outbound.join("failed");
        fs::create_dir_all(&failed)?;

        let filename = "old.eml";
        let eml_path = failed.join(filename);
        let mut f = fs::File::create(&eml_path)?;
        writeln!(f, "X-RMail-Envelope-To: user@example.com\r\n\r\nOld body")?;
        f.sync_all()?;
        const DAY: i64 = 86_400;
        let mut ctl = QueueControl::new(0);
        ctl.created_at -= 45 * DAY;
        let json_path = rmail_common::outbound::control_path_for_eml(&eml_path);
        fs::write(&json_path, serde_json::to_string(&ctl)?)?;

        // Queued long ago but only given up on now: it has to stay visible.
        let maildrop = outbound.join("maildrop");
        assert_eq!(dead_letter_cleanup(&maildrop, 30 * DAY)?, 0);

        let failed_at = SystemTime::now() - std::time::Duration::from_secs(40 * DAY as u64);
        fs::File::options()
            .write(true)
            .open(&json_path)?
            .set_modified(failed_at)?;
        assert_eq!(dead_letter_cleanup(&maildrop, 30 * DAY)?, 1);
        let dead_dir = outbound.join("dead");
        assert!(dead_dir.join(filename).exists());
        assert!(rmail_common::outbound::control_path_for_eml(&dead_dir.join(filename)).exists());
        Ok(())
    }

    #[test]
    fn recovers_abandoned_inflight_message_and_control() -> Result<()> {
        let td = tempdir()?;
        let maildrop = td.path().join("maildrop");
        let inflight = maildrop.join("inflight");
        fs::create_dir_all(&inflight)?;
        let eml = inflight.join("abandoned.eml");
        fs::write(&eml, b"X-RMail-Envelope-To: user@example.com\n\nbody")?;
        let json = rmail_common::outbound::control_path_for_eml(&eml);
        let mut control = QueueControl::new(3);
        control.attempts = 2;
        fs::write(&json, serde_json::to_vec(&control)?)?;

        assert_eq!(recover_abandoned_inflight(&maildrop)?, 1);
        let queued = maildrop.join("queue/abandoned.eml");
        let recovered: QueueControl = serde_json::from_slice(&fs::read(
            rmail_common::outbound::control_path_for_eml(&queued),
        )?)?;
        assert!(queued.exists());
        assert_eq!(recovered.attempts, 2);
        assert_eq!(recover_abandoned_inflight(&maildrop)?, 0);
        Ok(())
    }

    #[test]
    fn repairs_claim_interrupted_after_sidecar_move() -> Result<()> {
        let td = tempdir()?;
        let maildrop = td.path().join("maildrop");
        let queue = maildrop.join("queue");
        let inflight = maildrop.join("inflight");
        fs::create_dir_all(&queue)?;
        fs::create_dir_all(&inflight)?;
        fs::write(queue.join("partial.eml"), b"body")?;
        let stranded = inflight.join("partial.eml.json");
        fs::write(&stranded, serde_json::to_vec(&QueueControl::new(0))?)?;

        assert_eq!(recover_abandoned_inflight(&maildrop)?, 0);
        assert!(!stranded.exists());
        assert!(queue.join("partial.eml.json").exists());
        Ok(())
    }

    #[test]
    fn recovers_retry_interrupted_after_sidecar_move_without_resetting_control() -> Result<()> {
        let td = tempdir()?;
        let maildrop = td.path().join("maildrop");
        let queue = maildrop.join("queue");
        let inflight = maildrop.join("inflight");
        fs::create_dir_all(&queue)?;
        fs::create_dir_all(&inflight)?;
        let inflight_eml = inflight.join("retry.eml");
        fs::write(
            &inflight_eml,
            b"X-RMail-Envelope-To: user@example.com\r\n\r\nbody",
        )?;
        let mut control = QueueControl::new(2);
        control.attempts = 4;
        control.next_try = Some(123_456);
        fs::write(
            rmail_common::outbound::control_path_for_eml(&queue.join("retry.eml")),
            serde_json::to_vec(&control)?,
        )?;

        assert_eq!(recover_abandoned_inflight(&maildrop)?, 1);
        assert!(!inflight_eml.exists());
        let recovered: QueueControl = serde_json::from_slice(&fs::read(
            rmail_common::outbound::control_path_for_eml(&queue.join("retry.eml")),
        )?)?;
        assert_eq!(recovered.attempts, 4);
        assert_eq!(recovered.next_try, Some(123_456));
        Ok(())
    }

    #[test]
    fn recovers_success_transition_by_finishing_sent_move() -> Result<()> {
        let td = tempdir()?;
        let outbound = td.path().join("outbound");
        let maildrop = outbound.join("maildrop");
        let inflight = maildrop.join("inflight");
        let sent = outbound.join("sent");
        fs::create_dir_all(&inflight)?;
        fs::create_dir_all(&sent)?;
        let inflight_eml = inflight.join("accepted.eml");
        fs::write(
            &inflight_eml,
            b"X-RMail-Envelope-To: user@example.com\r\n\r\nbody",
        )?;
        let mut control = QueueControl::new(0);
        control.attempts = 1;
        fs::write(
            rmail_common::outbound::control_path_for_eml(&sent.join("accepted.eml")),
            serde_json::to_vec(&control)?,
        )?;

        assert_eq!(recover_abandoned_inflight(&maildrop)?, 1);
        assert!(!inflight_eml.exists());
        let sent_eml = sent.join("accepted.eml");
        assert!(sent_eml.exists());
        let recovered: QueueControl = serde_json::from_slice(&fs::read(
            rmail_common::outbound::control_path_for_eml(&sent_eml),
        )?)?;
        assert_eq!(recovered.attempts, 1);
        assert!(!maildrop.join("queue/accepted.eml").exists());
        Ok(())
    }

    #[test]
    fn recovers_queue_publication_after_sidecar_commit() -> Result<()> {
        let td = tempdir()?;
        let maildrop = td.path().join("maildrop");
        let tmp = maildrop.join("tmp");
        let queue = maildrop.join("queue");
        fs::create_dir_all(&tmp)?;
        fs::create_dir_all(&queue)?;
        let temporary_eml = tmp.join("published.eml");
        fs::write(
            &temporary_eml,
            b"X-RMail-Envelope-To: user@example.com\r\n\r\nbody",
        )?;
        let control = QueueControl::new(0);
        fs::write(
            rmail_common::outbound::control_path_for_eml(&queue.join("published.eml")),
            serde_json::to_vec(&control)?,
        )?;

        assert_eq!(recover_abandoned_inflight(&maildrop)?, 1);
        assert!(!temporary_eml.exists());
        assert!(queue.join("published.eml").exists());
        Ok(())
    }

    #[test]
    fn recovers_dead_letter_transition_after_sidecar_move() -> Result<()> {
        let td = tempdir()?;
        let outbound = td.path().join("outbound");
        let maildrop = outbound.join("maildrop");
        let failed = outbound.join("failed");
        let dead = outbound.join("dead");
        fs::create_dir_all(&failed)?;
        fs::create_dir_all(&dead)?;
        let failed_eml = failed.join("expired.eml");
        fs::write(
            &failed_eml,
            b"X-RMail-Envelope-To: user@example.com\r\n\r\nbody",
        )?;
        let mut control = QueueControl::new(0);
        control.attempts = 5;
        fs::write(
            rmail_common::outbound::control_path_for_eml(&dead.join("expired.eml")),
            serde_json::to_vec(&control)?,
        )?;

        assert_eq!(recover_abandoned_inflight(&maildrop)?, 1);
        assert!(!failed_eml.exists());
        assert!(dead.join("expired.eml").exists());
        Ok(())
    }
}
