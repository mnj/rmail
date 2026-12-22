//! Which daemons are running, from their heartbeats
//! (`rmail_common::heartbeat`), for the console and `/readyz`.

use rmail_common::heartbeat;

use super::*;

/// The admin console's own service name. It is answering the request, so it
/// is running whatever its heartbeat file says.
const SELF: &str = "web";

/// What an admin expects of the services, from the settings.
#[derive(Clone, Default)]
pub(crate) struct Expectations {
    /// `global.expected_services`: the server is not healthy without them.
    pub required: Vec<String>,
    /// Turned on, but mail flows without them.
    pub optional: Vec<String>,
}

impl Expectations {
    pub fn from_config(config: &Config) -> Self {
        let required = config.global.expected_services.clone();
        let mut optional = Vec::new();
        if config.classifier.enabled && !required.iter().any(|name| name == "classifier") {
            optional.push("classifier".to_string());
        }
        Self { required, optional }
    }

    fn importance(&self, service: &str) -> Importance {
        let names = |list: &[String]| list.iter().any(|name| name == service);
        if service == SELF || names(&self.required) {
            Importance::Required
        } else if names(&self.optional) {
            Importance::Optional
        } else {
            Importance::Unused
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Importance {
    Required,
    Optional,
    /// Nothing asks for it, so it may well be stopped.
    Unused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ServiceStatus {
    Running,
    Stopped,
    /// It was started once, but has not reported since heartbeats exist:
    /// not restarted after an update, or not running.
    Unknown,
    NeverStarted,
}

#[derive(Debug, Serialize)]
struct Service {
    service: &'static str,
    status: ServiceStatus,
    importance: Importance,
    last_seen: Option<i64>,
    started_at: Option<i64>,
    pid: Option<i64>,
    host: Option<String>,
}

fn list(mail_root: &Path, db: Option<&str>, expectations: &Expectations) -> Result<Vec<Service>> {
    let mut starts = match db {
        Some(db) => rmail_common::settings::service_states(&rmail_common::settings::open(db)?)?
            .into_iter()
            .map(|start| (start.service.clone(), start))
            .collect::<HashMap<_, _>>(),
        None => HashMap::new(),
    };
    Ok(rmail_common::settings::SERVICES
        .iter()
        .copied()
        .filter_map(|service| {
            let start = starts.remove(service);
            let seen = heartbeat::status(mail_root, service);
            let status = match seen.state {
                _ if service == SELF => ServiceStatus::Running,
                heartbeat::State::Running => ServiceStatus::Running,
                heartbeat::State::Stopped => ServiceStatus::Stopped,
                heartbeat::State::Unknown if start.is_some() => ServiceStatus::Unknown,
                heartbeat::State::Unknown => ServiceStatus::NeverStarted,
            };
            let importance = expectations.importance(service);
            if status == ServiceStatus::NeverStarted && importance == Importance::Unused {
                return None;
            }
            Some(Service {
                service,
                status,
                importance,
                last_seen: seen.last_seen,
                started_at: start.as_ref().map(|start| start.started_at),
                pid: seen
                    .pid
                    .map(i64::from)
                    .or(start.as_ref().map(|start| start.pid)),
                host: start.and_then(|start| start.host),
            })
        })
        .collect())
}

pub(super) async fn services(State(state): State<Shared>) -> Response {
    let expectations = current_readiness(&state).await.services;
    let (root, db) = (state.mail_root.clone(), state.db_path.clone());
    outcome(
        blocking(move || list(&root, db.as_deref(), &expectations)).await,
        StatusCode::INTERNAL_SERVER_ERROR,
    )
}

/// The `/readyz` check: an error names the required services that ran here
/// and stopped. `None` when none of them has ever reported.
pub(crate) fn probe(mail_root: &Path, expectations: &Expectations) -> Option<Result<()>> {
    let states = expectations
        .required
        .iter()
        .filter(|service| service.as_str() != SELF)
        .map(|service| (service, heartbeat::status(mail_root, service).state))
        .collect::<Vec<_>>();
    let stopped = states
        .iter()
        .filter(|(_, state)| *state == heartbeat::State::Stopped)
        .map(|(service, _)| service.as_str())
        .collect::<Vec<_>>();
    if !stopped.is_empty() {
        return Some(Err(anyhow!("not running: {}", stopped.join(", "))));
    }
    states
        .iter()
        .any(|(_, state)| *state == heartbeat::State::Running)
        .then_some(Ok(()))
}
