//! The admin account's two-factor sign-in, and app passwords for scripts and
//! Prometheus.
//!
//! The console asks for a code after the password. HTTP Basic has no place
//! for one, so with two-factor sign-in on it takes only app passwords made
//! here, and those cannot change how the administrator signs in.

use axum::extract::Path as UrlPath;
use axum::routing::delete;

use super::*;

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/admin/two-factor", get(status))
        .route("/api/admin/two-factor/start", post(start))
        .route("/api/admin/two-factor/confirm", post(confirm))
        .route("/api/admin/two-factor/disable", post(disable))
        .route("/api/admin/two-factor/recovery-codes", post(recovery_codes))
        .route("/api/admin/app-passwords", post(create_app_password))
        .route("/api/admin/app-passwords/{id}", delete(revoke_app_password))
}

const ADMIN: &two_factor::Admin = &two_factor::Admin;

type Refusal = Box<Response>;

fn refuse(status: StatusCode, message: &str) -> Refusal {
    Box::new(error(status, message))
}

fn session_only(sign_in: SignIn) -> std::result::Result<(), Refusal> {
    match sign_in {
        SignIn::Session => Ok(()),
        SignIn::Basic => Err(refuse(
            StatusCode::FORBIDDEN,
            "sign in to the console to do this",
        )),
    }
}

/// The admin account, once `password` has been checked again. Wrong tries
/// are counted, so an open session cannot be used to guess it. With
/// two-factor sign-in on it takes a console session.
pub(super) async fn confirmed(
    state: &AdminState,
    sign_in: SignIn,
    password: &str,
) -> std::result::Result<Admin, Refusal> {
    let unavailable =
        |err: anyhow::Error| refuse(StatusCode::SERVICE_UNAVAILABLE, &why_unavailable(&err));
    let admin = admin_account(state)
        .await
        .map_err(unavailable)?
        .ok_or_else(|| refuse(StatusCode::CONFLICT, "admin credentials disappeared"))?;
    if admin.two_factor.is_some() {
        session_only(sign_in)?;
    }
    let db = require_db(state).map_err(|err| Box::new(err.into_response()))?;
    let (counted, check) = (db.clone(), two_factor::Check::Password);
    let locked = blocking(move || two_factor::reserve(Path::new(&counted), ADMIN, check))
        .await
        .map_err(unavailable)?;
    if let Some(seconds) = locked {
        return Err(Box::new(too_many_attempts(Duration::from_secs(
            seconds.unsigned_abs(),
        ))));
    }
    if !check_password(state, &admin, &admin.user, password).await {
        activity_log::confirmation_failed(state).await;
        return Err(refuse(
            StatusCode::FORBIDDEN,
            "current password is incorrect",
        ));
    }
    blocking(move || two_factor::record_success(Path::new(&db), ADMIN, check))
        .await
        .map_err(unavailable)?;
    Ok(admin)
}

/// Whether `code` passes; each passes once.
/// Fails when a database is busy: nobody knows then whether the code is
/// right.
pub(crate) async fn code_passes(state: &AdminState, code: String) -> Result<bool> {
    let Some(db) = state.db_path.clone() else {
        return Ok(false);
    };
    match blocking(move || two_factor::verify(Path::new(&db), ADMIN, &code)).await {
        Err(err) if !rmail_common::sqlite_pool::is_busy(&err) => Ok(false),
        passes => passes,
    }
}

async fn status(State(state): State<Shared>) -> Response {
    let db = match require_db(&state) {
        Ok(db) => db,
        Err(err) => return err.into_response(),
    };
    outcome(
        blocking(move || {
            let db = Path::new(&db);
            let status = two_factor::status(db, ADMIN)?;
            Ok(json!({
                "enabled": status.enabled,
                "since": status.since,
                "recovery_left": status.recovery_left,
                "app_passwords": two_factor::app_passwords(db, ADMIN)?,
            }))
        })
        .await,
        StatusCode::INTERNAL_SERVER_ERROR,
    )
}

#[derive(Deserialize)]
struct Confirmation {
    #[serde(default)]
    password: String,
    #[serde(default)]
    code: String,
}

async fn start(
    State(state): State<Shared>,
    Extension(sign_in): Extension<SignIn>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    begin(&state, sign_in, &headers, &body)
        .await
        .unwrap_or_else(|refusal| *refusal)
}

/// Begin turning it on: a new secret, as text and as a QR code.
async fn begin(
    state: &AdminState,
    sign_in: SignIn,
    headers: &HeaderMap,
    body: &Bytes,
) -> std::result::Result<Response, Refusal> {
    session_only(sign_in)?;
    let input: Confirmation = parse(body).map_err(|err| Box::new(err.into_response()))?;
    let admin = confirmed(state, sign_in, &input.password).await?;
    if admin.two_factor.is_some() {
        return Err(refuse(
            StatusCode::CONFLICT,
            "two-factor sign-in is already on",
        ));
    }
    let db = require_db(state).map_err(|err| Box::new(err.into_response()))?;
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .and_then(|host| host.split(':').next())
        .filter(|host| {
            (1..=100).contains(&host.len())
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        })
        .unwrap_or("server")
        .to_string();
    let made = blocking(move || {
        let secret = two_factor::begin(Path::new(&db), ADMIN)?;
        let issuer = format!("rMail admin {host}");
        let uri = two_factor::provisioning_uri(&admin.user, &secret, &issuer);
        let svg = qrcode::QrCode::new(uri.as_bytes())?
            .render::<qrcode::render::svg::Color<'_>>()
            .min_dimensions(200, 200)
            .quiet_zone(true)
            .build();
        Ok(json!({ "secret": secret, "uri": uri, "qr_svg": svg }))
    });
    Ok(outcome(made.await, StatusCode::INTERNAL_SERVER_ERROR))
}

/// The answer to a change of how the administrator signs in, with a cookie
/// that keeps this session going; the others end.
async fn renewed(state: &AdminState, body: Value) -> Response {
    match admin_account(state).await {
        Ok(Some(admin)) => with_cookie(Json(body), session_cookie(state, &admin)),
        _ => Json(body).into_response(),
    }
}

/// Turn it on with a code from the app; the recovery codes, once.
async fn confirm(
    State(state): State<Shared>,
    Extension(sign_in): Extension<SignIn>,
    body: Bytes,
) -> Response {
    if let Err(refusal) = session_only(sign_in) {
        return *refusal;
    }
    let (db, input) = match (require_db(&state), parse::<Confirmation>(&body)) {
        (Ok(db), Ok(input)) => (db, input),
        (Err(err), _) | (_, Err(err)) => return err.into_response(),
    };
    let confirmed = blocking(move || {
        let db = Path::new(&db);
        activity::change(db, entries::administrator_two_factor(true), || {
            let codes = two_factor::confirm(db, ADMIN, &input.code)?;
            if codes.is_none() {
                // A code that was mistyped; it is still off.
                activity::note_unchanged();
            }
            Ok(codes)
        })
    });
    match confirmed.await {
        Ok(Some(codes)) => {
            web_log!("info", "admin_two_factor_on", {});
            renewed(&state, json!({ "recovery_codes": codes })).await
        }
        Ok(None) => error(
            StatusCode::BAD_REQUEST,
            "that code is not right; check the time on your phone and try the newest one",
        ),
        Err(err) => error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

/// The password and a code, for what takes both.
async fn password_and_code(
    state: &AdminState,
    sign_in: SignIn,
    body: &Bytes,
) -> std::result::Result<String, Refusal> {
    session_only(sign_in)?;
    let input: Confirmation = parse(body).map_err(|err| Box::new(err.into_response()))?;
    confirmed(state, sign_in, &input.password).await?;
    let passes = code_passes(state, input.code).await;
    if !passes.map_err(|err| Box::new(unavailable(&err)))? {
        return Err(refuse(StatusCode::BAD_REQUEST, "that code is not right"));
    }
    require_db(state).map_err(|err| Box::new(err.into_response()))
}

async fn disable(
    State(state): State<Shared>,
    Extension(sign_in): Extension<SignIn>,
    body: Bytes,
) -> Response {
    let db = match password_and_code(&state, sign_in, &body).await {
        Ok(db) => db,
        Err(refusal) => return *refusal,
    };
    let disabled = blocking(move || {
        let db = Path::new(&db);
        activity::change(db, entries::administrator_two_factor(false), || {
            two_factor::disable(db, ADMIN)
        })
    });
    match disabled.await {
        Ok(_) => {
            web_log!("warn", "admin_two_factor_off", {});
            renewed(&state, json!({ "enabled": false })).await
        }
        Err(err) => error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

/// New recovery codes (the old ones stop working).
async fn recovery_codes(
    State(state): State<Shared>,
    Extension(sign_in): Extension<SignIn>,
    body: Bytes,
) -> Response {
    let db = match password_and_code(&state, sign_in, &body).await {
        Ok(db) => db,
        Err(refusal) => return *refusal,
    };
    outcome(
        blocking(move || {
            let db = Path::new(&db);
            activity::change(db, entries::administrator_recovery_codes(), || {
                two_factor::regenerate_recovery_codes(db, ADMIN)
            })
        })
        .await
        .map(|codes| json!({ "recovery_codes": codes })),
        StatusCode::INTERNAL_SERVER_ERROR,
    )
}

#[derive(Deserialize)]
struct NewAppPassword {
    name: String,
    password: String,
}

/// An app password for HTTP Basic, shown once.
async fn create_app_password(
    State(state): State<Shared>,
    Extension(sign_in): Extension<SignIn>,
    body: Bytes,
) -> Response {
    if let Err(refusal) = session_only(sign_in) {
        return *refusal;
    }
    let (db, input) = match (require_db(&state), parse::<NewAppPassword>(&body)) {
        (Ok(db), Ok(input)) => (db, input),
        (Err(err), _) | (_, Err(err)) => return err.into_response(),
    };
    if let Err(refusal) = confirmed(&state, sign_in, &input.password).await {
        return *refusal;
    }
    web_log!("info", "admin_app_password_created", { "name": input.name });
    outcome(
        blocking(move || {
            let db = Path::new(&db);
            let entry = entries::administrator_app_password(&input.name, true);
            activity::change(db, entry, || {
                two_factor::create_app_password(db, ADMIN, &input.name)
            })
        })
        .await
        .map(|(made, password)| json!({ "app_password": made, "password": password })),
        StatusCode::BAD_REQUEST,
    )
}

async fn revoke_app_password(
    State(state): State<Shared>,
    Extension(sign_in): Extension<SignIn>,
    UrlPath(id): UrlPath<i64>,
) -> Response {
    if let Err(refusal) = session_only(sign_in) {
        return *refusal;
    }
    let db = match require_db(&state) {
        Ok(db) => db,
        Err(err) => return err.into_response(),
    };
    let revoked = blocking(move || {
        let db = Path::new(&db);
        let known = two_factor::app_passwords(db, ADMIN)?;
        let Some(known) = known.into_iter().find(|known| known.id == id) else {
            return Ok(false);
        };
        let entry = entries::administrator_app_password(&known.name, false);
        activity::change(db, entry, || two_factor::revoke_app_password(db, ADMIN, id))
    });
    match revoked.await {
        Ok(true) => ok(),
        Ok(false) => error(StatusCode::NOT_FOUND, "no such app password"),
        Err(err) => error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}
