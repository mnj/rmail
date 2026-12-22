//! Out of office (MS-ASCMD, Settings:Oof) over the account's vacation
//! response, which webmail and JMAP edit too.
//!
//! ActiveSync has a message for each of three audiences: colleagues, known
//! outsiders (contacts) and everyone else. rMail has one message, for
//! everyone or only for contacts, so a device is shown that message for
//! each audience it goes to. A choice rMail cannot keep (colleagues only,
//! or outsiders only) is refused rather than answering people the user left
//! out. Of two different messages the one for outsiders is kept: it goes to
//! both, and the one for colleagues may say more than others should read.

use rmail_common::compose_html::{self, DataImages};
use rmail_common::db::{self, VacationResponse};

use super::commands::Account;
use super::pim::{email_time, parse_time};
use super::wbxml::Element;
use crate::api::mail_rules::MAX_REPLY_CHARS;

/// The statuses of a Settings property (MS-ASCMD 2.2.3.177.15).
const DONE: &str = "1";
const PROTOCOL_ERROR: &str = "2";
const INVALID: &str = "5";
const CONFLICTING: &str = "6";

/// How long a reply without an end is said to last: a device's schedule
/// needs both a start and an end.
const OPEN_END: i64 = 10 * 366 * 86_400;

const AUDIENCES: [&str; 3] = [
    "Settings:AppliesToInternal",
    "Settings:AppliesToExternalKnown",
    "Settings:AppliesToExternalUnknown",
];

/// Plain text as an HTML fragment with the same lines.
pub(super) fn html_of(text: &str) -> String {
    text.replace("\r\n", "\n")
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\n', "<br>\n")
}

/// The schedule a device is shown: both ends, when there is any.
fn schedule(response: &VacationResponse, now: i64) -> Option<(i64, i64)> {
    match (response.from_date, response.to_date) {
        (None, None) => None,
        (Some(from), Some(to)) => Some((from, to)),
        (Some(from), None) => Some((from, from.saturating_add(OPEN_END))),
        // Since some time ago; the same time all day, so that a device
        // finds its own version again.
        (None, Some(to)) => Some((to.min(now).div_euclid(86_400) * 86_400 - 86_400, to)),
    }
}

/// The reply as a device asks for it, `Text` or `HTML`.
fn message(response: &VacationResponse, html: bool) -> Option<String> {
    let text = response.text_body.as_deref().filter(|t| !t.is_empty());
    let own = response.html_body.as_deref().filter(|h| !h.is_empty());
    match (html, text, own) {
        (true, _, Some(own)) => Some(own.to_string()),
        (true, Some(text), None) => Some(html_of(text)),
        (false, Some(text), _) => Some(text.replace("\r\n", "\n").replace('\n', "\r\n")),
        (false, None, Some(own)) => Some(compose_html::to_text(own).replace('\n', "\r\n")),
        (_, None, None) => None,
    }
}

fn get(response: &VacationResponse, html: bool, now: i64) -> Element {
    let times = schedule(response, now);
    let mut out = Element::new("Settings:Get").with(Element::text(
        "Settings:OofState",
        match (response.enabled, times) {
            (false, _) => "0",
            (true, None) => "1",
            (true, Some(_)) => "2",
        },
    ));
    if let Some((from, to)) = times {
        out.push(Element::text("Settings:StartTime", email_time(from)));
        out.push(Element::text("Settings:EndTime", email_time(to)));
    }
    let message = message(response, html);
    for (index, audience) in AUDIENCES.into_iter().enumerate() {
        let answered = message.is_some() && !(index == 2 && response.contacts_only);
        let mut one = Element::new("Settings:OofMessage")
            .with(Element::new(audience))
            .with(Element::text(
                "Settings:Enabled",
                if answered { "1" } else { "0" },
            ));
        if let Some(message) = message.as_ref().filter(|_| answered) {
            one.push(Element::text("Settings:ReplyMessage", message.clone()));
            one.push(Element::text(
                "Settings:BodyType",
                if html { "HTML" } else { "Text" },
            ));
        }
        out.push(one);
    }
    out
}

/// What a device says to one audience.
#[derive(Debug, Clone, Default)]
struct Audience {
    enabled: bool,
    /// The message and whether it is HTML.
    message: Option<(String, bool)>,
}

/// The stored reply with a device's change, or the status to refuse with.
fn set(
    stored: &VacationResponse,
    request: &Element,
    now: i64,
) -> Result<VacationResponse, &'static str> {
    let mut response = stored.clone();
    let state = request.value("Settings:OofState");
    let time = |tag: &str| match request.value(tag) {
        Some(value) if !value.trim().is_empty() => parse_time(&value).map(Some).ok_or(INVALID),
        _ => Ok(None),
    };
    let times = match (time("Settings:StartTime")?, time("Settings:EndTime")?) {
        (None, None) => None,
        (Some(from), Some(to)) if from < to => Some((from, to)),
        (Some(_), Some(_)) => return Err(INVALID),
        _ => return Err(PROTOCOL_ERROR),
    };
    match state.as_deref() {
        None => {}
        Some("0") => response.enabled = false,
        Some("1") => {
            response.enabled = true;
            (response.from_date, response.to_date) = (None, None);
        }
        Some("2") => {
            let times = times.ok_or(PROTOCOL_ERROR)?;
            response.enabled = true;
            // An end or start the device was only shown stays open.
            if schedule(stored, now) != Some(times) {
                (response.from_date, response.to_date) = (Some(times.0), Some(times.1));
            }
        }
        Some(_) => return Err(INVALID),
    }
    let mut audiences: [Option<Audience>; 3] = Default::default();
    for one in request.children_named("Settings:OofMessage") {
        let mut named = (0..3).filter(|index| one.child(AUDIENCES[*index]).is_some());
        let (Some(index), None) = (named.next(), named.next()) else {
            return Err(PROTOCOL_ERROR);
        };
        if audiences[index].is_some() {
            return Err(CONFLICTING);
        }
        let message = one
            .value("Settings:ReplyMessage")
            .filter(|message| !message.trim().is_empty());
        if message
            .as_ref()
            .is_some_and(|message| message.chars().count() > MAX_REPLY_CHARS)
        {
            return Err(INVALID);
        }
        let html = one
            .value("Settings:BodyType")
            .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("HTML"));
        audiences[index] = Some(Audience {
            enabled: one.value("Settings:Enabled").as_deref() == Some("1"),
            message: message.map(|message| (message, html)),
        });
    }
    if audiences.iter().any(Option::is_some) {
        // An audience the device leaves out stays as it is.
        let on = |index: usize| {
            audiences[index]
                .as_ref()
                .map_or(index != 2 || !stored.contacts_only, |one| one.enabled)
        };
        match (on(0), on(1), on(2)) {
            (true, true, everyone) => response.contacts_only = !everyone,
            (false, false, false) => response.enabled = false,
            // Turning it all off needs no audience.
            _ if !response.enabled => {}
            _ => return Err(INVALID),
        }
        // The message for outsiders first.
        let chosen = [2, 1, 0]
            .into_iter()
            .filter_map(|index| audiences[index].as_ref())
            .filter(|one| one.enabled || !response.enabled)
            .find_map(|one| one.message.as_ref());
        if let Some((text, html)) = chosen {
            let known = message(stored, *html)
                .is_some_and(|known| known.replace("\r\n", "\n") == text.replace("\r\n", "\n"));
            if !known {
                if *html {
                    let clean = compose_html::clean(
                        text,
                        compose_html::Options {
                            remote_images: true,
                            data_images: DataImages::Drop,
                        },
                    )
                    .html;
                    response.text_body = Some(compose_html::to_text(&clean));
                    response.html_body = Some(clean);
                } else {
                    response.text_body = Some(text.replace("\r\n", "\n"));
                    response.html_body = None;
                }
            }
        }
    }
    let empty = |text: &Option<String>| text.as_deref().is_none_or(|text| text.trim().is_empty());
    if response.enabled && empty(&response.text_body) && empty(&response.html_body) {
        return Err(INVALID);
    }
    Ok(response)
}

/// Answer the Oof part of a Settings request.
pub(super) fn oof(account: &Account, request: &Element) -> anyhow::Result<Element> {
    let (path, address) = (&account.state.db_path, &account.user.address);
    let stored = db::get_vacation_response(path, address)?;
    let now = chrono::Utc::now().timestamp();
    let mut out = Element::new("Settings:Oof");
    let status = |code: &str| Element::text("Settings:Status", code);
    if let Some(change) = request.child("Settings:Set") {
        match set(&stored, change, now) {
            Err(code) => out.push(status(code)),
            Ok(response) => {
                if response != stored {
                    // Logged before saving, as JMAP does, so that a saved
                    // change is never missed by JMAP clients.
                    let conn = rmail_common::jmap::store::open(
                        account.root(),
                        &account.user.domain,
                        &account.user.localpart,
                    )?;
                    rmail_common::jmap::store::log_change(
                        &conn,
                        "VacationResponse",
                        "singleton",
                        false,
                        false,
                    )?;
                    db::set_vacation_response(path, address, &response)?;
                }
                out.push(status(DONE));
            }
        }
    } else if let Some(wanted) = request.child("Settings:Get") {
        let html = wanted
            .value("Settings:BodyType")
            .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("HTML"));
        out.push(status(DONE));
        out.push(get(&stored, html, now));
    } else {
        out.push(status(PROTOCOL_ERROR));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_798_000_000;

    fn message(audience: usize, enabled: bool, text: &str) -> Element {
        Element::new("Settings:OofMessage")
            .with(Element::new(AUDIENCES[audience]))
            .with(Element::text(
                "Settings:Enabled",
                if enabled { "1" } else { "0" },
            ))
            .with(Element::text("Settings:ReplyMessage", text))
            .with(Element::text("Settings:BodyType", "Text"))
    }

    fn change(state: &str, times: Option<(&str, &str)>, messages: Vec<Element>) -> Element {
        let mut out = Element::new("Settings:Set").with(Element::text("Settings:OofState", state));
        if let Some((from, to)) = times {
            out.push(Element::text("Settings:StartTime", from));
            out.push(Element::text("Settings:EndTime", to));
        }
        out.children.extend(messages);
        out
    }

    #[test]
    fn a_device_sets_the_reply_it_then_reads() {
        let stored = VacationResponse {
            subject: Some("Away".into()),
            ..Default::default()
        };
        let times = ("2026-12-24T08:00:00.000Z", "2027-01-02T08:00:00.000Z");
        let all = |texts: [&str; 3]| {
            texts
                .iter()
                .enumerate()
                .map(|(index, text)| message(index, true, text))
                .collect::<Vec<_>>()
        };
        let now = set(
            &stored,
            &change("2", Some(times), all(["Ask Bob", "Back soon", "Back soon"])),
            NOW,
        )
        .unwrap();
        assert!(now.enabled && !now.contacts_only);
        assert_eq!(now.text_body.as_deref(), Some("Back soon"), "not Ask Bob");
        assert_eq!(now.subject.as_deref(), Some("Away"));
        assert_eq!(
            (now.from_date, now.to_date),
            (parse_time(times.0), parse_time(times.1))
        );
        let shown = get(&now, false, NOW);
        assert_eq!(shown.value("Settings:OofState").as_deref(), Some("2"));
        assert_eq!(shown.value("Settings:StartTime").as_deref(), Some(times.0));
        assert_eq!(shown.children_named("Settings:OofMessage").count(), 3);

        // Only colleagues and contacts, without an end.
        let messages = vec![
            message(0, true, "Back soon"),
            message(1, true, "Back soon"),
            message(2, false, ""),
        ];
        let now = set(&now, &change("1", None, messages), NOW).unwrap();
        assert!(now.enabled && now.contacts_only);
        assert_eq!((now.from_date, now.to_date), (None, None));
        let shown = get(&now, false, NOW);
        assert_eq!(shown.value("Settings:OofState").as_deref(), Some("1"));
        let enabled: Vec<_> = shown
            .children_named("Settings:OofMessage")
            .map(|one| one.value("Settings:Enabled").unwrap())
            .collect();
        assert_eq!(enabled, ["1", "1", "0"]);

        // Off, with nothing else said, keeps the message for next time.
        let off = set(&now, &change("0", None, Vec::new()), NOW).unwrap();
        assert!(!off.enabled);
        assert_eq!(off.text_body, now.text_body);
    }

    #[test]
    fn what_the_device_was_only_shown_is_not_stored() {
        // Set in webmail: from a day on, with an HTML version from JMAP.
        for (from_date, to_date) in [(Some(NOW), None), (None, Some(NOW + 86_400))] {
            let stored = VacationResponse {
                enabled: true,
                from_date,
                to_date,
                text_body: Some("Hi\nthere".into()),
                html_body: Some("<p>Hi <b>there</b></p>".into()),
                ..Default::default()
            };
            for html in [false, true] {
                let mut back = get(&stored, html, NOW);
                back.name = "Set";
                assert_eq!(set(&stored, &back, NOW + 60).unwrap(), stored);
            }
        }
    }

    #[test]
    fn what_cannot_be_kept_is_refused() {
        let stored = VacationResponse::default();
        let refused = |request: Element| set(&stored, &request, NOW).unwrap_err();
        // Colleagues only, or outsiders only.
        assert_eq!(
            refused(change(
                "1",
                None,
                vec![
                    message(0, true, "Hi"),
                    message(1, false, ""),
                    message(2, false, "")
                ]
            )),
            INVALID
        );
        assert_eq!(
            refused(change(
                "1",
                None,
                vec![message(0, false, ""), message(1, true, "Hi")]
            )),
            INVALID
        );
        let hi = || vec![message(0, true, "Hi")];
        assert_eq!(refused(change("2", None, hi())), PROTOCOL_ERROR);
        assert_eq!(
            refused(change(
                "2",
                Some(("2026-12-24T08:00:00.000Z", "2026-12-24T08:00:00.000Z")),
                hi()
            )),
            INVALID
        );
        assert_eq!(refused(change("2", Some(("now", "then")), hi())), INVALID);
        assert_eq!(refused(change("7", None, hi())), INVALID);
        assert_eq!(refused(change("1", None, Vec::new())), INVALID, "no text");
        assert_eq!(
            refused(change("1", None, [hi(), hi()].concat())),
            CONFLICTING
        );
        assert_eq!(
            refused(change("1", None, vec![Element::new("Settings:OofMessage")])),
            PROTOCOL_ERROR
        );
        let long = "x".repeat(MAX_REPLY_CHARS + 1);
        assert_eq!(
            refused(change("1", None, vec![message(0, true, &long)])),
            INVALID
        );
        // HTML is cleaned before it is stored.
        let mut script = message(0, true, "<p>Hi<script>x()</script></p>");
        script.children.last_mut().unwrap().text = Some("HTML".into());
        let now = set(&stored, &change("1", None, vec![script]), NOW).unwrap();
        assert!(!now.html_body.unwrap().contains("script"));
        assert_eq!(now.text_body.unwrap().trim(), "Hi");
    }
}
