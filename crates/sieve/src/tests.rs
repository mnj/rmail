use super::*;

const MSG: &[u8] = b"From: Alice <alice@example.org>\r\nTo: Bob <bob@example.com>, carol@example.net\r\nSubject: Weekly REPORT\r\nX-Spam-Score: 7\r\nList-Id: <dev.example.org>\r\n\r\nPlease find the numbers inside.\r\n";

fn run(script: &str) -> Vec<Action> {
    run_with(script, MSG, "alice@example.org", "bob@example.com")
}

fn run_with(script: &str, raw: &[u8], from: &str, to: &str) -> Vec<Action> {
    let script = Script::parse(script).unwrap_or_else(|e| panic!("{e}\n{script}"));
    script.run(&Message::new(raw, from, to)).unwrap()
}

fn keep() -> Action {
    Action::Keep { flags: vec![] }
}

fn file(folder: &str) -> Action {
    Action::FileInto {
        folder: folder.into(),
        flags: vec![],
        special_use: None,
    }
}

fn err(script: &str) -> String {
    Script::parse(script).unwrap_err().to_string()
}

#[test]
fn empty_script_and_no_matching_rule_keep_implicitly() {
    assert_eq!(run(""), vec![keep()]);
    assert_eq!(run("if false { discard; }"), vec![keep()]);
}

#[test]
fn fileinto_cancels_implicit_keep_unless_copy() {
    let s = "require [\"fileinto\", \"copy\"];\n";
    assert_eq!(run(&format!("{s}fileinto \"Work\";")), vec![file("Work")]);
    assert_eq!(
        run(&format!("{s}fileinto :copy \"Work\";")),
        vec![file("Work"), keep()]
    );
    // Duplicate fileinto of one folder happens once.
    assert_eq!(
        run(&format!("{s}fileinto \"Work\"; fileinto \"Work\";")),
        vec![file("Work")]
    );
}

#[test]
fn explicit_keep_discard_and_stop() {
    assert_eq!(run("discard;"), vec![Action::Discard]);
    assert_eq!(run("keep; discard;"), vec![keep(), Action::Discard]);
    assert_eq!(
        run("require \"fileinto\"; fileinto \"A\"; stop; fileinto \"B\";"),
        vec![file("A")]
    );
}

#[test]
fn redirect_validates_and_cancels_keep() {
    assert_eq!(
        run("redirect \"me@elsewhere.test\";"),
        vec![Action::Redirect {
            address: "me@elsewhere.test".into()
        }]
    );
    assert!(err("redirect \"not an address\";").contains("plain email address"));
    assert_eq!(
        run("require \"copy\"; redirect :copy \"me@elsewhere.test\";"),
        vec![
            Action::Redirect {
                address: "me@elsewhere.test".into()
            },
            keep()
        ]
    );
}

#[test]
fn header_tests_with_match_types() {
    let t = |s: &str| run(&format!("if {s} {{ discard; }}")) == vec![Action::Discard];
    assert!(t("header :contains \"subject\" \"report\""));
    assert!(t("header :is \"Subject\" \"weekly report\""));
    assert!(!t(
        "header :is :comparator \"i;octet\" \"Subject\" \"weekly report\""
    ));
    assert!(t("header :matches \"subject\" \"weekly *\""));
    assert!(t("header :matches \"subject\" \"?eekly ??port\""));
    assert!(t(
        "header :contains [\"x-nope\", \"subject\"] [\"zzz\", \"EPOR\"]"
    ));
    assert!(!t("header :contains \"x-nope\" \"\""));
    assert!(t("exists [\"subject\", \"from\"]"));
    assert!(!t("exists [\"subject\", \"x-missing\"]"));
    assert!(t("not exists \"x-missing\""));
}

#[test]
fn address_tests_and_parts() {
    let t = |s: &str| run(&format!("if {s} {{ discard; }}")) == vec![Action::Discard];
    assert!(t("address :is \"from\" \"ALICE@example.org\""));
    assert!(t("address :is :localpart \"from\" \"alice\""));
    assert!(t("address :is :domain \"to\" \"example.net\""));
    assert!(t("address :domain :contains \"to\" \"example.com\""));
    assert!(!t("address :is :domain \"from\" \"example.com\""));
}

#[test]
fn envelope_and_size_and_body() {
    let t = |s: &str| {
        run(&format!(
            "require [\"envelope\", \"body\"]; if {s} {{ discard; }}"
        )) == vec![Action::Discard]
    };
    assert!(t("envelope :is \"to\" \"bob@example.com\""));
    assert!(t("envelope :domain :is \"from\" \"example.org\""));
    assert!(!t("envelope :is \"from\" \"bob@example.com\""));
    assert!(t("size :over 100"));
    assert!(t("size :under 10K"));
    assert!(!t("size :under 10"));
    assert!(t("body :contains \"numbers\""));
    assert!(!t("body :contains \"secret\""));
}

#[test]
fn null_sender_envelope_matches_empty_string() {
    let out = run_with(
        "require \"envelope\"; if envelope :is \"from\" \"\" { discard; }",
        MSG,
        "",
        "bob@example.com",
    );
    assert_eq!(out, vec![Action::Discard]);
}

#[test]
fn relational_count_and_value() {
    let t = |s: &str| {
        run(&format!(
            "require \"relational\"; require \"comparator-i;ascii-numeric\"; if {s} {{ discard; }}"
        )) == vec![Action::Discard]
    };
    assert!(t("header :count \"eq\" \"to\" \"1\""));
    assert!(t("header :count \"ge\" \"received\" \"0\""));
    assert!(t(
        "header :value \"gt\" :comparator \"i;ascii-numeric\" \"x-spam-score\" \"5\""
    ));
    assert!(!t(
        "header :value \"gt\" :comparator \"i;ascii-numeric\" \"x-spam-score\" \"10\""
    ));
    assert!(t("header :value \"lt\" \"subject\" \"zzz\""));
    assert!(err("if header :count \"eq\" \"to\" \"1\" { keep; }").contains("relational"));
}

#[test]
fn logic_and_elsif_else_chains() {
    let script = r#"
require "fileinto";
if allof (header :contains "subject" "report", address :domain :is "from" "example.org") {
    fileinto "Reports";
} elsif anyof (exists "x-missing", header :contains "list-id" "dev") {
    fileinto "Lists";
} else {
    fileinto "Other";
}"#;
    assert_eq!(run(script), vec![file("Reports")]);
    let lists = r#"require "fileinto";
if header :contains "subject" "nope" { fileinto "A"; }
elsif header :contains "list-id" "dev" { fileinto "Lists"; }
else { fileinto "Other"; }"#;
    assert_eq!(run(lists), vec![file("Lists")]);
    let other = lists.replace("\"dev\"", "\"nomatch\"");
    assert_eq!(run(&other), vec![file("Other")]);
}

#[test]
fn imap4flags_apply_to_later_actions() {
    let out = run(r#"require ["fileinto", "imap4flags"];
addflag "\\Flagged";
addflag ["$work", "\\flagged"];
fileinto "Work";
removeflag "$work";
keep;
fileinto :flags "\\Seen" "Read";"#);
    assert_eq!(
        out,
        vec![
            Action::FileInto {
                folder: "Work".into(),
                flags: vec!["\\Flagged".into(), "$work".into()],
                special_use: None,
            },
            Action::Keep {
                flags: vec!["\\Flagged".into()]
            },
            Action::FileInto {
                folder: "Read".into(),
                flags: vec!["\\Seen".into()],
                special_use: None,
            },
        ]
    );
    let set = run("require \"imap4flags\"; setflag \"\\\\Seen \\\\Answered\"; keep;");
    assert_eq!(
        set,
        vec![Action::Keep {
            flags: vec!["\\Seen".into(), "\\Answered".into()]
        }]
    );
}

#[test]
fn require_is_enforced() {
    assert!(err("fileinto \"A\";").contains("require"));
    assert!(err("require \"nonsense\";").contains("unsupported extension"));
    assert!(err("keep; require \"fileinto\";").contains("before other commands"));
    assert!(err("require \"vacation\"; if true { require \"fileinto\"; }").contains("top level"));
    assert!(err("vacation \"hi\";").contains("require"));
}

#[test]
fn syntax_errors_carry_line_numbers() {
    assert!(err("keep").contains("expected ;"));
    assert!(err("if true { keep; ").contains("expected }"));
    assert!(err("\n\nbogus;").contains("line 3"));
    assert!(err("if { keep; }").contains("exactly one test"));
    assert!(err("else { keep; }").contains("without a preceding"));
    assert!(err("if exists \"a\" keep;").contains("nested tests"));
    assert!(err("if header :is :contains \"a\" \"b\" { keep; }").contains("only one match type"));
    assert!(err("if size 5 { keep; }").contains(":over or :under"));
    assert!(err("if header :bogus \"a\" \"b\" { keep; }").contains("unknown tag"));
    assert!(err("if nosuchtest { keep; }").contains("unknown test"));
    assert!(err("keep :weird;").contains("unknown tag"));
}

#[test]
fn nesting_and_size_limits() {
    let deep = format!("{}keep;{}", "if true { ".repeat(40), " }".repeat(40));
    assert!(err(&deep).contains("too deeply"));
    let ok = format!("{}keep;{}", "if true { ".repeat(20), " }".repeat(20));
    assert!(Script::parse(&ok).is_ok());
    assert!(err(&"#".repeat((1 << 20) + 1)).contains("too large"));
}

#[test]
fn runtime_limits_fall_back_to_error() {
    let many = (0..5)
        .map(|i| format!("redirect \"a{i}@x.test\";"))
        .collect::<String>();
    let script = Script::parse(&many).unwrap();
    assert!(matches!(
        script.run(&Message::new(MSG, "a@b.test", "c@d.test")),
        Err(Error::Limit(_))
    ));
    let actions = (0..70)
        .map(|n| format!("fileinto \"{n}\";"))
        .collect::<String>();
    let actions = format!("require \"fileinto\"; {actions}");
    assert!(matches!(
        Script::parse(&actions)
            .unwrap()
            .run(&Message::new(MSG, "a@b.test", "c@d.test")),
        Err(Error::Limit(_))
    ));
}

fn vacation_action(script: &str) -> Vacation {
    let actions = run(script);
    actions
        .into_iter()
        .find_map(|a| match a {
            Action::Vacation(v) => Some(v),
            _ => None,
        })
        .expect("vacation action")
}

#[test]
fn vacation_parameters_and_defaults() {
    let v = vacation_action(
        "require \"vacation\"; vacation :days 3 :subject \"Away\" :from \"me@example.com\" :addresses [\"b@example.com\"] :handle \"h1\" \"Back soon\";",
    );
    assert_eq!(v.days, 3);
    assert_eq!(v.subject.as_deref(), Some("Away"));
    assert_eq!(v.from.as_deref(), Some("me@example.com"));
    assert_eq!(v.addresses, vec!["b@example.com"]);
    assert_eq!(v.dedupe_key(), "h1");
    let d = vacation_action("require \"vacation\"; vacation \"x\";");
    assert_eq!(d.days, 7);
    assert!(d.dedupe_key().contains('x'));
    assert_eq!(
        vacation_action("require \"vacation\"; vacation :days 0 \"x\";").days,
        1
    );
    assert_eq!(
        vacation_action("require \"vacation\"; vacation :days 9999 \"x\";").days,
        365
    );
    // The vacation action keeps the message implicitly.
    assert!(run("require \"vacation\"; vacation \"x\";").contains(&keep()));
}

fn vac() -> Vacation {
    vacation_action("require \"vacation\"; vacation \"away\";")
}

fn target(raw: &[u8], from: &str, to: &str) -> Option<String> {
    vac().reply_target(&Message::new(raw, from, to))
}

#[test]
fn vacation_replies_only_to_direct_personal_mail() {
    let personal = b"From: a@x.test\r\nTo: bob@example.com\r\nSubject: hi\r\n\r\nb";
    assert_eq!(
        target(personal, "a@x.test", "bob@example.com").as_deref(),
        Some("a@x.test")
    );
    // Not addressed to the user (e.g. Bcc or list): no reply.
    let bcc = b"From: a@x.test\r\nTo: other@example.com\r\n\r\nb";
    assert_eq!(target(bcc, "a@x.test", "bob@example.com"), None);
    // null and system senders
    assert_eq!(target(personal, "", "bob@example.com"), None);
    assert_eq!(
        target(personal, "mailer-daemon@x.test", "bob@example.com"),
        None
    );
    assert_eq!(
        target(personal, "dev-request@x.test", "bob@example.com"),
        None
    );
    assert_eq!(
        target(personal, "owner-dev@x.test", "bob@example.com"),
        None
    );
    // automatic and bulk mail
    for header in [
        "Auto-Submitted: auto-generated",
        "Precedence: bulk",
        "Precedence: list",
        "List-Id: <x.test>",
        "List-Unsubscribe: <mailto:u@x.test>",
        "X-Spam-Flag: YES",
    ] {
        let raw = format!("From: a@x.test\r\nTo: bob@example.com\r\n{header}\r\n\r\nb");
        assert_eq!(
            target(raw.as_bytes(), "a@x.test", "bob@example.com"),
            None,
            "{header}"
        );
    }
    let no = b"From: a@x.test\r\nTo: bob@example.com\r\nAuto-Submitted: no\r\n\r\nb";
    assert!(target(no, "a@x.test", "bob@example.com").is_some());
}

#[test]
fn vacation_uses_addresses_alias_list() {
    let v = vacation_action(
        "require \"vacation\"; vacation :addresses [\"Alias@Example.com\"] \"away\";",
    );
    let raw = b"From: a@x.test\r\nTo: alias@example.com\r\n\r\nb";
    assert!(
        v.reply_target(&Message::new(raw, "a@x.test", "bob@example.com"))
            .is_some()
    );
}

#[test]
fn vacation_reply_message_shape() {
    let v = vacation_action(
        "require \"vacation\"; vacation :subject \"Out\" \"I am away.\nBack Monday.\";",
    );
    let raw = b"From: a@x.test\r\nTo: bob@example.com\r\nSubject: hi\r\nMessage-ID: <orig@x.test>\r\n\r\nb";
    let reply = String::from_utf8(v.build_reply(
        &Message::new(raw, "a@x.test", "bob@example.com"),
        "bob@example.com",
        "a@x.test",
        "Mon, 5 Oct 2026 10:00:00 +0000",
        "<r1@example.com>",
    ))
    .unwrap();
    assert!(reply.starts_with("From: bob@example.com\r\nTo: a@x.test\r\nSubject: Out\r\n"));
    assert!(reply.contains("In-Reply-To: <orig@x.test>\r\n"));
    assert!(reply.contains("Auto-Submitted: auto-replied\r\n"));
    assert!(
        reply.ends_with("\r\n\r\nI am away.\r\nBack Monday.\r\n")
            || reply.ends_with("I am away.\\nBack Monday.\r\n"),
        "{reply:?}"
    );
    let default_subject = vacation_action("require \"vacation\"; vacation \"x\";");
    let r = String::from_utf8(default_subject.build_reply(
        &Message::new(raw, "a@x.test", "b@e.test"),
        "b@e.test",
        "a@x.test",
        "d",
        "<m>",
    ))
    .unwrap();
    assert!(r.contains("Subject: Auto: hi\r\n"));
    // Of repeated fields the reply names those that mail readers show.
    let twice = b"Subject: one\r\nMessage-ID: <1@x.test>\r\nSubject: two\r\nMessage-ID: <2@x.test>\r\n\r\nb";
    let r = String::from_utf8(default_subject.build_reply(
        &Message::new(twice, "a@x.test", "b@e.test"),
        "b@e.test",
        "a@x.test",
        "d",
        "<m>",
    ))
    .unwrap();
    assert!(r.contains("Subject: Auto: two\r\n"), "{r}");
    assert!(r.contains("In-Reply-To: <2@x.test>\r\n"), "{r}");
    // Header injection through :subject is neutralized.
    let evil = Vacation {
        subject: Some("x\r\nBcc: z@z.test".into()),
        ..vac()
    };
    let r = String::from_utf8(evil.build_reply(
        &Message::new(raw, "a@x.test", "b@e.test"),
        "b@e.test",
        "a@x.test",
        "d",
        "<m>",
    ))
    .unwrap();
    assert!(!r.contains("\r\nBcc:"));
}

#[test]
fn text_blocks_and_comments_work_in_scripts() {
    let v = vacation_action(
        "require \"vacation\"; # comment\n/* block */ vacation text:\nLine one\n.\n;",
    );
    assert_eq!(v.reason, "Line one\r\n");
}

/// Whether `test` holds for `raw`.
fn holds(require: &str, test: &str, raw: &[u8]) -> bool {
    let script = format!("require [{require}]; if {test} {{ discard; }}");
    run_with(&script, raw, "a@x.test", "bob@example.com") == vec![Action::Discard]
}

/// RFC 5228 section 2.7.2: encoded words are decoded before comparing.
#[test]
fn header_tests_decode_encoded_words() {
    let raw = b"From: =?UTF-8?B?SsO4cmdlbiBTw7hyZW5zZW4=?= <jorgen@example.org>\r\n\
Subject: =?iso-8859-1?Q?F=F8dselsdag_p=E5?=\r\n =?UTF-8?Q?_l=C3=B8rdag?=\r\n\r\nb";
    let t = |test: &str| holds("\"copy\"", test, raw);
    assert!(t("header :contains \"subject\" \"fødselsdag på lørdag\""));
    assert!(t("header :is \"subject\" \"Fødselsdag på lørdag\""));
    assert!(t("header :matches \"subject\" \"f?dselsdag*l?rdag\""));
    assert!(t("header :contains \"from\" \"Jørgen Sørensen\""));
    assert!(t("header :contains \"from\" \"jorgen@example.org\""));
    assert!(!t("header :contains \"subject\" \"iso-8859-1\""));
}

#[test]
fn address_tests_read_folded_lists_quotes_and_groups() {
    let raw = b"From: \"Doe, \\\"J\\\" <x@no.test>\" <jane@example.org>\r\n\
To: \"Smith, Bob\"\r\n <bob@example.com>,\r\n\tTeam: ann@example.net,\r\n Carl <carl@example.net>;,\r\n (a, b) dora@example.com\r\n\
Cc: undisclosed-recipients:;\r\n\r\nb";
    let t = |test: &str| holds("\"relational\", \"comparator-i;ascii-numeric\"", test, raw);
    assert!(t("address :is \"from\" \"jane@example.org\""));
    assert!(!t("address :contains \"from\" \"no.test\""));
    for one in [
        "bob@example.com",
        "ann@example.net",
        "carl@example.net",
        "dora@example.com",
    ] {
        assert!(t(&format!("address \"to\" \"{one}\"")), "{one}");
    }
    assert!(t("address :count \"eq\" \"to\" \"4\""));
    assert!(t("address :localpart :is \"to\" \"ann\""));
    assert!(t("address :count \"eq\" \"cc\" \"0\""));
}

const FLAGS: &str = "\"imap4flags\", \"relational\", \"comparator-i;ascii-numeric\"";

/// RFC 5232 section 4, on the internal variable.
#[test]
fn hasflag_tests_the_current_flags() {
    let t = |set: &str, test: &str| {
        run(&format!(
            "require [{FLAGS}]; {set} if hasflag {test} {{ discard; }}"
        )) == vec![Action::Discard]
    };
    let ab = "setflag \"A B\";";
    assert!(t(ab, ":is \"b A\""));
    assert!(t(ab, "[\"b\", \"A\"]"));
    assert!(t(ab, ":count \"ge\" :comparator \"i;ascii-numeric\" \"2\""));
    assert!(!t(
        ab,
        ":count \"ge\" :comparator \"i;ascii-numeric\" \"3\""
    ));
    let many =
        "setflag \"NonJunk Junk gnus-forward $Forwarded NotJunk JunkRecorded $Junk $NotJunk\";";
    for keys in [
        "\"Junk\"",
        "\"forward\"",
        "[\"label\", \"forward\"]",
        "[\"junk\", \"forward\"]",
        "\"junk forward\"",
        "\"forward junk\"",
    ] {
        assert!(t(many, &format!(":contains {keys}")), "{keys}");
    }
    assert!(!t(many, ":contains \"label\""));
    assert!(!t(many, ":contains [\"label1\", \"label2\"]"));
    assert!(!t("", "\"\\\\Seen\""));
    assert!(t("addflag \"\\\\Seen\";", "\"\\\\seen\""));
    assert!(!t(
        "addflag \"\\\\Seen\"; removeflag \"\\\\SEEN\";",
        "\"\\\\Seen\""
    ));
    assert!(err("if hasflag \"A\" { keep; }").contains("imap4flags"));
}

/// Flags IMAP would refuse are left out and the others kept.
#[test]
fn flag_lists_are_split_and_checked() {
    let flags = |list: &str| match run(&format!("require \"imap4flags\"; keep :flags {list};"))
        .as_slice()
    {
        [Action::Keep { flags }] => flags.join(","),
        other => panic!("{other:?}"),
    };
    assert_eq!(
        flags(r#"["\\Deleted \\Answered", "", "  $a  $A $b "]"#),
        "\\Deleted,\\Answered,$a,$b"
    );
    assert_eq!(
        flags(r#"["\\Recent", "\\Made-Up", "bl\u00e5b\u00e6r", "blå", "a(b", "a]", "a\"b", "ok"]"#),
        "blu00e5bu00e6r,ok"
    );
    assert_eq!(flags(&format!("\"{}\"", "x".repeat(4000))), "");
}

/// One copy per folder, with the flags given last (RFC 5228 section 2.10.3,
/// RFC 5232 section 3).
#[test]
fn a_folder_gets_one_copy_with_the_last_flags() {
    assert_eq!(run("keep; keep;"), vec![keep()]);
    assert_eq!(
        run(
            r#"require ["fileinto", "imap4flags"]; fileinto :flags "a" "W"; fileinto :flags "b" "W";"#
        ),
        vec![Action::FileInto {
            folder: "W".into(),
            flags: vec!["b".into()],
            special_use: None,
        }]
    );
}

/// The message of RFC 5173 section 5.2.
const NESTED: &[u8] = b"From: Whomever\r\n\
To: Someone\r\n\
Date: Whenever\r\n\
Subject: whatever\r\n\
Content-Type: multipart/mixed; boundary=outer\r\n\
\r\n\
 This is a multi-part message in MIME format.\r\n\
--outer\r\n\
Content-Type: multipart/alternative; boundary=inner\r\n\
\r\n\
 This is a nested multi-part message in MIME format.\r\n\
--inner\r\n\
Content-Type: text/plain; charset=us-ascii\r\n\
\r\n\
 Hello\r\n\
--inner\r\n\
Content-Type: text/html; charset=us-ascii\r\n\
\r\n\
 <html><body>Hello</body></html>\r\n\
--inner--\r\n\
\r\n\
 This is the end of the inner MIME multipart.\r\n\
--outer\r\n\
Content-Type: message/rfc822\r\n\
\r\n\
From: Someone Else\r\n\
Subject: hello request\r\n\
\r\n\
 Please say Hello\r\n\
--outer--\r\n\
\r\n\
This is the end of the outer MIME multipart.\r\n";

#[test]
fn body_content_picks_parts_by_type() {
    let t = |test: &str| {
        holds(
            "\"body\", \"relational\", \"comparator-i;ascii-numeric\"",
            test,
            NESTED,
        )
    };
    assert!(t("body :content \"multipart\" :contains \"MIME\""));
    assert!(t(
        "body :content \"multipart/mixed\" :contains \"end of the outer\""
    ));
    assert!(!t("body :content \"multipart/mixed\" :contains \"inner\""));
    assert!(t("body :content \"text/plain\" :contains \"Hello\""));
    assert!(t("body :content \"text/html\" :contains \"<body>Hello\""));
    assert!(!t("body :content \"text/plain\" :contains \"<body>\""));
    assert!(t("body :content \"text\" :count \"eq\" \"3\""));
    // The header of an attached message, not its body.
    assert!(t("body :content \"message/rfc822\" :contains \"Hello\""));
    assert!(!t("body :content \"message/rfc822\" :contains \"Please\""));
    assert!(t(
        "body :content [\"image\", \"text\"] :contains \"Please say\""
    ));
    // "" is every type; types that are none match nothing.
    assert!(t("body :content \"\" :contains \"Please say\""));
    assert!(t("body :content \"\" :contains \"nested multi-part\""));
    assert!(!t("body :content \"audio/mp3\" :contains \"\""));
    assert!(!t(
        "body :content [\"text/\", \"/plain\", \"text/plain/x\"] :contains \"\""
    ));
    // No match spans two parts.
    assert!(!t("body :content \"text\" :matches \"*Hello*Please*\""));
    assert!(t("body :raw :matches \"*Hello*Please*\""));
    assert!(t("body :raw :contains \"--inner\""));
    assert!(!t("body :text :contains \"--inner\""));
}

/// The bug: `body` looked at the encoded bytes, so base64 and
/// quoted-printable text never matched.
#[test]
fn body_text_is_decoded_and_converted() {
    let raw = b"Subject: x\r\nContent-Type: multipart/alternative; boundary=b\r\n\r\n\
--b\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n\
K=F8b billige pi=\r\nller nu\r\n\
--b\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n\
PHA+R3JhdGlzIDxiPnBlbmdlPC9iPiB0aWwgPGEgaHJlZj0iaHR0cDovL3NwYW0u\r\ndGVzdC8iPmRpZzwvYT48L3A+\r\n--b--\r\n";
    let t = |test: &str| holds("\"body\"", test, raw);
    assert!(t("body :contains \"køb billige piller\""));
    assert!(t("body :text :contains \"gratis penge til dig\""));
    assert!(t("body :contains \"http://spam.test/\""));
    assert!(t("body :content \"text/html\" :contains \"<b>penge\""));
    assert!(!t("body :content \"text/html\" :contains \"gratis penge\""));
    assert!(!t("body :raw :contains \"piller\""));
    assert!(t("body :raw :contains \"K=F8b\""));
    // Unlabelled UTF-8, and a single part.
    let plain = "Subject: x\r\n\r\nsmørrebrød\r\npå bordet\r\n".as_bytes();
    assert!(holds(
        "\"body\"",
        "body :contains \"SMøRREBRøD\r\npå\"",
        plain
    ));
    assert!(err("require \"body\"; if body :raw :text \"x\" { keep; }").contains("only one of"));
}

/// Without an empty line there is no body, and every test on it is false.
#[test]
fn a_message_without_a_body_matches_nothing() {
    for transform in [":raw", ":text", ":content \"\""] {
        let test = format!("body {transform} :contains \"\"");
        assert!(!holds("\"body\"", &test, b"Subject: x"), "{test}");
        assert!(holds("\"body\"", &test, b"Subject: x\r\n\r\n"), "{test}");
    }
}

/// Tens of thousands of `elsif` fit in a script; following them must not
/// take a stack frame each.
#[test]
fn a_long_elsif_chain_does_not_overflow_the_stack() {
    let mut script = String::from("if false {}");
    while script.len() + 40 < 1 << 20 {
        script.push_str("elsif false{}");
    }
    script.push_str("else{discard;}");
    let handle = std::thread::Builder::new()
        .stack_size(1 << 20)
        .spawn(move || run(&script))
        .unwrap();
    assert_eq!(handle.join().unwrap(), vec![Action::Discard]);
}

/// A script that would compare for hours fails, and the message is kept.
#[test]
fn work_is_bounded() {
    let mut raw = b"Subject: x\r\n\r\n".to_vec();
    raw.resize(4 << 20, b'a');
    let tests = "body :contains \"b\",".repeat(2000);
    let script = Script::parse(&format!(
        "require \"body\"; if anyof({tests} false) {{ discard; }}"
    ))
    .unwrap();
    assert!(matches!(
        script.run(&Message::new(&raw, "a@b.test", "c@d.test")),
        Err(Error::Limit(_))
    ));
}

/// Fails, and with it the whole script, so that the message is kept.
fn fails(script: &str) -> Error {
    Script::parse(script)
        .unwrap()
        .run(&Message::new(MSG, "a@b.test", "c@d.test"))
        .unwrap_err()
}

/// Each would be a reply of its own to a sender that may be forged.
#[test]
fn a_script_replies_once() {
    let two = "vacation :handle \"a\" \"x\"; vacation :handle \"b\" \"x\";";
    let error = fails(&format!("require \"vacation\"; {two}"));
    assert!(matches!(error, Error::Runtime(_)), "{error}");
    // Two in one script are fine when only one is carried out.
    let either = "if true { vacation \"x\"; } else { vacation \"y\"; }";
    assert_eq!(
        run(&format!("require \"vacation\"; {either}")).len(),
        2,
        "the reply and the implicit keep"
    );
}

/// The regex extension is not offered, so its match type is not either.
#[test]
fn regular_expressions_are_refused() {
    assert!(err("require \"regex\"; keep;").contains("regex"));
    err("if header :regex \"subject\" \"(a+)+$\" { discard; }");
}

/// Units of work a run is charged for.
fn units(script: &str, raw: &[u8]) -> u64 {
    let script = Script::parse(script).unwrap();
    let message = Message::new(raw, "a@b.test", "c@d.test");
    let (_, work) = crate::eval::run_with(crate::matching::Work::new(), &script, &message, &());
    work.units()
}

/// Work that would add up to minutes in a script and a message of full size,
/// each here a hundredth of it: what is done is what is charged.
#[test]
fn everything_that_grows_is_charged() {
    // Patterns that go back and forth within short values.
    let keys = format!("\"*{}b\",", "a".repeat(62)).repeat(100);
    let fields = format!("x:{}\r\n", "a".repeat(124)).repeat(50) + "\r\n";
    let glob = units(
        &format!("if header :matches \"x\" [{keys}\"b\"] {{ stop; }}"),
        fields.as_bytes(),
    );
    assert!(glob >= 100 * 50 * 62 * 62 * 8, "{glob}");

    // Changing zones and writing dates.
    let dates = "Date: Tue, 1 Dec 2026 10:00:00 +0100\r\n".repeat(200) + "\r\n";
    let tests = "date \"date\" \"std11\" \"x\",".repeat(20);
    let date = units(
        &format!("require \"date\"; if anyof({tests} false) {{ stop; }}"),
        dates.as_bytes(),
    );
    assert!(date >= 20 * 200 * 1024, "{date}");

    // Long names, and constant strings however used.
    let long = "x".repeat(10_000);
    for test in [
        format!("exists \"{long}\""),
        format!("header \"{long}\" \"y\""),
        format!("header \"subject\" \"{long}\""),
        format!("header :count \"eq\" \"subject\" \"{long}\""),
        format!("address \"{long}\" \"y\""),
        format!("envelope \"from\" \"{long}\""),
        format!("body :content \"{long}\" \"y\""),
        format!("hasflag \"{long}\""),
        format!("string \"{long}\" \"y\""),
        format!("string :count \"eq\" \"y\" \"{long}\""),
        format!("mailboxexists \"{long}\""),
        format!("duplicate :uniqueid \"{long}\""),
        format!("duplicate :handle \"{long}\" :uniqueid \"y\""),
    ] {
        let require = "require [\"envelope\", \"body\", \"imap4flags\", \"variables\", \"mailbox\", \"duplicate\", \"relational\"];";
        let spent = units(&format!("{require} if {test} {{ stop; }}"), MSG);
        assert!(spent >= 10_000, "{spent} for {}", &test[..40]);
    }
    for command in [
        format!("setflag \"{long}\";"),
        format!("removeflag \"{long}\";"),
        format!("keep :flags \"{long}\";"),
        format!("fileinto \"{long}\";"),
        format!("set \"a\" \"{long}\";"),
        format!("vacation \"{long}\";"),
        format!("vacation :addresses \"{long}\" \"x\";"),
    ] {
        let require = "require [\"imap4flags\", \"variables\", \"fileinto\", \"vacation\"];";
        let spent = units(&format!("{require} {command}"), MSG);
        assert!(spent >= 10_000, "{spent} for {}", &command[..20]);
    }

    // A value is read again by each test, and nothing is quite free.
    let header = format!("Subject: {long}\r\n\r\n");
    let tests = "header :contains \"subject\" \"y\",".repeat(10);
    let read = units(
        &format!("if anyof({tests} false) {{ stop; }}"),
        header.as_bytes(),
    );
    assert!(read >= 100_000, "{read}");
    assert!(units(&"keep;".repeat(1000), MSG) >= 100_000);
}

/// A variable named many times has its flags once.
#[test]
fn hasflag_reads_each_variable_once() {
    let names = "\"A\",\"a\",\"unset\",".repeat(20_000);
    let script = format!(
        "require [\"imap4flags\", \"variables\", \"relational\", \"comparator-i;ascii-numeric\"]; setflag \"a\" \"x y z\"; setflag \"b\" \"v w\"; if hasflag :count \"eq\" :comparator \"i;ascii-numeric\" [{names}\"b\"] \"5\" {{ discard; }}"
    );
    assert_eq!(run(&script), [Action::Discard]);
}

/// A date is read once, however often it is asked for.
#[test]
fn what_is_made_of_a_header_is_kept() {
    let raw = b"Date: Tue, 1 Dec 2026 10:00:00 +0100\r\nTo: a@b.test\r\n\r\n";
    let message = Message::new(raw, "", "c@d.test");
    let find = |name: &str| message.select(&[name.to_string()], None)[0];
    assert!(find("date").date().is_some());
    assert!(std::ptr::eq(find("date").text(), find("DATE").text()));
    assert!(std::ptr::eq(find("to").addresses(), find("to").addresses()));
}

/// INBOX has one copy whichever way it is named, and many rules for one
/// folder are no more than one.
#[test]
fn one_copy_for_each_folder() {
    let run = |script: &str| run(&format!("require [\"fileinto\", \"copy\"]; {script}"));
    assert_eq!(
        run("keep; fileinto \"INBOX\"; fileinto \"inbox\"; fileinto \" Inbox \";").len(),
        1
    );
    assert_eq!(run("fileinto \"inbox\"; keep;"), [keep()]);
    assert_eq!(run("fileinto :copy \"inbox\";").len(), 1);
    assert_eq!(run("fileinto \"A\"; fileinto \"a\";").len(), 2);
    assert_eq!(run(&"fileinto \"A\";".repeat(100)), [file("A")]);
    assert_eq!(run(&"keep;".repeat(100)), [keep()]);
    assert_eq!(run(&"discard;".repeat(100)), [Action::Discard]);
    let to = |address: &str| Action::Redirect {
        address: address.to_string(),
    };
    assert_eq!(
        run(&"redirect \"a@x.test\"; redirect \"A@x.test\"; redirect \"b@x.test\";".repeat(9)),
        [to("a@x.test"), to("b@x.test")]
    );
}

/// Nobody's mail has a header like that, and reading it costs far more than
/// its size. The script fails, so the message is kept.
#[test]
fn oversized_headers_are_not_filtered() {
    let script = Script::parse("discard;").unwrap();
    let run = |raw: &[u8]| script.run(&Message::new(raw, "a@b.test", "c@d.test"));
    let fields = |count: usize| "a:b\r\n".repeat(count) + "\r\nbody";
    assert_eq!(run(fields(10_000).as_bytes()).unwrap(), [Action::Discard]);
    assert!(matches!(
        run(fields(10_001).as_bytes()),
        Err(Error::Limit(_))
    ));
    let long = |bytes: usize| format!("Subject: {}\r\n\r\nbody", "x".repeat(bytes));
    assert!(run(long(1_000_000).as_bytes()).is_ok());
    assert!(matches!(
        run(long(1 << 20).as_bytes()),
        Err(Error::Limit(_))
    ));
}

/// Asking for a header again does not copy it again.
#[test]
fn repeated_header_names_count_once() {
    let names = "\"subject\",\"Subject\",".repeat(10_000);
    let test = format!("header :count \"eq\" [{names}\"x\"] \"1\"");
    let require = "\"relational\", \"comparator-i;ascii-numeric\"";
    assert!(holds(require, &test, b"Subject: x\r\n\r\nb"));
}

/// Patterns that make simple matchers go back and forth.
#[test]
fn wildcards_are_bounded() {
    let mut raw = b"Subject: ".to_vec();
    raw.resize(2 << 20, b'a');
    raw.extend_from_slice(b"\r\n\r\n");
    let script = Script::parse(&format!(
        "if header :matches \"subject\" \"*{}b\" {{ discard; }}",
        "a".repeat(2000)
    ))
    .unwrap();
    assert!(matches!(
        script.run(&Message::new(&raw, "a@b.test", "c@d.test")),
        Err(Error::Limit(_))
    ));
}

/// Input nobody would write on purpose does not panic.
#[test]
fn malformed_messages_do_not_panic() {
    let script = Script::parse(
        "require [\"body\", \"envelope\"]; if anyof(header :matches \"*\" \"*\", header :contains [\"from\", \"subject\", \"\"] \"é\", address :domain :contains [\"from\", \"to\"] \"é\", envelope :localpart \"to\" \"é\", body :contains \"é\", body :content [\"\", \"text\"] :matches \"é*é\", body :raw \"é\") { discard; }",
    )
    .unwrap();
    let mut cases: Vec<Vec<u8>> = [
        "",
        "\r\n",
        ":",
        " x\r\n y",
        "From: <\r\nTo: \"\\\r\nSubject: =?\r\n\r\n",
        "From: (((\r\nTo: <@:>,;:,<\"\r\nSubject: =?x?q?=?=\r\n\r\n=",
        "Content-Type: multipart/x; boundary=\r\n\r\n--\r\n--\r\n----",
        "Content-Type: message/rfc822\r\n\r\nContent-Type: message/rfc822\r\n\r\nContent-Type: message/rfc822\r\n\r\n",
        "Content-Type: text/html\r\n\r\n<&#;<style",
    ]
    .iter()
    .map(|case| case.as_bytes().to_vec())
    .collect();
    for cut in 0..NESTED.len() {
        cases.push(NESTED[..cut].to_vec());
    }
    cases.push((0..=255u8).cycle().take(5000).collect());
    for raw in cases {
        for address in ["", "@", "é@é", "\"\"@"] {
            script.run(&Message::new(&raw, address, address)).unwrap();
        }
    }
}

/// An account with some mailboxes.
struct Account(&'static [&'static str]);

impl Host for Account {
    fn mailbox_exists(&self, name: &str) -> Result<bool, Error> {
        match name {
            "broken" => Err(Error::Host("no database".into())),
            _ => Ok(self.0.contains(&name)),
        }
    }
}

fn run_for(script: &str, host: &dyn Host) -> Result<Vec<Action>, Error> {
    Script::parse(script)
        .unwrap_or_else(|e| panic!("{e}\n{script}"))
        .run_for(
            &Message::new(MSG, "alice@example.org", "bob@example.com"),
            host,
        )
        .map(|outcome| outcome.actions)
}

/// RFC 5490 section 3.
#[test]
fn mailbox_tests_and_creates() {
    let script = |names: &str| {
        format!(
            "require [\"fileinto\", \"mailbox\"]; if mailboxexists {names} {{ fileinto \"Partners\"; }} else {{ discard; }}"
        )
    };
    let account = Account(&["Partners", "Work"]);
    let run = |names: &str| run_for(&script(names), &account);
    assert_eq!(run("\"Partners\"").unwrap(), vec![file("Partners")]);
    assert_eq!(
        run("[\"Partners\", \"Work\"]").unwrap(),
        vec![file("Partners")]
    );
    assert_eq!(
        run("[\"Partners\", \"Nope\"]").unwrap(),
        vec![Action::Discard]
    );
    // An account that cannot be asked keeps the message, by an error.
    assert!(matches!(run("\"broken\""), Err(Error::Host(_))));
    let many = format!("[{}\"Work\"]", "\"Work\",".repeat(5000));
    assert!(matches!(run(&many), Err(Error::Limit(_))));
    assert_eq!(
        run_for(
            "require [\"fileinto\", \"mailbox\"]; fileinto :create \"New\";",
            &account
        )
        .unwrap(),
        vec![file("New")]
    );
    assert!(err("require \"fileinto\"; fileinto :create \"A\";").contains("mailbox"));
    assert!(err("if mailboxexists \"A\" { keep; }").contains("mailbox"));
}

/// Run `script` with everything variables need and return the folder it
/// files in.
fn folder_of(script: &str, raw: &[u8]) -> String {
    let script = format!(
        "require [\"variables\", \"fileinto\", \"envelope\", \"body\", {FLAGS}];\n{script}"
    );
    match run_with(&script, raw, "a@x.test", "bob@example.com").as_slice() {
        [Action::FileInto { folder, .. }] => folder.clone(),
        other => panic!("{other:?}"),
    }
}

/// What `text` expands to after `setup`. The markers keep it from being
/// empty.
fn expands(setup: &str, text: &str) -> String {
    let folder = folder_of(&format!("{setup} fileinto \"<{text}>\";"), MSG);
    folder[1..folder.len() - 1].to_string()
}

/// The examples of RFC 5229 sections 3 and 3.1.
#[test]
fn variable_references() {
    let company = "set \"company\" \"ACME\"; set \"foo\" \"bar\";";
    for (text, expected) in [
        ("&%${}!", "&%${}!"),
        ("${doh!}", "${doh!}"),
        ("${full}", ""),
        ("${company}", "ACME"),
        ("${COMPANY}", "ACME"),
        ("${BAD${Company}", "${BADACME"),
        ("${President, ${Company} Inc.}", "${President, ACME Inc.}"),
        (r"${fo\o}", "bar"),
        (r"${fo\\o}", r"${fo\o}"),
        (r"\${foo}", "bar"),
        (r"\\${foo}", r"\bar"),
        ("${foo", "${foo"),
        ("$${foo}$", "$bar$"),
        ("${1x}", "${1x}"),
        ("${.x}${x.}${1.x}", "${.x}${x.}${1.x}"),
        ("${7}${007}", ""),
    ] {
        assert_eq!(expands(company, text), expected, "{text}");
    }
    // One pass: what a variable holds is not looked at again.
    let dollar =
        "set \"dollar\" \"$\"; set \"text\" \"regarding ${dollar}{beep}\"; set \"beep\" \"no\";";
    assert_eq!(expands(dollar, "${text}"), "regarding ${beep}");
    // Without the extension a reference is text.
    assert_eq!(
        run("require \"fileinto\"; fileinto \"${x}\";"),
        vec![file("${x}")]
    );
    let bad = |command: &str| err(&format!("require [\"variables\", \"fileinto\"]; {command}"));
    assert!(bad("fileinto \"${env.x}\";").contains("namespace"));
    assert!(bad("fileinto \"${100}\";").contains("limit"));
    assert!(err("set \"a\" \"b\";").contains("variables"));
}

/// The examples of RFC 5229 section 4.1, and what is refused.
#[test]
fn set_and_its_modifiers() {
    let a = "set \"a\" \"juMBlEd lETteRS\";";
    for (modifiers, value, expected) in [
        (":length", "${a}", "15"),
        (":lower", "${a}", "jumbled letters"),
        (":upperfirst", "${a}", "JuMBlEd lETteRS"),
        (":upperfirst :lower", "${a}", "Jumbled letters"),
        (":lower :upperfirst", "${a}", "Jumbled letters"),
        (":quotewildcard", "Rock*", r"Rock\*"),
        (":quotewildcard :length", "a*?", "5"),
        (":lowerfirst :upper", "${a}", "jUMBLED LETTERS"),
        (":length", "blåbær", "6"),
        (":upper", "blå", "BLå"),
        (":upperfirst", "ål", "ål"),
        (":length", "", "0"),
    ] {
        let set = format!("{a} set {modifiers} \"b\" \"{value}\";");
        assert_eq!(expands(&set, "${b}"), expected, "{modifiers} {value}");
    }
    let bad = |command: &str| err(&format!("require \"variables\"; {command}"));
    assert!(bad("set :lower :upper \"a\" \"b\";").contains("does not go with"));
    assert!(bad("set :length :length \"a\" \"b\";").contains("does not go with"));
    assert!(bad("set :bogus \"a\" \"b\";").contains("unknown tag"));
    for name in ["1", "a.b", "${a}", "", "a b", "é"] {
        assert!(bad(&format!("set \"{name}\" \"b\";")).contains("invalid variable name"));
    }
    // `set` leaves the implicit keep alone.
    assert_eq!(run("require \"variables\"; set \"a\" \"b\";"), vec![keep()]);
}

/// The examples of RFC 5229 section 3.2.
#[test]
fn matches_set_the_numbered_variables() {
    let raw = b"List-ID: Sieve <ietf-mta-filters.imc.test@x>\r\nSubject: [acme-users] [fwd] version 1.0 is out\r\n\
To: coyote@ACME.Example.COM\r\n\r\nbody";
    let folder = |script: &str| folder_of(script, raw);
    assert_eq!(
        folder("if header :matches \"List-ID\" \"*<*@*\" { fileinto \"INBOX.lists.${2}\"; }"),
        "INBOX.lists.ietf-mta-filters.imc.test"
    );
    assert_eq!(
        folder("if header :matches \"Subject\" \"[*] *\" { fileinto \"${1}|${2}|${3}|${0}\"; }"),
        "acme-users|[fwd] version 1.0 is out||[acme-users] [fwd] version 1.0 is out"
    );
    let address = "if address :matches [\"To\", \"Cc\"] [\"coyote@**.com\", \"wile@**.com\"] { fileinto \"${0}|${1}|${2}\"; }";
    assert_eq!(folder(address), "coyote@ACME.Example.COM||ACME.Example");
    // A test that is never reached, one that fails, and one of another match
    // type leave what the last successful :matches set.
    assert_eq!(
        folder(
            "if anyof (true, address :domain :matches \"To\" \"*.com\") { fileinto \"<${1}>\"; }"
        ),
        "<>"
    );
    assert_eq!(
        folder(
            "if header :matches \"Subject\" \"[*]*\" { if header :matches \"Subject\" \"x*\" { stop; } if header :contains \"Subject\" \"acme\" { fileinto \"${1}\"; } }"
        ),
        "acme-users"
    );
    // The body test sets none (RFC 5173 section 6).
    assert_eq!(
        folder("if body :matches \"b*\" { fileinto \"<${1}>\"; }"),
        "<>"
    );
    // Encoded words are decoded first, and their line breaks do not get out.
    assert_eq!(
        folder_of(
            "if header :matches \"subject\" \"*\" { fileinto \"${1}\"; }",
            b"Subject: =?UTF-8?Q?f=C3=B8r=0D=0ABcc:_x?=\r\n\r\n"
        ),
        "før  Bcc: x"
    );
}

/// RFC 5229 section 5.
#[test]
fn string_tests() {
    let t = |script: &str| {
        run(&format!(
            "require [\"variables\", {FLAGS}]; set \"state\" \"${{state}} pending\"; {script} {{ discard; }}"
        )) == vec![Action::Discard]
    };
    assert!(t("if string :matches \" ${state} \" \"* pending *\""));
    assert!(t("if string [\"a\", \"${state}\"] \" pending\""));
    assert!(!t("if string \"${state}\" \"pending\""));
    assert!(t(
        "if string :count \"eq\" [\"\", \"${none}\", \"x\"] \"1\""
    ));
    assert!(t("if string :count \"eq\" \"\" \"0\""));
    assert!(err("if string \"a\" \"a\" { keep; }").contains("variables"));
}

/// The examples of RFC 5232 sections 3 to 5, with variables.
#[test]
fn flags_in_variables() {
    let flags = |script: &str| {
        let script = format!(
            "require [\"variables\", \"fileinto\", {FLAGS}]; {script} fileinto :flags \"${{flagvar}}\" \"F\";"
        );
        match run(&script).as_slice() {
            [Action::FileInto { flags, .. }] => flags.join(" "),
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(flags(r#"setflag "flagvar" "\\Flagged";"#), "\\Flagged");
    for add in [
        r#"addflag "flagvar" "\\Deleted"; addflag "flagvar" "\\Answered";"#,
        r#"addflag "flagvar" ["\\Deleted", "\\Answered"];"#,
        r#"addflag "flagvar" "\\Deleted \\Answered";"#,
    ] {
        assert_eq!(flags(add), "\\Deleted \\Answered", "{add}");
    }
    assert_eq!(
        flags(
            r#"addflag "flagvar" ["$MDNRequired", "x"]; removeflag "flagvar" "$mdnrequired"; removeflag "flagvar" "never";"#
        ),
        "x"
    );
    // `set` writes one too, and the current flags are another set.
    assert_eq!(
        flags(r#"addflag "$Internal"; set "flagvar" "\\Flagged $Work \\Recent";"#),
        "\\Flagged $Work"
    );
    let t = |test: &str| {
        run(&format!(
            "require [\"variables\", {FLAGS}]; setflag \"MyFlags\" \"A B\"; setflag \"Other\" \"B C\"; if hasflag {test} {{ discard; }}"
        )) == vec![Action::Discard]
    };
    assert!(t("\"MyFlags\" \"b\""));
    assert!(t("[\"Other\", \"MyFlags\"] \"a\""));
    assert!(!t("\"MyFlags\" \"c\""));
    assert!(!t("\"A\""));
    assert!(t(
        ":count \"ge\" :comparator \"i;ascii-numeric\" \"MyFlags\" \"2\""
    ));
    assert!(t(":count \"eq\" [\"MyFlags\", \"Other\"] \"4\""));
    assert!(err("require \"imap4flags\"; addflag \"v\" \"x\";").contains("variables"));
    assert!(err("require \"imap4flags\"; if hasflag \"v\" \"x\" { keep; }").contains("variables"));
}

/// Growth through variables stops: values are cut, strings refused.
#[test]
fn variables_are_bounded() {
    let mut double = String::from("set \"a\" \"0123456789abcdef\";");
    for _ in 0..40 {
        double.push_str("set \"a\" \"${a}${a}${a}${a}\";");
    }
    double.push_str("set :length \"b\" \"${a}\";");
    assert_eq!(expands(&double, "${b}"), "4096");
    // Whole characters are kept.
    let wide = format!(
        "set \"a\" \"{}\"; set :length \"b\" \"${{a}}\";",
        "å".repeat(5000)
    );
    assert_eq!(expands(&wide, "${b}"), "4096");

    let run = |script: String| {
        Script::parse(&format!(
            "require [\"variables\", \"fileinto\", \"vacation\"]; {script}"
        ))
        .unwrap()
        .run(&Message::new(MSG, "a@b.test", "c@d.test"))
    };
    let long = format!("set \"a\" \"{}\";", "x".repeat(4096));
    let references = "${a}".repeat(100_000);
    assert!(matches!(
        run(format!("{long} vacation \"{references}\";")),
        Err(Error::Limit(_))
    ));
    let list = "\"${a}\",".repeat(100_000);
    assert!(matches!(
        run(format!(
            "{long} if header \"subject\" [{list} \"x\"] {{ stop; }}"
        )),
        Err(Error::Limit(_))
    ));
    let many: String = (0..300).map(|n| format!("set \"v{n}\" \"x\";")).collect();
    assert!(matches!(run(many), Err(Error::Limit(_))));
}

/// Addresses, folders and flags put together from a stranger's message.
#[test]
fn variables_in_actions_are_checked() {
    let run = |script: &str, raw: &[u8]| {
        Script::parse(&format!(
            "require [\"variables\", \"fileinto\", {FLAGS}]; if header :matches \"subject\" \"*\" {{ {script} }}"
        ))
        .unwrap()
        .run(&Message::new(raw, "a@b.test", "c@d.test"))
    };
    assert_eq!(
        run("redirect \"${1}@x.test\";", b"Subject: jo\r\n\r\n").unwrap(),
        vec![Action::Redirect {
            address: "jo@x.test".into()
        }]
    );
    assert!(matches!(
        run("redirect \"${1}@x.test\";", b"Subject: jo smith\r\n\r\n"),
        Err(Error::Runtime(_))
    ));
    assert_eq!(
        run(
            "keep :flags \"${1}\";",
            b"Subject: a (b) $c \\Recent\r\n\r\n"
        )
        .unwrap(),
        vec![Action::Keep {
            flags: vec!["a".into(), "$c".into()]
        }]
    );
    // The redirect limit counts addresses made from variables as well.
    let redirects: String = (0..5)
        .map(|n| format!("redirect \"${{1}}{n}@x.test\";"))
        .collect();
    assert!(matches!(
        run(&redirects, b"Subject: jo\r\n\r\n"),
        Err(Error::Limit(_))
    ));
}

/// A reply or handle that quotes the message is still one reply, so a
/// sender gets one per period however the subject changes.
#[test]
fn vacation_counts_replies_before_variables_are_filled_in() {
    let key = |vacation: &str, subject: &str| {
        let script = format!(
            "require [\"variables\", \"vacation\"]; if header :matches \"subject\" \"*\" {{ vacation {vacation}; }}"
        );
        let raw = format!("Subject: {subject}\r\n\r\n");
        run_with(&script, raw.as_bytes(), "a@x.test", "b@x.test")
            .into_iter()
            .find_map(|action| match action {
                Action::Vacation(vacation) => Some((vacation.dedupe_key(), vacation)),
                _ => None,
            })
            .unwrap()
    };
    for vacation in [
        ":subject \"Re: ${1}\" \"away\"",
        "\"You wrote ${1}\"",
        ":handle \"${1}\" \"away\"",
    ] {
        let (one, reply) = key(vacation, "one");
        let (two, _) = key(vacation, "two");
        assert_eq!(one, two, "{vacation}");
        assert!(
            [
                &reply.reason,
                reply.subject.as_ref().unwrap_or(&reply.reason)
            ]
            .iter()
            .any(|text| text.contains("one") || text.as_str() == "away")
        );
    }
    // Replies already counted keep their key.
    let (plain, _) = key(":subject \"Out\" \"away\"", "one");
    assert_eq!(plain, "Out\nfalse\naway");
}

#[test]
fn vacation_headers_are_encoded() {
    let v = vacation_action(
        "require [\"variables\", \"vacation\"]; if header :matches \"subject\" \"*\" { vacation :subject \"Væk: ${1} og så en længere tekst der ikke kan stå i ét ord\" :from \"Jørgen <me@example.com>\" \"x\"; }",
    );
    let reply = v.build_reply(
        &Message::new(MSG, "a@x.test", "b@e.test"),
        "b@e.test",
        "a@x.test",
        "d",
        "<m>",
    );
    let text = String::from_utf8(reply.clone()).unwrap();
    let head = text.split("\r\n\r\n").next().unwrap();
    assert!(head.is_ascii(), "{head}");
    assert!(head.lines().all(|line| line.len() < 100), "{head}");
    let read = Message::new(&reply, "", "");
    assert_eq!(
        crate::message::header_text(read.first_header("subject").unwrap()),
        "Væk: Weekly REPORT og så en længere tekst der ikke kan stå i ét ord"
    );
    assert_eq!(
        crate::message::header_text(read.first_header("from").unwrap()),
        "Jørgen <me@example.com>"
    );
    // The default subject quotes one that was encoded.
    let auto = vac().build_reply(
        &Message::new(
            b"Subject: =?utf-8?q?S=C3=B8?=\r\n\r\n",
            "a@x.test",
            "b@e.test",
        ),
        "b@e.test",
        "a@x.test",
        "d",
        "<m>",
    );
    assert_eq!(
        crate::message::header_text(Message::new(&auto, "", "").first_header("subject").unwrap()),
        "Auto: Sø"
    );
}

/// The table of RFC 5233 section 4, and the parts of its section 5.
#[test]
fn subaddress_parts() {
    let t = |part: &str, to: &str, key: &str| {
        let script =
            format!("require \"subaddress\"; if address :{part} \"To\" \"{key}\" {{ discard; }}");
        run_with(
            &script,
            format!("To: {to}\r\n\r\n").as_bytes(),
            "",
            "b@x.test",
        ) == vec![Action::Discard]
    };
    for (to, user, detail) in [
        ("ken+sieve@example.org", "ken", Some("sieve")),
        ("ken@example.org", "ken", None),
        ("ken+@example.org", "ken", Some("")),
        ("ken+a+b@example.org", "ken", Some("a+b")),
        ("+x@example.org", "", Some("x")),
        (
            "\"ken+two words\"@example.org",
            "\"ken",
            Some("two words\""),
        ),
    ] {
        assert!(t("user", to, &user.replace('"', "\\\"")), "{to}");
        match detail {
            Some(detail) => assert!(t("detail", to, &detail.replace('"', "\\\"")), "{to}"),
            None => assert!(!t("detail :matches", to, "*"), "{to}"),
        }
    }
    // An address without a detail is not an empty one, and does not count.
    let count = |to: &str| {
        run_with(
            "require [\"subaddress\", \"relational\", \"comparator-i;ascii-numeric\"]; if address :count \"eq\" :comparator \"i;ascii-numeric\" :detail \"To\" \"1\" { discard; }",
            format!("To: {to}\r\n\r\n").as_bytes(),
            "",
            "b@x.test",
        ) == vec![Action::Discard]
    };
    assert!(count("a@x.test, b+c@x.test"));
    assert!(!count("a@x.test, b@x.test"));
    assert!(err("if address :user \"to\" \"a\" { keep; }").contains("subaddress"));
    assert!(
        err("require \"subaddress\"; if address :user :detail \"to\" \"a\" { keep; }")
            .contains("only one address part")
    );
}

/// `envelope "to"` is the address the sender used; vacation still answers
/// for the account.
#[test]
fn the_envelope_recipient_is_the_one_given() {
    let raw = b"To: Info+shop@x.test, bob@x.test\r\nSubject: hi\r\n\r\n";
    let message = Message::new(raw, "a@y.test", "bob@x.test")
        .with_given_recipients(vec!["Info+shop@x.test".into()]);
    let run = |script: &str| Script::parse(script).unwrap().run(&message).unwrap();
    assert_eq!(
        run(
            "require [\"envelope\", \"subaddress\"]; if envelope :detail \"to\" \"shop\" { discard; }"
        ),
        vec![Action::Discard]
    );
    assert_eq!(
        run("require \"envelope\"; if envelope \"to\" \"bob@x.test\" { discard; }"),
        vec![keep()]
    );
    assert_eq!(vac().reply_target(&message).as_deref(), Some("a@y.test"));
}

/// An account whose clock stands still, in a zone an hour east.
struct Clock(&'static str);

impl Host for Clock {
    fn now(&self) -> chrono::DateTime<chrono::FixedOffset> {
        chrono::DateTime::parse_from_rfc3339(self.0).unwrap()
    }
}

const DATED: &[u8] = b"Received: from a.test by b.test (x; y) with ESMTP; Tue, 01 Apr 2008 03:05:07 +0200\r\n\
Received: from c.test; Mon, 31 Mar 2008 23:59:00 -0800 (PST)\r\n\
Date: Mon, 31 Mar 2008 19:06:05 -0600\r\nX-Bad: yesterday\r\nX-Impossible: 31 Feb 2008 10:00:00 +0000\r\n\r\n";

fn dated(test: &str) -> bool {
    let script = format!(
        "require [\"date\", \"index\", \"relational\", \"variables\", \"comparator-i;ascii-numeric\"]; if {test} {{ discard; }}"
    );
    run_with(&script, DATED, "a@x.test", "b@x.test") == vec![Action::Discard]
}

/// RFC 5260 section 4: every date part, and the zones.
#[test]
fn date_parts() {
    for (part, original, shifted) in [
        ("year", "2008", "2008"),
        ("month", "03", "04"),
        ("day", "31", "01"),
        ("date", "2008-03-31", "2008-04-01"),
        ("julian", "54556", "54557"),
        ("hour", "19", "02"),
        ("minute", "06", "36"),
        ("second", "05", "05"),
        ("time", "19:06:05", "02:36:05"),
        (
            "iso8601",
            "2008-03-31T19:06:05-06:00",
            "2008-04-01T02:36:05+01:30",
        ),
        (
            "std11",
            "Mon, 31 Mar 2008 19:06:05 -0600",
            "Tue, 1 Apr 2008 02:36:05 +0130",
        ),
        ("zone", "-0600", "+0130"),
        ("weekday", "1", "2"),
    ] {
        let octet = ":comparator \"i;octet\"";
        assert!(
            dated(&format!(
                "date {octet} :originalzone \"date\" \"{part}\" \"{original}\""
            )),
            "{part}"
        );
        assert!(
            dated(&format!(
                "date {octet} :zone \"+0130\" \"Date\" \"{}\" \"{shifted}\"",
                part.to_uppercase()
            )),
            "{part}"
        );
    }
    // Any zone gives the same day number or a neighbour; the default is the
    // server's own.
    assert!(dated("date :value \"ge\" \"date\" \"date\" \"2008-03-31\""));
    // Received has its date last, past other semicolons.
    assert!(dated(
        "date :originalzone \"received\" \"time\" \"03:05:07\""
    ));
    assert!(dated("not date :matches \"x-bad\" \"date\" \"*\""));
    assert!(dated("not date :matches \"x-impossible\" \"date\" \"*\""));
    assert!(dated("not date :matches \"x-none\" \"date\" \"*\""));
}

/// The examples of RFC 5260 section 5, and one moment for a whole run.
#[test]
fn the_current_date() {
    let t = |now: &'static str, test: &str| {
        let script =
            format!("require [\"date\", \"relational\", \"variables\"]; if {test} {{ discard; }}");
        run_for(&script, &Clock(now)).unwrap() == vec![Action::Discard]
    };
    let june = "allof (currentdate :value \"ge\" \"date\" \"2007-06-30\", currentdate :value \"lt\" \"date\" \"2007-07-07\")";
    assert!(t("2007-06-30T00:00:00+01:00", june));
    assert!(!t("2007-07-07T00:00:00+01:00", june));
    let office = "anyof (currentdate :is \"weekday\" [\"0\", \"6\"], currentdate :value \"lt\" \"hour\" \"09\", currentdate :value \"ge\" \"hour\" \"17\")";
    assert!(t("2024-06-01T12:00:00+01:00", office));
    assert!(t("2024-06-03T17:00:00+01:00", office));
    assert!(!t("2024-06-03T16:59:59+01:00", office));
    assert!(t(
        "2024-06-03T00:30:00+01:00",
        "currentdate :zone \"+0000\" \"date\" \"2024-06-02\""
    ));
    assert!(t(
        "2024-06-03T00:30:00+01:00",
        "currentdate \"zone\" \"+0100\""
    ));
    assert!(t(
        "2024-06-03T00:30:00+01:00",
        "allof (currentdate :matches \"iso8601\" \"*\", string \"${1}\" \"2024-06-03T00:30:00+01:00\")"
    ));

    struct Ticks(std::cell::Cell<i64>);
    impl Host for Ticks {
        fn now(&self) -> chrono::DateTime<chrono::FixedOffset> {
            self.0.set(self.0.get() + 1);
            chrono::DateTime::from_timestamp(self.0.get(), 0)
                .unwrap()
                .fixed_offset()
        }
    }
    let script = "require \"date\"; if allof (currentdate \"second\" \"01\", currentdate \"second\" \"01\") { discard; }";
    assert_eq!(
        run_for(script, &Ticks(std::cell::Cell::new(0))).unwrap(),
        vec![Action::Discard]
    );
}

/// RFC 5260 section 6.
#[test]
fn index_and_last_pick_one_field() {
    assert!(dated(
        "date :index 2 :originalzone \"received\" \"zone\" \"-0800\""
    ));
    assert!(dated(
        "date :last :index 1 :originalzone \"received\" \"zone\" \"-0800\""
    ));
    assert!(!dated(
        "date :index 1 :originalzone \"received\" \"zone\" \"-0800\""
    ));
    assert!(!dated("header :index 3 :matches \"received\" \"*\""));
    assert!(!dated(
        "header :index 18446744073709551615 :matches \"received\" \"*\""
    ));
    assert!(dated("header :index 2 :contains \"received\" \"c.test\""));
    assert!(dated(
        "header :index 2 :last :contains \"received\" \"a.test\""
    ));
    // Fields are counted together, in the order of the message.
    assert!(dated(
        "header :index 3 :contains [\"date\", \"received\"] \"19:06:05\""
    ));
    let raw = b"Resent-To: a@x.test, b@x.test\r\nResent-To: c@x.test\r\n\r\n";
    let address = |index: &str, key: &str| {
        let script =
            format!("require \"index\"; if address {index} \"resent-to\" \"{key}\" {{ discard; }}");
        run_with(&script, raw, "", "b@x.test") == vec![Action::Discard]
    };
    assert!(address(":index 1", "b@x.test"));
    assert!(!address(":index 1", "c@x.test"));
    assert!(address(":index 1 :last", "c@x.test"));
}

#[test]
fn date_and_index_refuse_bad_arguments() {
    let bad = |test: &str| {
        err(&format!(
            "require [\"date\", \"index\", \"envelope\"]; if {test} {{ keep; }}"
        ))
    };
    assert!(bad("date \"date\" \"century\" \"20\"").contains("unknown date part"));
    assert!(bad("date :zone \"CET\" \"date\" \"hour\" \"20\"").contains("offset"));
    assert!(
        bad("date :zone \"+0100\" :originalzone \"date\" \"hour\" \"20\"").contains("only one")
    );
    assert!(bad("currentdate :originalzone \"hour\" \"20\"").contains("original zone"));
    assert!(bad("currentdate :index 1 \"hour\" \"20\"").contains("unknown tag"));
    assert!(bad("date \"date\" \"hour\"").contains("needs 3"));
    assert!(bad("date [\"date\", \"x\"] \"hour\" \"1\"").contains("header name"));
    assert!(bad("header :last \"a\" \"b\"").contains(":last needs"));
    assert!(bad("header :index 0 \"a\" \"b\"").contains("from 1"));
    assert!(bad("header :index 1 :index 2 \"a\" \"b\"").contains("one number"));
    assert!(bad("envelope :index 1 \"to\" \"b\"").contains("unknown tag"));
    assert!(err("if header :index 1 \"a\" \"b\" { keep; }").contains("\"index\""));
    assert!(err("if currentdate \"hour\" \"1\" { keep; }").contains("\"date\""));
    // Arguments made from variables are checked when the script runs.
    for test in [
        "currentdate :zone \"${x}\" \"hour\" \"1\"",
        "currentdate \"${x}\" \"1\"",
    ] {
        let script = Script::parse(&format!(
            "require [\"date\", \"variables\"]; if {test} {{ discard; }}"
        ))
        .unwrap();
        assert!(matches!(
            script.run(&Message::new(MSG, "", "")),
            Err(Error::Runtime(_))
        ));
    }
}

fn reject(reason: &str, extended: bool) -> Action {
    Action::Reject {
        reason: reason.into(),
        extended,
    }
}

/// The examples of RFC 5429 sections 2.1 and 2.2.
#[test]
fn reject_and_ereject() {
    assert_eq!(
        run(
            "require [\"ereject\"]; if address \"from\" \"alice@example.org\" { ereject text:\r\nAlice, please stop sending me\r\nletter bombs.\r\n.\r\n; }"
        ),
        vec![reject(
            "Alice, please stop sending me\r\nletter bombs.\r\n",
            true
        )]
    );
    assert_eq!(
        run(
            "require [\"reject\", \"variables\"]; if header :matches \"x-spam-score\" \"*\" { reject \"Score ${1}\"; }"
        ),
        vec![reject("Score 7", false)]
    );
    // Discarding says nothing the refusal does not.
    for script in ["discard; reject \"no\";", "reject \"no\"; discard;"] {
        assert_eq!(
            run(&format!("require \"reject\"; {script}")),
            vec![reject("no", false)]
        );
    }
    assert!(err("reject \"no\";").contains("\"reject\""));
    assert!(err("require \"reject\"; ereject \"no\";").contains("\"ereject\""));
    assert!(err("require \"reject\"; reject;").contains("needs 1"));
}

/// RFC 5429 section 2.3: a message is refused or delivered, not both. An
/// error keeps it.
#[test]
fn reject_excludes_other_actions() {
    for other in [
        "keep;",
        "fileinto \"A\";",
        "fileinto :copy \"A\";",
        "redirect \"a@x.test\";",
        "redirect :copy \"a@x.test\";",
        "vacation \"away\";",
        "ereject \"no\";",
        "reject \"no\";",
    ] {
        for script in [
            format!("{other} reject \"no\";"),
            format!("reject \"no\"; {other}"),
        ] {
            let script = format!(
                "require [\"reject\", \"ereject\", \"fileinto\", \"copy\", \"vacation\"]; {script}"
            );
            let result = Script::parse(&script)
                .unwrap()
                .run(&Message::new(MSG, "a@b.test", "c@d.test"));
            assert!(matches!(result, Err(Error::Runtime(_))), "{script}");
        }
    }
}

/// An account that had messages with these handles and IDs.
struct Seen(&'static [(&'static str, &'static str)]);

impl Host for Seen {
    fn seen_before(&self, handle: &str, id: &str) -> Result<bool, Error> {
        match id {
            "broken" => Err(Error::Host("no database".into())),
            _ => Ok(self.0.contains(&(handle, id))),
        }
    }
}

fn tracked(handle: &str, id: &str, seconds: u32, from_last: bool) -> TrackedId {
    TrackedId {
        handle: handle.into(),
        id: id.into(),
        seconds,
        from_last,
    }
}

/// RFC 7352 section 3, after the examples of its section 5.
#[test]
fn duplicate_tests_and_what_they_track() {
    let raw = b"Message-ID: <1@x.test>\r\nX-Event-ID: 42\r\nX-Event-ID: 43\r\nSubject: ALERT disk\r\n\r\n";
    let account = Seen(&[("", "<1@x.test>"), ("notifier", "42"), ("", "disk")]);
    let run = |test: &str| {
        let script = Script::parse(&format!(
            "require [\"duplicate\", \"variables\"]; if header :matches \"subject\" \"ALERT *\" {{ if {test} {{ discard; }} }}"
        ))
        .unwrap_or_else(|e| panic!("{e}\n{test}"));
        let outcome = script.run_for(&Message::new(raw, "", ""), &account)?;
        Ok::<_, Error>((outcome.actions == [Action::Discard], outcome.tracked))
    };
    let week = 7 * 86_400;
    for (test, duplicate, id) in [
        ("duplicate", true, tracked("", "<1@x.test>", week, false)),
        (
            "duplicate :header \"message-id\"",
            true,
            tracked("", "<1@x.test>", week, false),
        ),
        (
            "duplicate :handle \"notifier\"",
            false,
            tracked("notifier", "<1@x.test>", week, false),
        ),
        (
            "duplicate :header \"X-Event-ID\" :handle \"notifier\" :seconds 1800 :last",
            true,
            tracked("notifier", "42", 1800, true),
        ),
        (
            "duplicate :uniqueid \"${1}\"",
            true,
            tracked("", "disk", week, false),
        ),
        (
            "duplicate :uniqueid \"DISK\" :seconds 4294967296",
            false,
            tracked("", "DISK", 90 * 86_400, false),
        ),
    ] {
        assert_eq!(run(test).unwrap(), (duplicate, vec![id]), "{test}");
    }
    // No ID, and an ID that is forgotten at once, are never duplicates.
    for test in [
        "duplicate :header \"x-none\"",
        "duplicate :seconds 0",
        "duplicate :header \"not a header\"",
    ] {
        assert_eq!(run(test).unwrap(), (false, vec![]), "{test}");
    }
    // Asking twice gives the same answer.
    assert_eq!(
        run("not anyof (duplicate :uniqueid \"new\", duplicate :uniqueid \"new\")").unwrap(),
        (true, vec![tracked("", "new", week, false)])
    );
    assert!(matches!(
        run("duplicate :uniqueid \"broken\""),
        Err(Error::Host(_))
    ));
    let many: Vec<String> = (0..40)
        .map(|n| format!("duplicate :uniqueid \"{n}\""))
        .collect();
    assert!(matches!(
        run(&format!("anyof ({})", many.join(", "))),
        Err(Error::Limit(_))
    ));

    let bad = |test: &str| err(&format!("require \"duplicate\"; if {test} {{ keep; }}"));
    assert!(bad("duplicate :header \"a\" :uniqueid \"b\"").contains("only one"));
    assert!(bad("duplicate :seconds \"5\"").contains("number"));
    assert!(bad("duplicate :contains").contains("unknown tag"));
    assert!(bad("duplicate \"a\"").contains("needs 0"));
    assert!(err("if duplicate { keep; }").contains("\"duplicate\""));
}

/// An account with a junk folder of another name, and two archives.
struct Uses;

impl Host for Uses {
    fn mailboxes_for(&self, special_use: &str) -> Result<Vec<String>, Error> {
        Ok(match special_use.to_ascii_lowercase().as_str() {
            "\\junk" => vec!["Reklame".into()],
            "\\archive" => vec!["2024".into(), "INBOX/Archive".into()],
            _ => Vec::new(),
        })
    }
}

/// The examples of RFC 8579 sections 4.2 and 6.
#[test]
fn special_use_folders() {
    let run = |command: &str| {
        run_for(
            &format!(
                "require [\"fileinto\", \"special-use\", \"mailbox\", \"variables\"]; {command}"
            ),
            &Uses,
        )
        .unwrap()
    };
    let into = |command: &str| match run(command).as_slice() {
        [
            Action::FileInto {
                folder,
                special_use,
                ..
            },
        ] => (folder.clone(), special_use.clone()),
        other => panic!("{other:?}"),
    };
    let junk = "fileinto :specialuse \"\\\\Junk\" \"Spam\";";
    assert_eq!(into(junk), ("Reklame".into(), None));
    // The folder named is preferred when it is one of them.
    assert_eq!(
        into("fileinto :specialuse \"\\\\Archive\" \"INBOX/Archive\";"),
        ("INBOX/Archive".into(), None)
    );
    assert_eq!(
        into("fileinto :specialuse \"\\\\Archive\" \"Old\";"),
        ("2024".into(), None)
    );
    // Without one the folder named is used, and gets the attribute if new.
    assert_eq!(
        into("set \"use\" \"Trash\"; fileinto :specialuse \"\\\\${use}\" :create \"Bin\";"),
        ("Bin".into(), Some("\\Trash".into()))
    );
    // One folder reached by two names gets one copy.
    assert_eq!(run(&format!("fileinto \"Reklame\"; {junk}")).len(), 1);

    let t = |test: &str| run(&format!("if {test} {{ discard; }}")) == vec![Action::Discard];
    assert!(t("specialuse_exists \"\\\\Junk\""));
    assert!(t("specialuse_exists [\"\\\\Junk\", \"\\\\archive\"]"));
    assert!(!t("specialuse_exists [\"\\\\Junk\", \"\\\\Trash\"]"));
    assert!(t("specialuse_exists \"Reklame\" \"\\\\Junk\""));
    assert!(!t("specialuse_exists \"Spam\" \"\\\\Junk\""));
    assert!(!t(
        "specialuse_exists \"Reklame\" [\"\\\\Junk\", \"\\\\Archive\"]"
    ));

    assert!(err("if specialuse_exists \"a\" { keep; }").contains("special-use"));
    assert!(err("require \"fileinto\"; fileinto :specialuse \"a\" \"b\";").contains("special-use"));
    assert!(err("require \"special-use\"; if specialuse_exists { keep; }").contains("attributes"));
}
