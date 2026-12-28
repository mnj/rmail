# rMail

rMail - SMTP, authenticated submission, outbound relay, IMAP, POP3 and ManageSieve servers in Rust, with a web admin
console and webmail.

**Project site: [mnj.github.io/rmail](https://mnj.github.io/rmail/)**. It has a feature overview,
screenshots of every page, and a quick start.

![Admin console overview](site/assets/screenshots/admin-overview.webp)

## Features

- **SMTP, submission and LMTP**: phase-aware ESMTP with STARTTLS, PIPELINING, 8BITMIME, SMTPUTF8,
  CHUNKING/BINARYMIME, DSN and REQUIRETLS; AUTH PLAIN, SCRAM-SHA-256 and optional OAUTHBEARER/XOAUTH2.
- **IMAP4rev1 and IMAP4rev2** over Maildir: IDLE, CONDSTORE/QRESYNC, MOVE, SORT/THREAD, PREVIEW,
  QUOTA, METADATA, NOTIFY, UIDONLY, REPLACE, COMPRESS and SCRAM-SHA-256-PLUS.
- **Mail authentication**: inbound SPF, DKIM, DMARC (with aggregate reports) and ARC; outbound DKIM
  and ARC signing; optional ClamAV and rspamd filtering.
- **Ready for quantum computers**: with apps, browsers and servers that support it too, TLS
  connections use a hybrid key exchange (X25519MLKEM768), so what somebody records today is not
  expected to be decrypted by a future quantum computer either. Every service offers it; outgoing
  mail does with OpenSSL 3.5 or newer, which comes with the system. Certificates and DKIM
  signatures are still of the usual kinds.
- **POP3 and Sieve**: POP3 with STLS, server-side Sieve filtering (variables, dates, duplicate
  detection, refusing mail, vacation replies and more), and ManageSieve for clients to edit
  scripts.
- **Outbound relay queue** that retries for days (5 by default) before it gives up, with
  per-destination limits, connection reuse, IPv4 and IPv6, MTA-STS, opt-in DANE, Null MX handling,
  daily SMTP TLS reports (TLS-RPT), and delivery routes (smarthost with AUTH, per-domain relays).
- **Anti-abuse**: greylisting, DNSBL checks for unauthenticated clients, per-account and
  per-domain submission caps, and complaint feedback loops: abuse reports (ARF) from mailbox
  providers are recorded and tied to the sending account or domain when it can be found.
- **Domains & DNS**: DKIM keys (RSA and Ed25519) generated in the console, and the DNS records to
  publish per domain (MX, SPF, DKIM, DMARC, SRV, `_mta-sts`, `_smtp._tls`); MTA-STS policy hosting,
  Thunderbird autoconfig and Outlook autodiscover. The console looks every record up and marks it
  OK, missing, different or broken (two SPF records, SPF that does not cover the server, a DKIM key
  that is not the signing key, MX pointing elsewhere, a name behind Cloudflare's proxy).
- **Security and setup check**: one list, on the console's overview and from `rmail_ctl doctor`, that
  says in plain words what is wrong, what could be better and how to fix it. It covers services and
  ports, the certificate, each domain's DNS, accounts and passwords, protection, backups, disk space,
  file permissions and the queue. It changes nothing; JSON and exit codes are there for monitoring.
- **Alerts**: a message when a service stops, the disk fills up, a backup fails, the certificate is not
  renewed, mail stays in the queue or the setup check finds a new problem: one when it begins, at most
  one reminder a day, and one when it is over. By mail to up to ten addresses, as JSON to a webhook,
  or both. Off until you say where to; `rmail_ctl alerts` lists what is open, with exit codes, and
  sends a test.
- **Backups**: everything in one archive every night while the server runs, read back in full before
  older ones go, one from each of the last days, with an optional copy at S3, Azure or an SFTP server.
  The console shows how the last one went, starts one now and puts one mailbox back after showing what
  would happen. Mail programs then load it again and mistake no message for another.
- **Setup guide**: the console takes a new installation to a safe server that sends and receives in
  ten steps, from two-factor sign-in, the host name and the ports to DNS records and a test message.
  A step is done when the setup check says so, however it was done; each can be skipped, and changes
  of settings undone. `rmail_ctl doctor` names the next step for servers without a browser at hand.
- **Deliverability checks**: whether outbound port 25 is open (over IPv4 and IPv6), whether the
  address the server sends from has forward-confirmed reverse DNS naming it, and whether that
  address is on Spamhaus, SpamCop, Barracuda or PSBL.
- **Advice** from what the server sees: tighten `p=none` once received DMARC reports show
  the domain's mail passing, turn on ACME when the certificate is self-signed, and set a
  feedback-loop address when abuse reports arrive without one. Settings are labelled Recommended or
  Optional with a plain explanation.
- **DNS conveniences**: download a domain's records as a BIND zone file to import in one go, hints
  for Cloudflare and Route 53 when the domain is hosted there, and a test that signs a message and
  reports how SPF, DKIM and DMARC would come out at a receiver.
- **Load balancers**: HAProxy PROXY protocol v1/v2 on the mail listeners.
- **Admin console** for mailboxes, quotas, aliases, catchalls, the outbound queue, database-stored
  settings, logs, Prometheus metrics and readiness checks. Settings warn when two services would
  listen on the same address. The queue shows sender, recipient, subject
  and a plain-language reason for each stuck message, and the console says which services are running.
  Removing a mailbox or a domain ends its access, sharing and links and sets its data aside instead
  of destroying it. Two-factor sign-in with recovery codes, and app passwords for scripts and
  Prometheus.
- **Sign-in protection** for the console, webmail and mail apps: limits per address and per account
  that do not lock the account's owner out, connection limits, and client addresses from trusted
  reverse proxies.
- **Webmail** with folders, search, sandboxed HTML rendering, blocked remote images, a light and a
  dark theme, keyboard shortcuts, a warning when a sender's name claims to be an address of yours or
  of a contact (a note for others), the sender's address always in full next to the name, and a layout for phones. Folders, messages, calendar dates and settings have addresses of their own, so
  Back, reload, bookmarks and new tabs work; what was searched for is kept out of them. Calendar
  invitations show as a card with Accept, Maybe and Decline, which stores the event
  and sends the reply as a calendar app would, or **Propose a new time** (iTIP `COUNTER`); the
  organizer gets a card showing the time now and the one proposed, to accept (which moves the event
  and updates every guest) or decline. Cancellations and unverified replies can be applied from the
  card too. A calendar (week, month and agenda), tasks, notes and contacts are edited in webmail and
  synced with phones over CalDAV and CardDAV; inviting guests from webmail sends invitations,
  updates and cancellations. Two-factor sign-in (TOTP with recovery codes) and per-device app
  passwords for mail apps are set up under Security, and webmail can sign in through an
  OpenID Connect provider (single sign-on). Files too large to attach can go as
  expiring download links, and each user can have their own file storage, in webmail and over
  WebDAV for file managers, and phones can sync mail, contacts and calendars, search, and set an out-of-office reply over
  Exchange ActiveSync (all when the
  administrator turns them on). OpenPGP and S/MIME (under
  Encryption) sign, encrypt, verify and decrypt in the browser, with keys kept in the browser or
  locked on the server, as each user chooses; a draft keeps how it is to be protected, and only
  leaves like that; and whoever has a key answers encrypted mail signed and encrypted. Out-of-office replies and mail filters are
  edited in webmail and applied on the server at delivery, so they work in every mail app; filters
  are kept as Sieve, and a hand-written script is shown and edited as text. Composing has a
  rich-text editor (formatting, lists, quotes, links, inline images, cleaned-up pastes from Word or
  Google Docs) that sends HTML with a generated plain-text alternative, a plain-text mode,
  signatures per identity, the browser's spellchecker in a chosen language, address suggestions from
  CardDAV contacts and recent recipients, autosaved drafts that keep their sender, drag-and-drop attachments, undo send
  (ten seconds unless the user chooses otherwise) and send later. Archiving, deleting, moving and
  marking as junk can be undone. Opt-in AI writing suggestions (grey ghost-text continuations, accepted with Tab, and
  rewrites of a selection) come from any OpenAI-compatible endpoint the admin configures, through
  the server so the key stays there.
- **JMAP** (RFC 8620, RFC 8621, RFC 9404, RFC 9425, RFC 9610, and the JMAP Calendars draft) for
  mail clients, served by webmail: mailboxes, email, threads, search, sending, vacation response,
  push, storage limits, blobs, contacts and calendars (the same address books and calendars CardDAV
  and CalDAV sync).
- **Calendars and contacts**: CalDAV and CardDAV (RFC 4791, RFC 6352) with sync-collection, so
  Thunderbird, Apple devices and DAVx⁵ keep calendars and address books in sync, and server-side
  scheduling (RFC 6638): invitations, replies and free-busy between accounts, by email for
  everyone else. Calendars and address books can be shared between accounts, read-only or
  read-write.
- **Operations**: structured JSON logs (in the systemd journal, and in size-limited files the
  console shows), live `rmail_ctl watch`, the history of every message in plain words (the console's Messages page
  and `rmail_ctl messages`: who it was for, where it went, why it was refused, filed in Junk or is
  still waiting), built-in ACME certificates (Let's Encrypt over HTTP or DNS, renewed and
  hot-reloaded), sandboxed systemd units, and `.deb` packages for amd64 and arm64 published on every
  merge.

## Screenshots

| Admin console | Webmail |
| --- | --- |
| ![Mailboxes](site/assets/screenshots/admin-mailboxes.webp) | ![Webmail inbox](site/assets/screenshots/webmail-inbox.webp) |
| ![Settings](site/assets/screenshots/admin-settings.webp) | ![Remote images blocked](site/assets/screenshots/webmail-remote-blocked.webp) |

More on the [screenshots page](https://mnj.github.io/rmail/screenshots.html). To regenerate them
after a UI change, run `scripts/screenshots/capture.sh`. It builds everything, starts a throwaway
demo instance on loopback ports, fills it with sample data and captures both apps with Playwright.
The demo runs in Linux namespaces of its own, where it reaches no other machine and writes nowhere
but in its temporary directory and the output directory.

## Repository layout

- crates/common — shared protocol, storage, settings, HTTP and auth helpers
- crates/smtpd — SMTP/LMTP receiver and authenticated submission (Maildir delivery)
- crates/imapd — IMAP server exposing Maildir
- crates/outbound — outbound relay worker
- crates/queue-manager, crates/queuectl — outbound spool management
- crates/webui — admin console (`rmail_web`) and its React/Vite frontend
- crates/webmail — user-facing webmail server and React/Vite SPA
- design — the colours, sizes and favicon webmail and the admin console share, and the contrast helpers of their tests
- crates/classifier — `rmail_classifier`, optional folder suggestions from local GGUF models (llama.cpp in-process) or hosted providers (OpenRouter, OpenAI, Anthropic, TypeSafe Jev), with per-user consent
- crates/ctl — `rmail_ctl` CLI for accounts, settings, certificates and services
- crates/bench — live performance workloads
- site — the GitHub Pages project site, deployed by `.github/workflows/pages.yml`
- scripts/screenshots — demo instance and Playwright capture for the site's screenshots

## Configuration

The configuration file only needs to bootstrap the storage locations:

```toml
[global]
mail_root = "/opt/rmail/mail"
db_path = "/opt/rmail/config/rmail.db"
```

Everything else (listeners, TLS, SASL mechanisms, rate limits, content filtering, OAuth, DKIM keys,
delivery routes) is stored in the SQLite database and edited in the admin console or with
`rmail_ctl settings`, `rmail_ctl dkim` and `rmail_ctl transport`. Other keys in the file are
ignored. Services pick up changes on restart; the console shows which services are waiting for
one. `scripts/dev-settings.sh` stores the settings of the local test instance (`config/test.toml`).

Set the admin console password with `rmail_ctl admin-password`, or open the console on its loopback
address (`https://localhost:8080`, with a self-signed certificate at first) and create the admin
account in the browser with the code `rmail_ctl setup-code` prints. The setup guide opens after that.

`rmail_ctl` and `rmail_queuectl` use `/etc/rmail/config.toml` when it exists, otherwise
`config/example.toml` in the source tree; `RMAIL_CONFIG` or `--config` names another file. Run with
`sudo`, they work as the user that owns the mail data, so the services can use what they write.

Test TLS certificates for local runs go in config/certs/ (ignored by git); the test suite generates
its own.

Both frontends (webmail and admin console) use Bun:

```bash
cd crates/webmail/frontend   # or crates/webui/frontend
bun install
bun run typecheck
bun run test
bun run build
```

Deployment and packaging guidance lives in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## SMTP standards support

rMail implements an ESMTP receiver and authenticated submission path with
phase-aware `EHLO` extensions. SMTP commands are parsed through bounded
streaming input, transaction and authentication state are validated before
dispatch, and unsupported envelope extensions are rejected rather than
silently accepted. The percentages use the same server-applicable engineering
coverage methodology described in the IMAP section below; they are not formal
certification results.

| RFC | Feature | Estimated compliance | Remaining limitation |
| --- | --- | ---: | --- |
| RFC 5321 | SMTP transport and transactions | 95% | Strict command/reply framing, path grammar (256-octet path limit, extension-aware MAIL/RCPT line limits), Postmaster handling, DATA transparency with strict `<CRLF>.<CRLF>` termination (non-canonical terminators close the connection to prevent SMTP smuggling), nested-MAIL rejection, loop detection (`Received` count and a keyed marker on forwarded copies), `Return-Path` at final delivery, a report to the sender about recipients an accepted message did not reach, a configurable server hostname for greetings, EHLO and trace fields, sequencing, limits, and relay policy are implemented; multi-destination storage is not yet one cross-backend atomic commit and external conformance testing remains. |
| RFC 1869 | ESMTP framework | 95% | EHLO negotiation and extension parameters are implemented; no external conformance certification. |
| RFC 6409 | Message submission | 95% | Authentication, TLS and sender ownership are required; missing `Date` and `Message-ID` are added before signing, and unknown recipients in hosted domains are refused at `RCPT`. |
| RFC 1870 | `SIZE` | 100% | The configured maximum (`security.max_message_bytes`) is advertised and declared or received oversized messages are rejected while preserving stream synchronization. |
| RFC 6152 | `8BITMIME` | 100% | BODY declarations are parsed and retained, undeclared 8-bit content is refused from submission clients and tolerated from other servers, and outbound relay negotiates and declares 8BITMIME. |
| RFC 2920 | `PIPELINING` | 100% | Command pipelining is supported with ordered replies and guarded STARTTLS transitions. |
| RFC 3207 | `STARTTLS` | 95% | A real TLS upgrade, state reset, fresh EHLO requirement, timeout, and plaintext-pipelining rejection are integration-tested; external conformance testing remains. |
| RFC 10024 / RFC 9954 | Hybrid post-quantum key exchange in TLS 1.3 | 90% | `X25519MLKEM768` on every TLS service, in rMail's own HTTPS requests, and for outgoing mail when the system's OpenSSL has it (3.5 or newer). The two other groups, with P-256 and P-384, are not offered by the services. Without it on the other side, X25519, P-256 or P-384 is used as before. |
| RFC 4954 | SMTP AUTH | 95% | Configurable TLS-gated mechanisms, strict grammar, initial responses, bounded continuations, cancellation, state restrictions, the `AUTH=` MAIL parameter, and enhanced replies are implemented; external conformance testing remains. |
| RFC 4616 | SASL `PLAIN` | 100% | Initial and continuation forms, authzid policy, UTF-8 validation, and shared credential verification are implemented under TLS. |
| RFC 5802 / RFC 7677 | `SCRAM-SHA-256` and `SCRAM-SHA-256-PLUS` | 100% | Strict SCRAM grammar, stored verifiers, `y`-flag downgrade detection when -PLUS is offered, fake challenges for unknown users, client proof validation, and server-final data are implemented and integration-tested. -PLUS supports `tls-server-end-point` (RFC 5929) and `tls-exporter` on TLS 1.3 (RFC 9266). |
| RFC 6531 | `SMTPUTF8` | 100% | UTF-8 envelope use is declaration-gated, as are UTF-8 headers in submitted mail; undeclared 8-bit headers from other servers are stored as they are and encoded (RFC 2047) in forwarded copies, outbound relay negotiates and declares SMTPUTF8, and internationalized envelope domains are canonicalized to IDNA A-labels at persistence, routing, DNS, and authentication boundaries. RFC 6531 does not require downgrade support. |
| RFC 5890 / RFC 5891 | IDNA2008 domain handling | 95% | SMTP envelope domains, mailbox/alias/catchall identities, outbound DNS routes, and SPF/DKIM/DMARC alignment inputs share validated U-label-to-A-label canonicalization with DNS length checks; broad multilingual interoperability corpus testing remains. |
| RFC 3463 / RFC 2034 | Enhanced status codes | 100% | `ENHANCEDSTATUSCODES` is advertised and command, transaction, policy, delivery, TLS, and authentication replies carry class-appropriate enhanced codes. |
| RFC 2033 | LMTP | 95% | `LHLO` and per-recipient DATA replies over a dedicated local listener that never authenticates or relays; no external conformance testing. |
| RFC 8314 | Implicit TLS submission (port 465) | 100% | SMTPS listeners run TLS from the first byte; STARTTLS is not offered inside them. |
| RFC 9422 | `LIMITS` | 100% | `RCPTMAX` advertises the per-transaction recipient limit already enforced at RCPT; the relay honors a next hop's `MAILMAX` by closing pooled sessions that reached it. rMail sets no `MAILMAX` or `RCPTDOMAINMAX` of its own. |
| RFC 3848 | Received trace protocol identifiers | 100% | Generated trace fields distinguish SMTP, ESMTP, TLS, and authenticated submission with the appropriate protocol token. |
| SRS (draft) | Sender Rewriting Scheme | 100% | With `security.srs_domain`, forwarded mail gets an `SRS0`/`SRS1` envelope sender keyed with a generated secret; bounces to it within 21 days are verified and returned to the original sender. Hosted and null senders are not rewritten. Mail that would leave with a domain this server sends for, by an author in it, is forwarded only with a DKIM or SPF proof. |
| RFC 3461 | Delivery Status Notifications | 95% | `DSN`, `RET`, `ENVID`, `NOTIFY`, and `ORCPT` are implemented with private queue metadata and loop-safe success/failure reports. For clients that did not authenticate, whose envelope sender may be forged, `NOTIFY=SUCCESS` is not honored and reports return headers only whatever `RET` asked for. |
| RFC 8689 | `REQUIRETLS` | 100% | Advertised and accepted only on TLS sessions; submission, durable queue metadata, relay advertisement checks, and downgrade-resistant TLS enforcement are implemented. Reports about such messages return headers only and need TLS themselves. |
| RFC 4865 | `FUTURERELEASE` | 90% | Offered on submission when a loopback submission listener exists. `HOLDFOR`/`HOLDUNTIL` (up to 30 days) hold the message; the outbound worker submits it again as the sender at the release time, so recipients, limits, signing and filters apply then. A refusal at release leaves a notice in the sender's inbox. Cannot be combined with `REQUIRETLS`; DSN parameters are not carried to the release. |
| RFC 6710 | `MT-PRIORITY` | 90% | Advertised as `MT-PRIORITY MIXER` on the inbound and submission services. Values are mapped onto the MIXER levels (-4 non-urgent, 0 normal, 4 urgent, rounding up) and a changed value is answered with `250 2.3.6 <new>`. Only authenticated clients may raise priority; unauthenticated inbound clients may only lower it. The priority orders the outbound queue, is kept through aliases, forwarding and Sieve redirects, applies to generated DSNs, is recorded in a Received `PRIORITY` clause and relayed to next hops that advertise the extension. Held (`FUTURERELEASE`) messages are released at normal priority; the `MT-Priority` header tunneling of RFC 6758 is not implemented. |
| RFC 2852 | `DELIVERBY` | 90% | `DELIVERBY 60` on the inbound and submission services. `BY=<seconds>;R` below 60 seconds is refused with 555, zero or negative R times with 501; N times may be negative. The deadline is kept in the queue: retries are brought forward to it, a passed `R` deadline stops delivery with a 5.4.7 failure DSN, a passed `N` deadline sends one 4.4.7 delay DSN and delivery continues; DSNs carry `Deliver-By-Date`. Next hops that advertise DELIVERBY get the remaining time; `R` mail is never relayed to one that does not (or whose minimum exceeds the time left), and `N` or `T` hand-offs to such hops produce a relayed DSN. Cannot be combined with `FUTURERELEASE`. |
| RFC 1985 | `ETRN` | 90% | Inbound service only. `ETRN <domain>` and `ETRN @<domain>` (the domain and its subdomains, at least two labels) make queued mail for that node due now; the outbound worker starts the run within seconds. Hosted domains and `#queue` names are refused with 459. Unauthenticated clients always get 250 so the queue's contents are not disclosed; authenticated clients get 251/253 with the count. Rate-limited to 5 per client per minute (458) and one run per node every 5 minutes; rMail has no backup-MX domains, so ETRN only shortens retry waits for mail it already holds. |
| RFC 3030 | `CHUNKING`/`BINARYMIME` | 95% | Both extensions are advertised together. The receiver supports exact-octet, multi-command BDAT transactions, LAST and zero-length chunks, cumulative SIZE enforcement, dropping the data of every refused chunk (the session ends when its size is unknown or far too large), DATA/BDAT state exclusion, and BODY=BINARYMIME validation. Relay capability negotiation selects binary-safe BDAT and requires both extensions for binary content; external conformance corpus testing remains. |
| RFC 4468 | `BURL imap` | 90% | Submission only: bare `BURL` before AUTH, `BURL imap` after. Resolves URLAUTH URLs to this server's own store directly (no IMAP connection), for `submit+<authenticated user>` and `authuser` URLs; BURL and BDAT chunks mix freely and the content passes the same From, size, rate, scanner and quota checks as DATA/BDAT. Plain IMAP URLs and other servers' URLs get `554 5.7.8` (no trust relationships); a failed fetch fails the transaction. 8-bit content is not down-converted. |
| RFC 7208 | SPF receiver checks | 85% | SPF evaluation and result accounting are implemented; broad DNS/interoperability corpus validation remains. |
| RFC 6376 / RFC 8301 | DKIM verification | 85% | DKIM verification and result accounting are implemented, and **signatures with `rsa-sha1` do not count** (RFC 8301 section 3.1; mail signed with nothing else is unsigned mail, also for `p=reject`). Nor do signatures of an RSA key below 1024 bits or of an Ed25519 key that fits any signature, those with a tag given twice, a required one missing or an `i=` outside `d=` (sections 3.2, 3.5 and 6.1.1), those with a key that is not for mail (`s=`) or not for SHA-256 (`h=`), or those that cover only a part of the body (`l=`), do not name the `From` field (section 5.4), or name a field there may be one of (`From`, `Subject`, `Date`, `Reply-To`, `Content-Type`, `Content-Transfer-Encoding`) fewer times than the message has it (section 8.15; copies with the same value are no difference). Of a repeated field, webmail, IMAP `ENVELOPE` and JMAP show the last one, which is the one a signature covers. At most 10 signatures of a message are checked, those of the author's domain first. Body canonicalization is compared with a second implementation over many generated messages; exhaustive algorithm/canonicalization corpus validation remains. |
| RFC 7489 / RFC 6591 | DMARC policy and reports | 90% | Alignment, policy outcomes, quarantine and optional rejection are implemented. DNS failures that leave a result open defer the message, repeated `From` headers are refused (over LMTP filed as junk, with the result `permerror`), and with authors in several domains the strictest result counts. Every unauthenticated inbound evaluation for a domain that asks for reports is recorded for aggregate (`rua`) reports, and opt-in failure reports (`security.dmarc_failure_reports`, honoring `fo` and `ruf` size limits) carry the headers but never the body, at most 10 per domain per hour. External report destinations must authorize themselves (section 7.1); organizational domains are approximated without a public suffix list. Aggregate reports received about hosted domains (gzip, zip or plain XML) are parsed within size limits and their totals kept for 180 days; only reports that pass DMARC themselves count. |
| RFC 5965 / RFC 6650 / RFC 6591 | Abuse feedback reports (ARF), receiving | 80% | Mail to the addresses in `security.feedback_addresses` is delivered as usual and, when it is a `multipart/report; report-type=feedback-report`, parsed (feedback type, Incidents, Original-Mail-From, Source-IP, Auth-Failure, and the original message or its headers) within size and field limits. Each report is stored once (by Message-ID) for 180 days and tied to the local account or domain that sent the reported mail via Original-Mail-From, Return-Path, Sender, From and DKIM `i=`/`d=`. Reports that fail DMARC are kept but marked unverified and do not count toward the per-account 24-hour complaint warning. Shown in the admin console (Delivery), `rmail_ctl feedback` and `rmail_feedback_reports_total`. Generating reports is not implemented. |
| RFC 8601 | `Authentication-Results` | 90% | Added at final delivery with DKIM (per signature), SPF, DMARC and ARC results; incoming headers under this server's own name are removed. |
| RFC 8617 | ARC verification and sealing | 85% | Inbound ARC chains of up to 50 sets are verified, with the rules for DKIM signatures and keys, and forwarded mail (aliases, catchalls) is sealed once per message; sealing uses `rsa-sha256` keys only. |
| RFC 3464 / RFC 6522 | DSN message format | 95% | Success, delay, and failure reports from the receiver and the relay are `multipart/report` with `message/delivery-status`; reports from the relay return headers as `text/rfc822-headers`, carry a Message-ID and are DKIM signed. Corpus testing against other MTAs' parsers remains. |
| RFC 5782 | DNSBL client | 90% | Unauthenticated inbound clients are checked against configured blocklists with cached results; lookups fail open on timeouts. IPv6 lookups follow the RFC's nibble format; per-list return-code filtering is basic. |

Greylisting (RFC 6647 practice, persisted to SQLite) and rspamd greylist verdicts defer unknown
senders with `451 4.7.1`; it is not an RFC requirement and has no compliance figure.

Without authentication, port 25 accepts mail only for local mailboxes, aliases and catchalls.
The part before the `@` of an address of this server has no case, for mail and for signing in; that
of an address elsewhere is passed on as it was written.
A client that authenticates there is held to the submission rules (its own envelope sender,
From alignment when required, and the sending caps).

SMTP AUTH mechanisms are configured independently with
`security.smtp_sasl_mechanisms`. `OAUTHBEARER` and `XOAUTH2` can be enabled when
an OAuth token-introspection authority is configured under `security.oauth`.

## Outbound relay and DNS publishing support

The relay (`rmail_outbound`) delivers queued mail to remote MX hosts, and the admin console
publishes the HTTP and DNS material other servers and clients look up. Percentages use the same
methodology as the tables above.

| RFC | Feature | Estimated compliance | Remaining limitation |
| --- | --- | ---: | --- |
| RFC 5321 | SMTP client | 90% | MX preference ordering, implicit-MX fallback only when no MX exists, a host's IPv4 and IPv6 addresses tried in turn, retries for a configurable time (5 days by default), the command timeouts of section 4.5.3.2, a permanent failure for recipient domains that do not exist (never for DNS errors), EHLO with a configured FQDN, connection reuse, transient/permanent reply classification, and delivery routes (smarthost or per-domain relay with AUTH PLAIN only over TLS with a verified certificate) are implemented. Opportunistic STARTTLS accepts any certificate (RFC 7435), and falls back to plaintext when TLS fails unless DANE, MTA-STS, REQUIRETLS or relay credentials demand it. With `PIPELINING` (RFC 2920), MAIL and RCPT go out as one group. |
| RFC 7505 | Null MX | 100% | A domain publishing `MX 0 .` fails immediately with a permanent error and a failure DSN. |
| RFC 3461 | DSN client parameters | 100% | `RET`, `ENVID`, `NOTIFY` and `ORCPT` are passed on when the next hop advertises `DSN`, which then owns success reports; a next hop without DSN gets an `Action: relayed` report naming the Remote-MTA. Delay and failure reports are generated locally. |
| RFC 6152 / RFC 6531 / RFC 3030 | `8BITMIME`, `SMTPUTF8`, `CHUNKING`/`BINARYMIME` | 95% | Declared when the next hop advertises them; BDAT is used when CHUNKING is offered and binary content requires both extensions. No 8-bit-to-7-bit downgrade. |
| RFC 8689 | `REQUIRETLS` (client) | 95% | Messages marked REQUIRETLS are delivered only over verified TLS to a host advertising REQUIRETLS, and bounce otherwise. |
| RFC 8461 | MTA-STS (sending) | 90% | Policies are fetched over HTTPS, size-bounded and cached; `enforce` requires a matching MX and verified TLS, `testing` logs mismatches and delivers. When an enforced policy stops a delivery, the policy id in DNS is checked again and a changed policy applied. Cache is in memory, so policies are refetched after a restart. |
| RFC 8461 | MTA-STS (publishing) | 95% | `mta-sts.<domain>/.well-known/mta-sts.txt` is served from the admin console's HTTP listener with a content-derived `_mta-sts` policy id. |
| RFC 8460 | SMTP TLS reporting | 95% | Delivery TLS successes and failures are aggregated per policy domain (`sts` and `tlsa`) and sent daily as gzipped JSON (`application/tlsrpt+gzip`), by mail to `mailto:` targets and by HTTPS POST to `https:` targets. Reports name the applied policy, and mailed reports are DKIM signed when the server's domain has a key. |
| RFC 7672 | DANE for SMTP | 85% | Opt-in with `security.dane_enabled`. DNSSEC status comes from the AD bit of a validating recursive resolver. DANE-TA(2) and DANE-EE(3) are verified, unusable-only TLSA RRsets make TLS mandatory, failed TLSA lookups rule the host out, and DANE takes precedence over MTA-STS. MX hosts behind CNAMEs use the original name as TLSA base. |
| RFC 6376 / RFC 8463 | DKIM signing | 100% | Every key of a sender domain signs, so RSA (`rsa-sha256`) and Ed25519 (`ed25519-sha256`) signatures go out side by side. Fields that a message has one of are named once more than it has them (section 8.15), so a second one added on the way breaks the signature. Reply, thread and unsubscribe headers are signed when present, so one-click unsubscribe (RFC 8058) works. Forwarded mail is signed only when a DKIM signature proved its sender. Keys live in the database. |
| RFC 6186 | SRV service discovery | 90% | One IMAP and one submission SRV record (`_imaps`/`_submissions` when implicit TLS listeners exist, otherwise `_imap`/`_submission`) are included in the suggested DNS records; the opposite variant is not offered, and records are suggestions the operator must publish. |
| RFC 8314 | Implicit TLS preference | 100% | Autoconfig, autodiscover and SRV suggestions prefer implicit TLS (465/993) when those listeners exist. |
| RFC 1939 / RFC 2449 / RFC 5034 | POP3 | 95% | USER/PASS, AUTH PLAIN, CAPA, UIDL, TOP and STLS (RFC 2595) on the INBOX, with exclusive access per account. |
| RFC 5228 | Sieve | 95% | At local delivery, with `fileinto`, `envelope`, `copy` (RFC 3894), `relational` (RFC 5231) and the extensions below. Encoded words in headers are decoded. Scripts are limited (1 MiB, 4 redirects, 64 actions, and how much text one run compares), and a script that fails leaves the message in the inbox. `encoded-character`, `include` (RFC 6609), `editheader` (RFC 5293), `environment` (RFC 5183), `enotify` and `regex` are not implemented. |
| RFC 5173 | Sieve `body` | 95% | `:raw`, `:content` and `:text` on decoded text converted to UTF-8; attached messages are searched too. |
| RFC 5229 | Sieve `variables` | 100% | `set` with every modifier, `string`, and match variables up to `${99}`. A value holds 4096 characters. |
| RFC 5230 | Sieve `vacation` | 95% | One reply per sender and period, 7 days unless the script says otherwise. `:seconds` (RFC 6131) is not implemented. |
| RFC 5232 | Sieve `imap4flags` | 100% | `setflag`, `addflag`, `removeflag`, `hasflag` and `:flags`, with flag lists in variables. |
| RFC 5233 | Sieve `subaddress` | 90% | `:user` and `:detail`, separated by `+`. `envelope "to"` is the address the sender used; the server accepts `user+detail` addresses only through an alias or catchall. |
| RFC 5260 | Sieve `date` and `index` | 100% | `date`, `currentdate`, `:zone`, `:originalzone`, `:index` and `:last`. |
| RFC 5429 | Sieve `reject` and `ereject` | 95% | The refusal is the reply to the message, or the recipient's own reply over LMTP. When other recipients accepted it, an authenticated sender gets a report; for anyone else a report would be backscatter, so the message is kept in the inbox. |
| RFC 5490 | Sieve `mailbox` | 90% | `mailboxexists` and `fileinto :create`; `fileinto` creates missing folders either way. `mboxmetadata` and `servermetadata` are not implemented. |
| RFC 7352 | Sieve `duplicate` | 100% | IDs are remembered per account for 7 days unless the script says otherwise, 90 days at most, and 10,000 at a time. |
| RFC 8579 | Sieve `special-use` | 100% | `specialuse_exists` and `fileinto :specialuse`; a folder it creates gets the attribute. |
| RFC 5804 | ManageSieve | 95% | Script upload, activation, CHECKSCRIPT and STARTTLS; SASL PLAIN only. |
| HAProxy spec | PROXY protocol v1/v2 | 100% | Connections from `security.proxy_protocol_trusted_networks` must start with a PROXY header; others are never parsed for one. |
| RFC 8555 | ACME certificates | 95% | `http-01` and `dns-01` challenges, optional External Account Binding, renewal, and hot reload are implemented. |

Thunderbird autoconfig (`config-v1.1.xml`) and Outlook POX autodiscover are served for
`autoconfig.<domain>` and `autodiscover.<domain>`. They are vendor formats, not RFCs.

## Not yet supported

- **IMAP `UTF8=ONLY`** (RFC 6855, deliberately: it locks out non-UTF-8 clients) and
  `URLAUTH=BINARY` (RFC 5524).
- **Sending ARF complaint reports** (RFC 5965/RFC 6650) when local users mark mail as junk;
  received feedback-loop reports are supported.

## IMAP standards support

rMail advertises `IMAP4rev1` and `IMAP4rev2` and implements the core mailbox, message, search,
state-transition, literal, and response behavior required by RFC 3501. Its IMAP
implementation also includes the extensions listed below. Capabilities are
phase-aware: authentication mechanisms, `STARTTLS`, and post-authentication
extensions are advertised only when they are usable in the current session.

The percentages are engineering coverage estimates, not certification results.
They measure implemented and automated-tested server-side requirements that are
applicable to rMail; client-only requirements and optional behavior outside the
advertised capability are excluded. A value below 100% identifies known scope
or conformance-validation gaps.

| RFC | Feature | Estimated compliance | Remaining limitation |
| --- | --- | ---: | --- |
| RFC 3501 | IMAP4rev1 core | 95% | Includes sequence-number stability: EXPUNGE is never sent during FETCH, STORE or SEARCH, and messages expunged by other sessions keep their slot (`EXPUNGEISSUED`) until the next allowed point; an inactivity autologout (3 minutes before login, 30 minutes after, including IDLE) is enforced. Sequence numbers follow UID order in every session. `BODY[...]` returns the stored octets whatever the charset; ENVELOPE and BODYSTRUCTURE give unfolded values, address groups and quoted names as sent. SEARCH matches header fields both as written and unfolded with encoded words decoded; `BODY` and `TEXT` do not decode transfer encodings. Messages are taken apart up to 20 levels and 10,000 parts. ENVELOPE and BODYSTRUCTURE are made from the first 256 KB of a header and at most 100 parameters per field, and leave out what is beyond; `BODY[HEADER]` is always complete. Search programs may nest 256 levels (`BAD` beyond). No formal protocol test-suite certification or exhaustive live-client matrix yet. |
| RFC 9051 | IMAP4rev2 core | 90% | Dual-advertised; after `ENABLE IMAP4rev2` the session uses UTF-8, omits `RECENT`/`\Recent`, answers SEARCH with ESEARCH, and includes the mailbox LIST line in SELECT. `STATUS DELETED` is supported, and RENAME returns LIST responses with `OLDNAME` for the renamed mailbox and its children. No external rev2 conformance certification yet. |
| RFC 2595 | IMAP `STARTTLS` and `LOGINDISABLED` | 95% | A real TLS upgrade and resumed IMAP session are integration-tested, but not yet against an external conformance harness. |
| RFC 2177 | `IDLE` | 100% | Implemented with mailbox synchronization, keepalives, fragmented `DONE`, and bounded input. |
| RFC 2342 | `NAMESPACE` | 100% | The personal namespace and an `Other Users/` namespace holding mailboxes other accounts share with the user. |
| RFC 4314 | `ACL` and `RIGHTS=kxte` | 90% | `SETACL` (with `+`/`-` changes), `DELETEACL`, `GETACL`, `LISTRIGHTS` and `MYRIGHTS`. Every command checks the rights it needs; a mailbox the user may neither list nor read answers like a missing one. Grants follow a RENAME and are inherited by child mailboxes created inside a shared one. Identifiers are accounts on the server only: no `anyone`, no negative rights; `p` is recorded but unused. Flags, including `\Seen`, are shared by everyone with access. METADATA, NOTIFY and REPLACE work within the user's own account only. |
| RFC 2971 | `ID` | 100% | Includes strict argument and size validation. |
| RFC 4315 | `UIDPLUS` | 100% | `APPENDUID`, `COPYUID`, and `UID EXPUNGE` are implemented. |
| RFC 3502 | `MULTIAPPEND` | 100% | Streamed literal and CATENATE messages publish atomically with ordered `APPENDUID` sets and rollback on any failure. |
| RFC 5161 | `ENABLE` | 100% | Enabled features are tracked per session and validated. |
| RFC 5256 | `SORT` and `THREAD` | 90% | Advertised algorithms are implemented; international collation coverage is not exhaustive. |
| RFC 4731 | `ESEARCH` | 95% | Core and UID result forms are implemented; no external conformance certification. |
| RFC 5182 | `SEARCHRES` | 100% | Saved search results and `$` sequence-set use are implemented. |
| RFC 9394 | `PARTIAL` | 100% | `SEARCH`/`UID SEARCH RETURN (PARTIAL first:last)` pages ESEARCH results, counting from the end for negative ranges and answering `NIL` for a page past the results; it combines with `MIN`/`MAX`/`COUNT` and saves `$` as RFC 9394 Table 1 specifies. The `UID FETCH` `PARTIAL` modifier picks the page before `CHANGEDSINCE` filters it. |
| RFC 5032 | `WITHIN` | 100% | `OLDER` and `YOUNGER` search keys are implemented. |
| RFC 5258 | `LIST-EXTENDED` | 95% | Selection/return options and hierarchy attributes are implemented; exotic namespace combinations are not applicable. |
| RFC 5819 | `LIST-STATUS` | 100% | STATUS return data is supported in extended LIST responses. |
| RFC 6154 | `SPECIAL-USE` and `CREATE-SPECIAL-USE` | 100% | Discovery, requested special-use mailbox attributes, and CREATE with `USE` are implemented. |
| RFC 7162 | `CONDSTORE` and `QRESYNC` | 90% | Mod-sequences, `CHANGEDSINCE`, `UNCHANGEDSINCE`, `VANISHED`, QRESYNC SELECT, implicit CONDSTORE enabling, and UID/MODSEQ in every untagged FETCH are implemented; no multi-server replication validation. |
| RFC 6851 | `MOVE` | 100% | Sequence and UID forms include UIDPLUS response data. |
| RFC 6855 | `UTF8=ACCEPT` | 85% | UTF-8 mailbox/message operation is implemented, with `APPEND` data as `UTF8 (~{n}` and the closing parenthesis after the message; `UTF8=ONLY` is not advertised or implemented. |
| RFC 3516 | `BINARY` | 95% | Binary FETCH sections and sizes are implemented; exhaustive MIME corpus validation remains. |
| RFC 4466 | Collected extension grammar | 95% | Extension argument/response forms used by advertised capabilities are implemented. |
| RFC 4469 | `CATENATE` | 100% | Streaming `TEXT`, relative same-session message/section `URL`, URL literals, `BADURL`, `TOOBIG`, and `APPENDUID` are implemented. |
| RFC 4467 | `URLAUTH` | 90% | `GENURLAUTH`, `URLFETCH`, `RESETKEY` and `URLMECH`, with the `INTERNAL` mechanism (HMAC-SHA256 under a random per-user, per-mailbox key, checked in constant time). URLs must name this server (`global.hostname`, ACME names or certificate names), the generating user, and a message the user can read in their own or a shared mailbox; read rights are checked again at every fetch. `submit+`, `user+` and `authuser` access with `;EXPIRE=`; `anonymous` is refused. `submit+` URLs are honored only by rMail's own submission service, never by URLFETCH. Sections are part numbers with `HEADER`/`TEXT`/`MIME`; `HEADER.FIELDS` is not supported in URLs, and content containing NUL is returned as NIL. |
| RFC 8970 | `PREVIEW` | 100% | MIME-aware UTF-8 previews and the `LAZY` priority modifier are implemented with bounded output. |
| RFC 9208 | `QUOTA` | 95% | `QUOTA=RES-STORAGE`, account-wide STORAGE limits, GETQUOTA/GETQUOTAROOT, `STATUS DELETED-STORAGE`, atomic APPEND/COPY and SMTP enforcement, and `OVERQUOTA` are implemented; unlimited accounts have no quota root. Users cannot change limits, so `QUOTASET` is not offered. |
| RFC 3348 | `CHILDREN` | 100% | `\HasChildren`/`\HasNoChildren` are returned in LIST responses. |
| RFC 3691 | `UNSELECT` | 100% | Closes the mailbox without expunging. |
| RFC 8438 | `STATUS=SIZE` | 100% | `STATUS (SIZE)` returns the mailbox size in octets. |
| RFC 8514 | `SAVEDATE` | 100% | `FETCH SAVEDATE` and the `SAVEDBEFORE`, `SAVEDON`, `SAVEDSINCE` and `SAVEDATESUPPORTED` search keys use the time the message was stored. |
| RFC 5957 | `SORT=DISPLAY` | 100% | `DISPLAYFROM` and `DISPLAYTO` sort on the display name, or the address when there is none. |
| RFC 9590 | `LIST-METADATA` | 100% | `LIST ... RETURN (METADATA (...))` follows each mailbox with its requested entries, NIL when unset. |
| RFC 9585 | `INPROGRESS` | 90% | SEARCH, SORT, THREAD, STORE, COPY and MOVE send keepalives every 10 seconds; progress is not counted (both details NIL, which the RFC allows). |
| RFC 9738 | `MESSAGELIMIT` (Experimental) | 90% | Opt-in with `security.imap_message_limit`. FETCH, STORE, SEARCH, MOVE and UID EXPUNGE handle the newest messages and name where to continue; COPY, MULTIAPPEND and oversized PARTIAL pages are refused. `SAVELIMIT` is not offered. |
| draft-ietf-extra-imap-thread-refs | `THREAD=REFS` | 90% | Implemented alongside `ORDEREDSUBJECT` and `REFERENCES`; tracks a draft, not a published RFC. |
| RFC 2088 / RFC 7888 | `LITERAL+` / `LITERAL-` | 100% | Synchronizing and bounded non-synchronizing literals are implemented. The literals of a command may have 64 KiB together, those of `SETMETADATA` 1 MiB and messages their own limit. The data of a refused command is read and dropped, never taken for commands; beyond a limit on size and time the connection ends. |
| RFC 4978 | `COMPRESS=DEFLATE` | 100% | Compression negotiation and post-negotiation command transport are implemented. |
| RFC 4959 | SASL initial response | 100% | Initial, empty, continuation, and cancellation responses are supported. |
| RFC 4616 | SASL `PLAIN` | 100% | Available only under the configured encrypted-transport policy. |
| RFC 5802 / RFC 7677 | `SCRAM-SHA-256` | 100% | Includes stored SCRAM credentials, verifier checks, `y`-flag downgrade detection, and fake challenges for unknown users. |
| RFC 5929 / RFC 9266 | `SCRAM-SHA-256-PLUS` channel binding | 100% | Supports `tls-server-end-point`, and `tls-exporter` on TLS 1.3. |
| RFC 4013 | SASLprep | 100% | Usernames and SCRAM passwords are prepared with full SASLprep (mapping, NFKC, prohibited characters, bidi checks). |
| RFC 7889 | `APPENDLIMIT` | 100% | The server-wide APPEND size limit, which follows `security.max_message_bytes`, is advertised. |
| RFC 8474 | `OBJECTID` | 95% | Permanent `MAILBOXID` (kept across RENAME) and `EMAILID` (kept across COPY and MOVE) come from random IDs stored in the index, never reused. They are reported by CREATE, SELECT/EXAMINE, STATUS, LIST-STATUS and FETCH, and `SEARCH EMAILID` works. `THREADID` is the email's JMAP thread (Message-ID, In-Reply-To and References), the same ID JMAP clients see; `SEARCH THREADID` works in SEARCH but matches nothing inside SORT and THREAD. |
| RFC 5464 | `METADATA` | 90% | `GETMETADATA` (with `MAXSIZE`/`LONGENTRIES` and `DEPTH`) and atomic `SETMETADATA` for server (`""`) and mailbox entries under `/private` and `/shared`. Entries are stored in the account index, follow a mailbox across RENAME and are removed with it. Limits: 64 KiB per value (`MAXSIZE`) and 512 entries per account (`TOOMANY`); `/shared/admin` is read-only. Values must be UTF-8 text (no `literal8`); unsolicited METADATA change notifications are sent only through `NOTIFY`. |
| RFC 5465 | `NOTIFY` | 85% | `NOTIFY SET [STATUS]` and `NOTIFY NONE` with the `SELECTED`, `SELECTED-DELAYED`, `INBOXES`, `PERSONAL`, `SUBSCRIBED`, `SUBTREE` and `MAILBOXES` filters. Events: `MessageNew` (with fetch attributes for the selected mailbox), `MessageExpunge`, `FlagChange`, `MailboxName`, `SubscriptionChange`, `MailboxMetadataChange` and `ServerMetadataChange`; `AnnotationChange` is refused with `BADEVENT`. Changes are found by polling storage between commands and during IDLE (every second for the selected mailbox, every two seconds for the others), so they arrive with that delay; the session's own changes are reported too. More than 1000 changes in one scan end notifications with `NOTIFICATIONOVERFLOW`. |
| RFC 9586 | `UIDONLY` | 100% | After `ENABLE UIDONLY`, FETCH, STORE, SEARCH, SORT, THREAD, COPY and MOVE, a sequence-set search key in the UID forms, and the QRESYNC message sequence match data are refused with `BAD [UIDREQUIRED]`. Message data goes out as `UIDFETCH` and expunges as `VANISHED` in command responses, unsolicited updates, IDLE and NOTIFY; SELECT leaves out the sequence-numbered `UNSEEN` code. |
| RFC 5267 | `ESORT`, `CONTEXT=SEARCH` and `CONTEXT=SORT` | 90% | `SORT`/`UID SORT RETURN (...)` answers with ESEARCH in sort order (`MIN`/`MAX` are the first and last sorted results; `SAVE` works as for SEARCH). `CONTEXT` (a hint) and `UPDATE` are accepted by SEARCH and SORT, and SORT also takes RFC 9394 `PARTIAL` (paging by sort position); `CANCELUPDATE` ends updates. Updating contexts send `ADDTO`/`REMOVEFROM` (with context positions for SORT, position 0 for SEARCH) whenever the session's view changes: its own STORE/EXPUNGE/MOVE, synchronization before commands, IDLE and NOTIFY. `REMOVEFROM` precedes the causing `EXPUNGE` and `ADDTO` follows `EXISTS`. Message numbers and `$` in the search program are resolved when the command runs. Up to 16 contexts per session (then `NO [NOUPDATE]`); they end when the mailbox is deselected. Time-relative keys (`YOUNGER`, `OLDER`) are re-evaluated only when a message changes, and other sessions' changes are seen only when the session synchronizes (between commands, during IDLE, or on NOTIFY polls). |
| RFC 8437 | `UNAUTHENTICATE` | 100% | Returns the session to the not-authenticated state while keeping TLS and compression. |
| RFC 8508 | `REPLACE` | 95% | `REPLACE` and `UID REPLACE` store the new message and expunge the old one in one index transaction, so a failed append leaves the old message in place. The message takes the same forms as APPEND (flags, date-time, synchronizing and non-synchronizing literals, `literal8`/UTF8, `CATENATE`, `APPENDLIMIT`/`TOOBIG`). Replies follow MOVE: `OK [APPENDUID]`, `EXISTS` when the target is the selected mailbox, then `EXPUNGE` or `VANISHED` (QRESYNC). A missing target gets `TRYCREATE`, a read-only mailbox `READ-ONLY`. The UTF8 data item uses the same framing as APPEND (closing parenthesis on the command line). |

IMAP4rev2 is dual-advertised with IMAP4rev1 for compatibility; clients enable
rev2 UTF-8 behavior with `ENABLE IMAP4rev2`. OAuth mechanisms can be enabled
with a configured token-introspection authority. The
deprecated draft `SNIPPET=FUZZY` dialect is available as a compatibility alias
for RFC 8970 previews. RFC 3502 `MULTIAPPEND` provides atomic streamed batch appends and
ordered `APPENDUID` sets. RFC 8970 `PREVIEW`, including its `LAZY` priority
modifier, is supported.

## JMAP standards support

Webmail serves JMAP next to its own API, on the same listener: the session resource at
`/.well-known/jmap`, requests at `/jmap/api/`. Clients sign in with HTTP Basic (the account
address and password) or, with OAuth introspection configured, a Bearer token. The suggested DNS
records include `_jmap._tcp` for discovery.

| RFC | Feature | Estimated compliance | Remaining limitation |
| --- | --- | ---: | --- |
| RFC 8620 | JMAP core | 90% | Session resource, `Core/echo`, result references (with `*`), creation ids across calls, request and method errors, blob upload and download, and push over an event source (with `ping` and `closeafter`). State strings come from a per-account change log, so `/changes` sees every change, whatever made it (IMAP, delivery, webmail, Sieve). `/queryChanges` always answers `cannotCalculateChanges` and clients query again. Push subscriptions (`PushSubscription`, web push) and `Blob/copy` are not implemented. Destroyed objects are remembered for 60 days; older states must resynchronize. The result references of one request copy at most 10 MiB, its answers take up at most about twice the largest upload, a list of properties has at most 256 names, a sort 16 comparators and a filter 64 KiB. |
| RFC 8621 | JMAP mail and submission | 90% | `Mailbox`, `Email`, `Thread`, `SearchSnippet`, `Identity` and `EmailSubmission` with their `get`, `changes`, `query` and `set` methods, plus `Email/import`, `Email/copy` and `Email/parse`. Emails with one EMAILID in several folders are one Email, keywords are the IMAP flags, threads follow Message-ID, In-Reply-To and References. Mail goes through the submission service; with `HOLDUNTIL`/`HOLDFOR` in the envelope (up to `maxDelayedSend`, 30 days) it is held and stays `pending`, cancellable by setting `undoStatus` to `canceled`, until it is released. Delivery status is what that service reports, not later DSNs. `VacationResponse` (RFC 8621 section 8) is answered at delivery next to the account's own Sieve script, with Sieve vacation's rules (one reply per sender per week, none to lists or automated mail). Mailbox `sortOrder` follows the role and is not stored. Shared mailboxes (RFC 4314 grants) appear as one more account per owner, limited to the user's rights. |
| RFC 9404 | JMAP Blob management | 95% | `Blob/upload` puts blobs together from text, base64 and ranges of other blobs; `Blob/get` returns ranges as text or base64, sizes and digests (`sha-256`, `sha`); `Blob/lookup` finds the `Mailbox`, `Thread` and `Email` objects a message or one of its parts is in. New blobs are kept like uploads, for a day and only for the user who made them. Ids of somebody else's blobs are answered like ids that do not exist. A blob is made of at most 64 sources and is no larger than an upload (`maxSizeBlobSet`). One request creates at most 1000 blobs, is answered with at most 10 MiB of data, and reads at most twice the largest upload; what goes beyond is refused with `requestTooLarge`, or `rateLimit` for a blob to create. |
| RFC 9425 | JMAP for Quotas | 95% | `Quota/get`, `changes`, `query` and `queryChanges`, and push. The account's storage limit is one `Quota` in octets for `Email`, with the numbers IMAP `QUOTA` gives; its `warnLimit` is where the admin console calls a mailbox nearly full. An account without a limit has no `Quota`, and the limit of a shared account is not shown. |
| RFC 9610 | JMAP for Contacts | 70% | `AddressBook` (`get`, `changes`, `set`) and `ContactCard` (`get`, `changes`, `query`, `set`) over the user's CardDAV address books, as JSContact cards (RFC 9553): name, emails, phones, organization, title, birthday, note and addresses. Edits keep every other vCard line; JSContact properties outside those are refused with `invalidProperties`. A card lives in one address book and cannot be moved; the directory is read-only; `/changes` is exact per book. No `ContactCard/copy`, `queryChanges` or sharing (`shareWith`), and push does not report these types. |
| draft-ietf-jmap-calendars-32 | JMAP for Calendars | 60% | Follows the Internet-Draft (not yet an RFC). `Calendar` (`get`, `changes`, `set` with `onDestroyRemoveEvents`), `CalendarEvent` (`get` with `timeZone` and `utcStart`/`utcEnd`, `changes`, `query`, `set` with `sendSchedulingMessages`) and `ParticipantIdentity/get` over the user's CalDAV calendars, as JSCalendar events (RFC 8984): title, description, one location, start, duration, time zone, all day, a simple recurrence and attendees. Edits keep every other iCalendar property and overridden occurrences; JSCalendar properties outside those are refused. No recurrence expansion in queries, no `recurrenceOverrides`, alerts or sharing, and invitations are answered in webmail or CalDAV rather than here. |

## CalDAV and CardDAV standards support

Webmail serves calendars and contacts under `/dav/` with the same sign-in as JMAP. Each account
starts with a calendar and an address book and can create more.

| RFC | Feature | Estimated compliance | Remaining limitation |
| --- | --- | ---: | --- |
| RFC 4918 | WebDAV | 90% | PROPFIND (Depth 0 and 1; `infinity` is refused with `propfind-finite-depth`), PROPPATCH (all or nothing), PUT/GET/HEAD/DELETE with strong ETags and `If-Match`/`If-None-Match`, MKCOL, and COPY and MOVE of events and contacts between collections of the same kind, shared ones included, with `Overwrite`. No LOCK, and no COPY or MOVE of whole collections; collections hold calendars or address books only. |
| RFC 4791 | CalDAV | 85% | MKCALENDAR, `calendar-query` (component, property, parameter and text filters, `time-range`), `calendar-multiget`, the calendar object preconditions (valid data, one UID and component type, supported components, `no-uid-conflict`, `max-resource-size`). Time ranges use each object's span widened for time zones; recurrences without an end match every later range, so a query can return a few extra objects. `calendar-data` is always returned whole (no `expand` or `limit-recurrence-set`); the `free-busy-query` REPORT is not offered (free-busy goes through the scheduling outbox). |
| RFC 6352 | CardDAV | 90% | Extended MKCOL, `addressbook-query` (prop/param filters, `text-match` with its match types, `anyof`/`allof`, `limit`), `addressbook-multiget`, vCard 3.0 and 4.0 stored as sent; a UID is required. `address-data` is always returned whole. |
| RFC 6578 | sync-collection | 90% | Sync tokens per collection with deletions reported; deletions are remembered for 90 days, older tokens get `valid-sync-token`. `limit` is not applied. |
| RFC 6764 | Service discovery | 100% | `/.well-known/caldav` and `/.well-known/carddav` redirect to `/dav/`; `_caldavs._tcp`/`_carddavs._tcp` SRV and `path=/dav/` TXT records are suggested per domain; Thunderbird autoconfig lists both. |
| RFC 3253 | `expand-property` REPORT | - | Only this report, which Apple's clients use to look up delegates and calendar owners: up to 3 links deep. There are no delegates, so `calendar-proxy-read-for` and `calendar-proxy-write-for` are empty. |
| RFC 6638 | Scheduling | 90% | Implicit scheduling on PUT and DELETE: the organizer's changes send `REQUEST` and `CANCEL`, an attendee's changed `PARTSTAT` sends `REPLY`, deleting declines. Moving a meeting to another calendar, with MOVE or by storing it there and deleting it here, sends nothing. `SCHEDULE-FORCE-SEND` sends a message once more to those who carry it. `schedule-calendar-transp` keeps a calendar out of free-busy answers. Each attendee gets only the instances they are invited to: the series without the occurrences overridden without them, or only their overrides; significant changes are judged on that view, so they hear only of changes to their instances, and someone dropped from one occurrence gets a `CANCEL` for it alone. Attendees with an account in the organizer's domain get the message in their schedule inbox and their calendar copy updated at once; everyone else gets an iMIP email (RFC 6047) through the submission service. iMIP received by mail goes to the recipient's schedule inbox; a `REPLY` updates the organizer's copy only when it passed DMARC for the attendee's domain (or was submitted by the attendee's account here), and received invitations are never written into calendars, so a stranger cannot fill them. `SCHEDULE-STATUS`, `SCHEDULE-AGENT`, `SCHEDULE-FORCE-SEND`, `Schedule-Tag` with `If-Schedule-Tag-Match`, `Schedule-Reply: F`, and free-busy queries posted to the outbox (time zones and recurrences expanded) for accounts in the same domain, and in other domains here that an administrator lets share their free-busy times server-wide. An answer for one occurrence of the series gets its own override in the organizer's copy. An alias that delivers to one account is also that account's calendar address. Messages about one event keep their order for each person and occurrence in which the sender changed it: what is still waiting to be sent is withdrawn when something newer follows. The server counts the messages itself, so the `SEQUENCE` and `DTSTAMP` a client gives play no part in that. Replies from domains without a DMARC record stay with the client. Webmail sends and handles `COUNTER` (a guest proposing another time) and `DECLINECOUNTER` (RFC 5546); proposals are only applied by the organizer. |
| RFC 5397 | `current-user-principal` | 100% | Reported on every resource. |
| RFC 3744 | `current-user-privilege-set` | 40% | Reported on every resource: every privilege on the user's own, `read` only in a read-only share. Writes a share does not allow fail with `need-privileges` naming the missing `bind`, `unbind` or `write-content`. No `ACL` method or `acl` property; grants are made by sharing, not ACEs. |
| CalendarServer sharing | `calendarserver-sharing` | 70% | A POST of `CS:share` to an own calendar or address book sets or removes sharees (accounts on the server, by `mailto:` or principal URL) with `CS:read` or `CS:read-write`; `CS:invite`, `CS:allowed-sharing-modes` and the `CS:shared`/`CS:shared-owner` resource types are reported. Grants take effect at once: there are no invitation notifications to accept or decline, and every sharee shows as accepted. |

Shared calendars and address books appear in the sharee's home as `<owner>~<name>/`, so every
client finds them as it finds its own; the sharee's name, color and order for them are kept per
sharee. Deleting one there leaves the share. Changes in a calendar shared read-write are scheduled
as its owner (RFC 6638 section 3.2). Sharing is managed from webmail, Apple Calendar, the admin
console and `rmail_ctl share`. The CalendarServer `getctag` and Apple calendar color and order
properties are supported for older clients.

Repeatable storage and queue performance workloads are documented in
[docs/PERFORMANCE.md](docs/PERFORMANCE.md); `rmail_bench` provides live IMAP, SMTP, BDAT, IDLE,
and outbound queue-drain workloads.
