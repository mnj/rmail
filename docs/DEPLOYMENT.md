# Deployment Guide

[Set up a server](#set-up-a-server) goes from an empty machine to one that sends and receives
mail, in order. What follows it is reference: how the services run, other ways to install, and
each feature in turn.

## Overview

The daemons are:

- `rmail_smtpd`: inbound SMTP, authenticated submission and LMTP
- `rmail_imapd`: IMAP, POP3 and ManageSieve
- `rmail_web`: admin console
- `rmail_webmail`: webmail, and the HTTP services for apps (JMAP, CalDAV, CardDAV, ActiveSync, WebDAV)
- `rmail_outbound`: outbound queue worker
- `rmail_classifier`: optional folder suggestions from local or hosted models (see [Mail organization](#mail-organization))

Administrative tools:

- `rmail_ctl`: mailboxes, settings, certificates, backups and services
- `rmail_queuectl`: queue and alias management

Where things are:

| Path | Holds |
| --- | --- |
| `/etc/rmail/config.toml` | `mail_root` and `db_path`, nothing else |
| `/opt/rmail/config/rmail.db` | the database: mailboxes, every other setting, DKIM keys |
| `/opt/rmail/mail` | the mail root: mail, queues, managed certificates (`tls/`), logs (`logs/`) |
| `/var/backups/rmail` | nightly backups, once turned on |
| `/etc/default/rmail` | environment variables for the services |
| `/usr/share/rmail` | the console's and webmail's browser files |

Settings are edited in the admin console or with `rmail_ctl settings`. The services run as the
`rmail` user, which owns everything under `/opt/rmail`.

## Set up a server

The examples set up `mail.example.com` for the domain `example.com`. Everything done here with
`rmail_ctl` can also be done in the console once it is open (step 3).

### 1. Before you start

- A server running Ubuntu 24.04, Debian 12 or newer with a fixed public IP address. (For other
  distributions, see [Installing from source](#installing-from-source).)
- A DNS name for it: an `A` record (and `AAAA` if it has IPv6) for `mail.example.com` pointing at
  the server. The certificate in step 6 needs it, so create it now.
- Outbound port 25. Many cloud and home providers block it until you ask; without it the server
  receives mail but must send through a [smarthost](#delivery-routes-and-smarthost).
- No other mail server on the machine: `sudo ss -ltnp 'sport = :25'` should list nothing. Ubuntu's
  `postfix` or Debian's `exim4` must be removed or stopped first.

### 2. Install the package

```bash
curl -LO https://github.com/mnj/rmail/releases/download/latest/rmail_latest_amd64.deb
sudo apt install ./rmail_latest_amd64.deb
```

Use `arm64` in place of `amd64` on ARM. The package creates the `rmail` user and the directories
above, and enables the six services without starting them.

### 3. Start the services and open the console

Choose the admin console's password first, so that nobody else can:

```bash
sudo rmail_ctl admin-password          # asks for the password; the user name is "admin"
sudo rmail_ctl service start
sudo rmail_ctl service status
```

The console listens on the server's loopback address only. Open an SSH tunnel to it from your own
computer:

```bash
ssh -L 8080:127.0.0.1:8080 you@mail.example.com
```

and browse to `https://localhost:8080` (with `https://`; it does not answer plain HTTP). The
certificate is self-signed until step 6, so the browser warns once.

On a new server the console offers the **Set up** guide, which does the rest of this chapter with you,
one step at a time. To do it by hand, read on; both can be mixed, as the guide looks at what the server
has and not at who did it. See [The setup guide](#the-setup-guide).

Keep the console on loopback. If you must expose it, put it on an address only you can reach with
`global.listeners.admin`.

### 4. Name the server and open its ports

```bash
sudo rmail_ctl settings set global.hostname mail.example.com
sudo rmail_ctl settings set global.listeners.http '["0.0.0.0:80", "[::]:80"]'
sudo rmail_ctl settings set global.listeners.smtp '["0.0.0.0:25", "[::]:25"]'
sudo rmail_ctl settings set global.listeners.submission '["0.0.0.0:587", "[::]:587"]'
sudo rmail_ctl settings set global.listeners.smtps '["0.0.0.0:465", "[::]:465"]'
sudo rmail_ctl settings set global.listeners.imaps '["0.0.0.0:993", "[::]:993"]'
sudo rmail_ctl settings set global.listeners.imap '["127.0.0.1:143"]'
sudo rmail_ctl settings set global.listeners.webmail '["0.0.0.0:443", "[::]:443"]'
sudo rmail_ctl service restart
```

`0.0.0.0` is every IPv4 address and `[::]` every IPv6 one; each needs its own entry. (Turning off
**IPv6-only wildcards** makes `[::]` cover both, and then the `0.0.0.0` entries must go.) On a
machine without IPv6, leave out the `[::]` entries. Webmail sends its users' mail through the
submission service on the same machine, so keep a submission listener on `0.0.0.0`, `[::]` or
loopback. Port 143 (IMAP with STARTTLS) is not needed by current mail apps, which use 993. Ports 465
and 993 open once there is a certificate (step 6). The packaged units may bind these low ports
without running as root.

Two services cannot take the same address and port. The console's **Settings** page warns while you
type when they would, or when `[::]` would cover an IPv4 address that is in use. You can save all the
same, because swapping two ports takes more than one step; just finish before you restart.

If a service does not come up, `journalctl -u rmail_smtpd` (or the unit in question) says why, and
what to do about it; see also [When a service does not start](#when-a-service-does-not-start).

### 5. Open the firewall

| Port | For | From |
| --- | --- | --- |
| 25 | mail from other servers | everywhere |
| 80 | certificate checks, and the redirect to HTTPS | everywhere |
| 443 | webmail, calendars, contacts, phones | everywhere |
| 465, 587 | mail apps sending | your users |
| 993 | mail apps reading | your users |

With `ufw`:

```bash
sudo ufw allow OpenSSH
sudo ufw allow 25,80,443,465,587,993/tcp
sudo ufw enable
```

Open the same ports in the provider's own firewall if it has one. Leave 8080 (the console) closed.

### 6. Get a certificate

```bash
sudo rmail_ctl settings set acme.enabled true
sudo rmail_ctl settings set acme.email you@example.com
sudo rmail_ctl acme issue --test       # a rehearsal; installs nothing
sudo rmail_ctl acme issue
```

The second run installs a Let's Encrypt certificate and offers to restart the services, which they
need once to start using it. Renewals are automatic and need no restart. When port 80 cannot be
reached, use DNS validation; see
[Automatic certificates](#automatic-certificates-acme--lets-encrypt).

### 7. Add mailboxes

Every domain needs a `postmaster` address (RFC 5321), and DMARC reports go there too. Create your
own mailbox on the console's **Mailboxes** page, then make `postmaster` an alias of it on the
**Routing** page. From the command line:

```bash
sudo rmail_ctl add-mailbox alice@example.com      # asks for the password
sudo rmail_queuectl alias add postmaster@example.com alice@example.com
sudo rmail_queuectl alias add abuse@example.com alice@example.com
```

### 8. Publish the DNS records

Create a DKIM key, or add one on **Domains & DNS**:

```bash
sudo rmail_ctl dkim add example.com mail1
```

**Domains & DNS** then lists every record to publish for the domain, with the exact values, and
checks what is published. These are the ones that matter:

| Name | Type | Value | Why |
| --- | --- | --- | --- |
| `example.com` | `MX` | `10 mail.example.com.` | where to deliver the domain's mail |
| `example.com` | `TXT` | `v=spf1 mx -all` | which servers may send for it; with a backup MX, name the servers instead of `mx` |
| `mail1._domainkey.example.com` | `TXT` | as printed by `dkim add` | checks the signatures |
| `_dmarc.example.com` | `TXT` | `v=DMARC1; p=none; rua=mailto:postmaster@example.com` | what to do with forgeries |
| the server's IP address | `PTR` | `mail.example.com.` | large providers refuse mail without it |

The `PTR` record (reverse DNS) is set where you rent the server, not in your own zone. Give an IPv6
address one too, or large providers will refuse mail sent over IPv6. Start DMARC at `p=none`; the
console suggests tightening it once reports show your mail passing.

### 9. Filter spam

These need nothing installed:

```bash
sudo rmail_ctl settings set global.enforce_dmarc true
sudo rmail_ctl settings set security.submission_require_from_alignment true
```

The first acts on forged mail as the forged domain asks, the second stops one user writing as
another. For scoring, install Rspamd, and ClamAV for viruses if the server has 2 GB of memory to
spare. rMail's defaults match where Ubuntu and Debian run them:

```bash
sudo apt install rspamd redis-server
sudo rmail_ctl settings set security.rspamd_enabled true
sudo rmail_ctl settings set security.rspamd_reject_actions '["reject"]'

sudo apt install clamav-daemon
sudo rmail_ctl settings set security.clamav_enabled true

sudo rmail_ctl service restart --unit smtpd
```

Mail that Rspamd marks as spam goes to the recipient's Junk folder. While an enabled scanner is
down, incoming mail is deferred rather than let through (`security.scanner_failure_action`); the
console's **System** page shows whether each one answers.

### 10. Turn on backups

```bash
sudo systemctl enable --now rmail_backup.timer
sudo systemctl start rmail_backup.service      # make one now
sudo ls -l /var/backups/rmail
```

The console's **Backups** page shows how the last one went and makes further ones.

These are on the same disk as the mail. Set up a copy elsewhere under **Backup upload** in the
console's settings; see [Backup and restore](#backup-and-restore).

To be told when a backup fails, a service stops or the disk fills up, enter an address at another
provider under **Alerts** in the console; see [Alerts](#alerts).

### 11. Check that it works

- Sign in at `https://mail.example.com` and write to an address at another provider, then answer
  it from there.
- **Domains & DNS → Test a message** checks the DKIM, SPF and DMARC of what you send.
- `sudo rmail_ctl watch` shows SMTP connections as they happen, and `journalctl -u 'rmail_*' -p
  warning` what has gone wrong.

Mail apps sign in with the full address: IMAP `mail.example.com` port 993, SMTP
`mail.example.com` port 465, both with SSL/TLS.

### 12. Check your setup

```bash
sudo rmail_ctl doctor
```

goes through the whole server (ports, certificate, DNS records, backups, accounts, file permissions,
the queue) and lists what it finds with the worst first, each with what it means and how to fix it.
The console's overview shows the same list as **Security and setup check**, with links to the right
page. There should be no problems and no warnings left; advice is up to you. DNS changes can take
until the old record's TTL runs out to show. Run it again after larger changes, or let your
monitoring do so: see [Security and setup check](#security-and-setup-check).

Until the setup guide is finished or put away, `doctor` ends with the next step and the commands for it.

## Running the command-line tools

Run `rmail_ctl` and `rmail_queuectl` with `sudo`. They read `/etc/rmail/config.toml` (or the file
in `RMAIL_CONFIG` or `--config`), then switch to the user that owns the mail root and the database,
normally `rmail`, before touching either: a file root created there would be unreadable to the
services. They refuse to continue, naming the path, when the mail root, the database and its
directory do not all belong to one user, or belong to root although there is an `rmail` user.
`sudo -u rmail rmail_ctl ...` works as well.

Files named on the command line are therefore opened as `rmail` too. Write backups to
`/var/backups/rmail` and restore them from there; root's home directory will not do. A DKIM key to
import is the exception: root reads it first.

`rmail_ctl service ...` stays root, to talk to systemd:

```bash
sudo rmail_ctl service status                              # also start, stop, restart, reload
sudo rmail_ctl service restart --unit smtpd --unit imapd   # some of them
```

They act on all services at the same time. `start` and `restart` look again after a few seconds, and
fail, naming the service, when one does not run. A service that systemd refuses, because it is masked
or has a mistake in a drop-in, is named with the reason; the others are started all the same.

## Security and setup check

`sudo rmail_ctl doctor` and the console's overview run the same checks. They change nothing, send no
mail and can run at any time. Every finding is one of these:

| Result | Meaning | Exit code |
| --- | --- | --- |
| Problem | Something does not work, or is unsafe, now | 2 |
| Warning | Part of it does not work, or it will go wrong | 1 |
| Advice | Works as it is and could be better | 0 |
| Not checked | There was no telling; the text says why. This does not mean that it is wrong | 0 |
| OK | In order | 0 |

The exit code is that of the worst finding, and 3 when the check could not run at all (no database,
no permission, a wrong option).

```bash
sudo rmail_ctl doctor --domain example.com     # only this domain's DNS records and addresses
sudo rmail_ctl doctor --no-network             # leave out DNS and connections
sudo rmail_ctl doctor --json                   # for monitoring
sudo rmail_ctl doctor --dismiss sending_limits # advice you do not want; --restore shows it again
```

In the JSON, `summary` counts the findings and `checks` lists them. A check's `id` (`backup`,
`spf:example.com`) stays the same between versions. Only advice can be dismissed, on the command
line or in the console. It returns when it grows into a warning or a problem, and when it is about
something else or clearly more than it was (one undeliverable message then, a hundred now).

The commands are meant to be run as they are, in the order given, and keep what works today: a
listener is added to those you have, and an SPF record names everyone it named before. Listeners are
always given as `0.0.0.0` and `[::]` together, because `[::]` alone takes no IPv4 connections (unless
`global.tcp_listener.ipv6_only` is off). Receivers stop reading an SPF record after ten lookups. For a
record that takes more, alone or once merged from several, there is no finished text, because only you
know which services can go.

Commands that change whose files are, or who may read them, are only given for the stored data and the
certificate's key, and only when three things are certain: which user the services run as, going by the
running services, their units and the `rmail` account; that this user can still use every file after
each step; and that nobody but root can put something else in the place of what the command names. The
services can write in the mail folder, so somebody who broke into one could leave a link there to a file
of the system, which root would then hand over. So a command names the mail folder itself, the folder of
the database or the key only when every folder and link on the way to it is root's and closed to
changes by others. It goes into a folder (`-R`) only when all that is in it was found to be root's, as
after a copy that did not keep the owners. For everything else, the check names the path, and for a link
in the mail folder also where it leads. Find out who made it before you change anything there.

The mail folder and the folder of the database can each be on a disk of their own. Anything else that is
mounted in there, such as another disk or a folder or file bound to that place with `mount --bind`, is
only named: it is also in another place, and may not be rMail's. Neither it nor anything in it gets a
command, and no `-R` goes into a folder that has one. If it is rMail's, such as a domain on a disk of its
own, give it to the services' account by hand. A certificate key that is itself mounted as a file gets no
command either. What counts is the list of mounts: a btrfs subvolume that is not mounted by itself is an
ordinary folder.

The check also looks into every mailbox: at its folders, its state database and a few messages.
It takes at most three seconds for that, and stops when it has found 2,000 paths of somebody else's or
seen 100,000 domains and mailboxes. If that was not enough for all of them, the check says which of these it
was, and is "not checked" when nothing else was found.

The package keeps the data in `/opt/rmail`, which belongs to `rmail`. So when a new disk on
`/opt/rmail/mail` belongs to root, there is no command. Stop the services with
`sudo rmail_ctl service stop`, unmount what is mounted further in (`sudo umount` and the place; neither
`chown -R` nor `find -xdev` stops at a folder bound from the same disk), check with `findmnt` that nothing
is left there (one place can be mounted several times), look on the disk for links and
for files that do not belong there, give it to the account `rmail`, mount again what is meant to be there,
and start the services again with `sudo rmail_ctl service start`. This does not stop the timer of the nightly backup
(`rmail_backup.timer`): a backup that runs in the meantime may fail, and can be made again afterwards.
When others can read the mail, `rmail` itself can close the folder: the command is then run as that
account (`sudo -u rmail`), which can change nothing but its own files.

A name with a backslash, a control character or a dash at its start never gets into a command, as shells
read those in different ways. The commands mean the same in `sh`, `bash`, `zsh` and `fish`.

**The server's own data** is a problem when the database is damaged, or when it, the queue or the mail
folders cannot be read. The beginning of every table of the main database is read each time, and all of
it as far as that is quick (large tables are named when they were only begun). Messages, and the database
that each mailbox has of its own, are not looked through. When there was no time for a part, such as some
of the mailboxes' databases, it is "not checked" and names that part. When only part of the mail folders,
the queue or the record of connections was looked at, it says so; the checks that go by those are then "not
checked". Right after an update, start the services once, which adds what the new version needs. At any
other time the database or the disk is damaged: copy the files somewhere safe first, then restore the
newest backup (see [Backup and restore](#backup-and-restore)). Only the record of connections needs no
backup: stop the services, move the directory `_tracking` in the mail root away and start them again. What
happened to earlier messages can then no longer be looked up in the console; the directory can be kept.

Reading the server's own state takes at most about nine seconds, however much there is and however slow
the disk. Each part has a share of that: the main database two seconds, for example, and the record of
connections one and a half. That record is read from its end and in short pieces, so the services can
write to it and clean it up meanwhile. When the time is not enough, the check says how far it got ("in
the last 3 hours") or is "not checked"; it never reports that as damage, nor as in order. Links in the
mail folder are looked at after everything else in it. They are counted, and only the first five are
followed to see where they lead. The console ends the check when it is stopped.

Where there are too many mailboxes with a quota to open the databases of all in that time, each check
begins with other ones. The console goes on where it stopped, and keeps showing what it found of a mailbox.
It looks at the mailboxes it shows as damaged or nearly full first, up to 100 of them, so one that was put
right is gone at the next check; one there was no time for says from when that is. `rmail_ctl doctor`
remembers nothing and begins anywhere, so on such a server two runs can find different things. A daily
sending limit is only suggested when the record goes back at least one whole day and that much of it could
be read, so not on the first day of a new server.

What the check cannot do from inside the server:

- **Whether port 25 can be reached from outside.** It says so when another mail server has connected
  in the last week. Otherwise try it from a machine on another network, such as a computer at home
  or a phone's hotspot (many of those block port 25 themselves, so a failure there proves little):
  `nc -vz mail.example.com 25`, or send yourself a message from another provider.
- **Whether port 25 works outwards, and blocklists.** Only others can tell. `rmail_ctl doctor` does
  not ask them; it uses the result of the [deliverability checks](#deliverability-checks) that the
  console makes every half hour once there is a domain. A result older than a day no longer counts
  as checked, but is shown with its age.

The console remembers DNS answers for half an hour and shows when it looked. **Check again** looks
everything up anew, at most every 15 seconds. After a restart it still shows the last answers, with
their age, until it asks again.

## Alerts

Under **Alerts**, the console shows what is broken now and, once you turn it on, sends a message about it.
It looks at the server every five minutes, with the rules of the
[setup check](#security-and-setup-check). DNS is not asked for this; the answers are those of the
half-hourly DNS check.

| Setting | |
| --- | --- |
| `alerts.enabled` | Off at first. The page shows open alerts either way |
| `alerts.email` | Up to ten addresses |
| `alerts.webhook_url` | An HTTPS address. It is kept like a password: shown to nobody, and in no log |
| `alerts.about` | `important`: stopped services, disk space, the certificate and its renewal, backups and their copies elsewhere, mail that waits, damaged data, and whatever else the setup check calls a problem. `all`: its warnings too |

- Something has to last ten minutes before it is an alert, so a restart or an update sends nothing. It is
  over once it has been gone for fifteen.
- There is one message when it begins and one when it is over. In between there is at most one reminder
  a day, for all that is open together, and one more message if a warning becomes a problem. Warnings that
  only `all` includes are not repeated.
- What was told is stored, so restarting the console sends nothing twice. A message that was being sent at
  that very moment is not repeated either; the page says so.
- A message that cannot be sent is tried again for a day. The page and the setup check say why it failed.

**When mail itself is broken.** Messages to an address on this server are put straight into the
mailbox, without the service that sends mail. Those to other servers need that service, open port 25 and
the queue, and wait with all other mail if one of them is the trouble. So name an address at another
provider **and** set a webhook, which needs none of it. Nothing can be sent while the console
(`rmail_web`) or the whole machine is down. To notice that too, have a monitor outside this server
open `https://mail.example.com/` or run the command below.

**The webhook** gets a POST with JSON: `text` has the whole message, which is enough for a chat; `alerts`
lists each with `key`, `event` (`new`, `worse`, `reminder`, `over`), `level` (`warning`, `problem`), `title`,
`detail` and `since`; `id` is the same when a message is tried again. Any answer from 200 to 299 will do,
within 20 seconds. The certificate has to be from a public authority. A redirect is not followed. Only
an administrator can set the address. It may lie in your own network, so whoever is an administrator of the
console can have this server send such a message to machines that only it can reach; of the answer, nobody
sees more than the status.

```bash
sudo rmail_ctl settings set alerts.email '["you@another-provider.example"]'
sudo rmail_ctl settings set alerts.enabled true
sudo rmail_ctl alerts test    # 0 all sent, 1 one was not, 3 nobody to send to
sudo rmail_ctl alerts list    # 0 none open, 1 warnings, 2 a problem, 3 not known; --json for monitoring
```

`list` shows what the console last found, and ends with 3 when that is older than 20 minutes.
Guessed passwords cause no alert: every server on the internet sees them all day, and rMail slows them
down by itself.

## The setup guide

**Set up** in the console (`/setup`) goes through what a new server needs:

1. **Two-factor sign-in** for the administrator, with recovery codes.
2. **The server's name**, its address records and reverse DNS, and whether outgoing port 25 is open.
   Early, because a hosting provider can take days to change the last two.
3. **Services and ports**, as one of three choices: mail apps and webmail (ports 25, 80, 443, 465 and
   993), webmail only, or also apps that need the older ports 143, 587 and 995. The console's own
   address is never changed, and a port that it or another program uses is left alone and named.
4. **A certificate**, after a trial if you like. Needs port 80 from the step before.
5. **The first domain**, with a mailbox and the addresses `postmaster` and `abuse`.
6. **A DKIM key** for each domain, before the DNS records, so that these are entered only once.
7. **The DNS records**, each to copy or all as a zone file, and whether each can be seen yet.
8. **Spam and abuse**: rspamd, ClamAV, a blocklist or greylisting, acting on DMARC, and limits for
   what an account sends.
9. **Backups**, for which it shows the commands, as only root may turn on the timer. Done once the
   nightly timer is on and a backup has worked, or you say that you back up the server in another way.
10. **A test message** out, and one back in, with links to what the Messages page knows of them. It is
    signed as all mail is. A server that only connects to port 25 shows that the port is open; the step
    is done when a message has come in. The console remembers when mail last came in
    and went out (`run/mail.json` in the mail root), so the step stays done on a server too busy to read
    its record back that far, and on a quiet one. Under a new host name it starts over.

A step is done when the [setup check](#security-and-setup-check) has nothing against it, whether it was
done in the guide, on another page or with `rmail_ctl`. So it can be left at any time, and two
administrators can work on it at once: a change based on settings that somebody else has changed since is
refused, and the step shown as it is now. Any step can be skipped; it stays marked as skipped and
can be taken up again. The last change of settings in a step can be undone for as long as nobody has
changed the same settings again, and only if what they need is still there: a scanner that answers, and
addresses that nothing else uses now. The database keeps only what cannot be seen from the server: which steps were
skipped, that the guide was put away, and what the settings were before a change (table `setup_guide`).

The guide is offered on the overview until it is finished or put away, and stays under **Set up**. A
server that already had mailboxes, aliases, DKIM keys or relay routes when it was updated does not
have it on the overview.

Opening the guide contacts nobody. Its buttons do, and say whom: the DNS server of the machine, the mail
servers of gmail.com and outlook.com on port 25 and the blocklists (as in [Deliverability
checks](#deliverability-checks)), the certificate authority, or the mail server the test message goes
to. The console itself makes the deliverability checks every half hour once the server has a domain.
Until then it asks no other servers unless a button that says so is pressed.

## Logs

Each service logs JSON lines, one per event, in two places:

- the systemd journal: `journalctl -u rmail_smtpd -f`, or `journalctl -u 'rmail_*' -p warning` for
  the problems of all of them. An error that keeps a service from starting is there too.
- `<mail_root>/logs/<service>.log`, which the console's **Logs & metrics** page shows. A file is
  rotated at 10 MiB and four older ones are kept (`smtpd.log.1` is the newest), so the logs of all
  six services stay below 300 MiB. No logrotate configuration is needed.

A service started without systemd writes its events only to the file.

## When a service does not start

All services share one database, `db_path` in `/etc/rmail/config.toml`, and each can make or update
its tables. When it is in use at the start, by the other services on a slow disk or by another
program, a service waits for up to a minute and logs `database_busy`, then `database_free`. If it
never becomes free, the service ends, systemd starts it again after five seconds, and it waits once
more. `sudo fuser -v /opt/rmail/config/rmail.db` shows which programs have the database open: besides
the rMail services there should be none.

systemd calls a service started when its ports are open. So `systemctl start` and `rmail_ctl service
restart` return only then, or with an error, and may take that minute. At boot, a database that is in
use keeps `multi-user.target`, and what waits for it, from being reached for as long. After five
minutes systemd ends a start and tries again, but not while the service updates large tables.
`systemctl edit` can change this limit (`TimeoutStartSec`), but it has to stay well above a minute.
In units of your own, use `Type=notify` with `NotifyAccess=all`, or `Type=simple`; the services work
with both.

Nothing is waited for when waiting would not help. The service then ends at once, and the last line
in its log says what to do:

- **The database is damaged, cannot be opened or cannot be written to.** Put back a backup (see
  [Backup and restore](#backup-and-restore)), or correct the path or the owner of the files.
- **Another program already listens on the port.** `sudo ss -ltnp` shows which.

## Where the services may write

The units run the services as `rmail` in a systemd sandbox. The whole file system is read-only to
them except `/opt/rmail` (and private `/tmp`); home directories, devices and most system calls are
closed off. `systemd-analyze security rmail_smtpd` lists it all.

A **mail root or database elsewhere** must be made writable for the services, or they stop with
`Read-only file system`. To move existing mail to `/srv/mail`, stop the services and take the files
along with their owner:

```bash
sudo rmail_ctl service stop
sudo mkdir -p /srv/mail
sudo cp -a /opt/rmail/mail/. /srv/mail/      # copies the owner too; keep the original until all is well
```

Set the new `mail_root` in `/etc/rmail/config.toml` **and** as `RMAIL_MAIL_ROOT` in
`/etc/default/rmail` (which `rmail_outbound` reads), then:

```bash
sudo rmail_ctl service paths      # lets the services write where the data now is
sudo rmail_ctl service restart
```

`service paths` reads both files and writes a drop-in for each unit
(`/etc/systemd/system/rmail_*.service.d/50-rmail-paths.conf`) that names the directories outside
`/opt/rmail`. Only directories that belong to `rmail` are opened up, in a place that only root can
change; when only a parent such as `/srv/rmail` is in such a place, the parent is opened up. System
directories, the backups and what belongs to someone else are refused, and the command says why. A
drop-in of your own with `ReadWritePaths=` allows one all the same.

What a **symbolic link** leads to, or a certificate setting, is only printed: the services own the
mail root and the settings, and a compromised one must not get into the rest of the system by
planting a link there. If it is your doing, a domain moved to another disk, say, approve the
directory by name:

```bash
sudo rmail_ctl service stop
sudo mkdir -p /mnt/disk2/example.org
sudo cp -a /opt/rmail/mail/example.org/. /mnt/disk2/example.org/
sudo mv /opt/rmail/mail/example.org /opt/rmail/example.org.old      # delete it once all is well
sudo ln -s /mnt/disk2/example.org /opt/rmail/mail/example.org
sudo rmail_ctl service paths --allow /mnt/disk2/example.org
sudo rmail_ctl service restart
```

Approvals are kept in the drop-ins (`# Allowed:`) for later runs; to take one back, delete that line
and run `sudo rmail_ctl service paths` again. After an upgrade from a version without this, mail for
a domain behind a link waits with the senders until you have approved it.

`service paths` leaves other drop-ins alone, removes its own when they are
no longer needed, and is run by the package at every installation and upgrade. For the console's
restart button, also change `/opt/rmail/mail/restart-request` in `rmail_restart.path` and
`rmail_restart.service` (`systemctl edit --full`). `/opt/rmail` itself must continue to exist.

**Certificates** outside the mail root only need to be readable by `rmail`, and not under `/home`
or `/root`. When rMail itself is to renew them there, give the directory to `rmail` (`chown`)
and approve it for `rmail_web`: `sudo rmail_ctl service paths --allow <directory>`.

**GPU models**: a classifier built with the `cuda` or `vulkan` feature needs the GPU's devices, so
give `rmail_classifier.service` a drop-in with `PrivateDevices=false`. The packaged build uses the
CPU only.

The backup service may write anywhere `rmail` can outside `/usr`, `/boot`, `/etc` and home
directories, so `RMAIL_BACKUP_DIR` needs no drop-in.

The low ports (25, 80, 143, 443, 465, 993 and so on) need `CAP_NET_BIND_SERVICE`, which the units of
the four services that listen are given; it is the only privilege they have. There are no `.socket`
units: the daemons do not implement socket activation.

## Behind a reverse proxy

Webmail can serve port 443 itself, as set up above, and that is the better choice when nothing else
needs the port.

If another web server owns port 443, leave webmail on loopback and forward to it. It speaks HTTPS
there, with rMail's certificate or a self-signed one. Every connection then comes from the proxy's
address, so name the proxy as well (addresses or networks such as `10.0.0.0/8`); otherwise one
person's wrong passwords lock everyone out and all clients share one connection limit:

```bash
sudo rmail_ctl settings set global.listeners.webmail '["127.0.0.1:8081"]'
sudo rmail_ctl settings set global.listeners.http '[]'
sudo rmail_ctl settings set security.http_trusted_proxies '["127.0.0.1", "::1"]'
sudo rmail_ctl service restart --unit webmail --unit web
```

For connections from those addresses the client is read from `X-Forwarded-For` or `Forwarded`,
starting at the right-hand end and passing over further trusted proxies; what the client itself
wrote to the left of that is ignored. Sign-in limits, connection limits and logs of webmail, JMAP,
CalDAV/CardDAV, WebDAV, ActiveSync and the console all use the result. List only proxies you run,
as they can claim any address, and have the proxy append to or replace the header it uses. A proxy
that sets one of the two headers should remove the other: when they disagree, or the right-hand end
is not an address, the request counts as the proxy's own and shares one client's limits with others
like it. Only requests with neither header, such as the proxy's health checks, are not limited.

nginx, using the certificate rMail gets (reload nginx after renewals, for example from a weekly
timer):

```nginx
server {
    listen 80;
    listen [::]:80;
    server_name mail.example.com;

    # rMail's own certificate requests, answered by the console's listener.
    location /.well-known/acme-challenge/ {
        proxy_pass https://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header Forwarded "";
    }
    location / {
        return 301 https://$host$request_uri;
    }
}

server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name mail.example.com;
    ssl_certificate     /opt/rmail/mail/tls/fullchain.pem;
    ssl_certificate_key /opt/rmail/mail/tls/privkey.pem;

    location / {
        proxy_pass https://127.0.0.1:8081;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header Forwarded "";
        proxy_set_header Connection "";
        # rMail has its own limits; phones hold push requests open for 30 minutes.
        client_max_body_size 0;
        proxy_request_buffering off;
        proxy_buffering off;
        proxy_read_timeout 35m;
    }
}
```

Those certificate files exist only once rMail has obtained them, so start with the first `server`
block, run `rmail_ctl acme issue`, then add the second.

Caddy gets a certificate of its own for the web side. SMTP and IMAP still need rMail's, and Caddy
holds port 80, so set `acme.challenge` to `dns-01` for it:

```caddyfile
mail.example.com {
    reverse_proxy https://127.0.0.1:8081 {
        header_up Host {host}
        header_up -Forwarded
        flush_interval -1
        transport http {
            tls_insecure_skip_verify
        }
    }
}
```

Skipping verification is acceptable only because the connection stays on the machine. Forward every
path and method unchanged. Do not forward to the console (port 8080) other than the challenge path
above.

## Installing from source

This produces the same layout as the package, on any distribution with systemd. You need a current
stable Rust toolchain, [Bun](https://bun.sh) for the two browser frontends, and `cmake` with a C and
C++ compiler for the classifier (`sudo apt install build-essential cmake` on Debian and Ubuntu).

Build, from the repository root:

```bash
for app in webmail webui; do
  (cd crates/$app/frontend && bun install --frozen-lockfile && bun run build)
done
cargo build --release --locked
```

Create the user and the directories:

```bash
sudo groupadd --system rmail
sudo useradd --system --gid rmail --home-dir /opt/rmail --no-create-home --shell /usr/sbin/nologin rmail
sudo install -d -m 0755 /etc/rmail /usr/share/rmail/admin /usr/share/rmail/webmail
sudo install -d -m 0755 -o rmail -g rmail /opt/rmail /opt/rmail/mail
sudo install -d -m 0700 -o rmail -g rmail /opt/rmail/config /var/backups/rmail
```

Install the programs, the frontends, the configuration and the units:

```bash
for program in smtpd imapd web webmail outbound classifier ctl queuectl; do
  sudo install -m 0755 target/release/rmail_$program /usr/bin/
done
sudo cp -r crates/webui/frontend/dist/. /usr/share/rmail/admin/
sudo cp -r crates/webmail/frontend/dist/. /usr/share/rmail/webmail/
sudo install -m 0644 config/example.toml /etc/rmail/config.toml
sudo install -D -m 0644 packaging/systemd/rmail.env /etc/default/rmail
sudo install -m 0644 packaging/systemd/*.service packaging/systemd/*.path \
  packaging/systemd/*.timer /etc/systemd/system/
sudo systemctl daemon-reload
```

Enable the services, and the helper that lets the console restart them:

```bash
sudo systemctl enable rmail_smtpd rmail_imapd rmail_web rmail_webmail rmail_outbound rmail_classifier
sudo systemctl enable --now rmail_restart.path
```

Then continue at [step 3](#3-start-the-services-and-open-the-console).

## Prebuilt releases

Every merge to `main` runs CI and, when it passes, publishes packages for `amd64` and `arm64`
(`.deb`, a plain `.tar.gz` of the same payload, and `SHA256SUMS`) to two GitHub releases:

- `vX.Y.Z`: an immutable SemVer release, marked as the repository's latest release.
- `latest`: a rolling release that always points at the newest build, with version-less asset
  names such as `rmail_latest_amd64.deb`, so download URLs stay stable.

The `.tar.gz` holds the package's files for other distributions: unpack it over `/` (check the list
first with `tar tzf`), then create the user and directories and enable the services as in
[Installing from source](#installing-from-source). `rmail_classifier` needs the C++ runtime and
OpenMP (`libstdc++6` and `libgomp1` on Debian and Ubuntu, `libstdc++` and `libgomp` on Fedora and
RHEL); without libgomp it exits with `libgomp.so.1: cannot open shared object file`. The `.deb`
pulls these in itself.

The version is the last `vX.Y.Z` tag plus a bump chosen from the merged PR:

- label `release:major`, `release:minor` or `release:patch`, otherwise
- the PR title: `feat!:` (or `BREAKING CHANGE`) is major, `feat:` is minor, anything else is patch.

Label a PR `release:skip`, or put `[skip release]` in the merge commit message, to merge without
releasing. To jump to a specific version, set it in the crates' `Cargo.toml` files with
`scripts/set-rust-version.sh`; a version ahead of the last tag is released as-is. A release can
also be started by hand from the Actions tab (Release workflow, "Run workflow").

## Building the Debian package

`packaging/debian/build-deb.sh` builds the frontends and the binaries and assembles the `.deb` and
the `.tar.gz`, on any distribution. Besides the tools [a source build](#installing-from-source)
needs, it takes `dpkg-deb` (`dpkg-dev` on Debian and Ubuntu, `dpkg` on Arch):

```bash
./packaging/debian/build-deb.sh 0.1.0 amd64
```

The result is `target/debian/rmail_0.1.0_amd64.deb`. A third argument packages a specific Cargo
target, for example `x86_64-unknown-linux-gnu`.

Both packages carry the licences and copyright notices of rMail and of every library in it, in
`/usr/share/doc/rmail`. `scripts/licences.mjs` collects them during the build, which stops when a
library comes under a licence that is not in `scripts/licence-rules.mjs`. Both web apps serve the
notices of what they send to browsers, without signing in, as `/third-party-notices.txt`.

On installation the package creates the `rmail` user and its directories, enables the six services
without starting them, and starts `rmail_restart.path`, which lets the console restart services.

## Upgrading the package

```bash
sudo apt install ./rmail_latest_amd64.deb
```

If you changed `/etc/rmail/config.toml` or `/etc/default/rmail` and the new version ships a different
one, `apt` stops and asks: press Enter to **keep your version**. To upgrade without being asked, use
`sudo apt install -o Dpkg::Options::=--force-confold ./rmail_latest_amd64.deb`. Early versions
stopped the services at the start of an upgrade; coming from one of those, answer promptly, because
mail is down until the upgrade is through.

The services keep running during
the upgrade and are then restarted into the new version; one you disabled stays off, one you only
stopped is started. The database is brought up to date as the services start.

Each account's message index is brought up to date when the account is first used. New indexes for a
large mailbox are made after that in the background, in the running services, while mail comes in and
is read. On a slow disk this can take some minutes. Until then the disk is busier, and lists in a
large mailbox open no slower than before the upgrade, but not as fast as they will.

Each service is checked a few seconds after its restart; `apt` prints a warning naming those that are
not running, with their last error, and those that systemd refused to restart, which may still run the
old version. Look there first when something is wrong after an upgrade.

**When the mail root or the database is outside `/opt/rmail`**, the sandbox of the newer units would
stop the services from writing to it. The package sees to that by running `rmail_ctl service paths`
(see [Where the services may write](#where-the-services-may-write)) and prints what it allowed. On an
installation without the package, run it yourself after installing the new units and before
restarting:

```bash
sudo systemctl daemon-reload
sudo rmail_ctl service paths
sudo rmail_ctl service restart
```

If `apt` says `Download is performed unsandboxed as root`, the file is somewhere its `_apt` user
cannot read, such as `/root`. That is harmless; `/tmp` avoids it.

## Removing the package

`sudo apt remove rmail` stops and disables the services and leaves everything else; installing the
package again enables the same ones. `sudo apt purge rmail` also deletes the files in `/etc/rmail` and
`/etc/default/rmail` that came with the package. The mail and the database under `/opt/rmail` (or
where you moved them), the backups in `/var/backups/rmail` and the `rmail` user who owns them are kept
on purpose, even then; delete them yourself once you are sure.

## Listeners, limits and sign-in

- `rmail_outbound` takes the mail root from `RMAIL_MAIL_ROOT`, not from the configuration file, and
  reads its settings from the database when `RMAIL_CONFIG` is set; `/etc/default/rmail` sets both
- `rmail_web` binds to `127.0.0.1:8080` by default and refuses non-loopback addresses until admin
  credentials exist
- port 25 listeners use MTA policy; port 587 and implicit-TLS port 465 use submission policy
- submission requires TLS, authentication, and an envelope sender matching the authenticated mailbox
- a client that authenticates on port 25 (AUTH is offered there after STARTTLS) may relay as on the
  submission ports and is held to the same rules: its own envelope sender, From alignment when
  `security.submission_require_from_alignment` is on, and the submission sending caps
- without authentication, port 25 accepts mail only for local mailboxes, aliases and catchalls
- a submitted message without a `Date` or `Message-ID` gets one before it is signed, and a recipient
  that does not exist in a hosted domain is refused at `RCPT` with `550 5.1.1`. If another server
  still has users of the domain, [add a delivery route first](#domains-shared-with-another-server)
- mail the scanners or a sender's DMARC policy quarantine is delivered to the recipient's Junk
  folder. So is mail that fails a `p=reject` policy while `global.enforce_dmarc` is off. Earlier versions set it aside under `<mail_root>/quarantine/`, where no mail app could
  see it; `rmail_smtpd` moves what is still there into the Junk folders when it starts and logs
  `quarantine_recovered`
- optional `global.listeners.lmtp` endpoints provide RFC 2033 local delivery; bind them only to
  loopback or a private service network because LMTP deliberately has no authentication or relay

Mail-protocol resource limits are the `security.*` settings:

- `max_message_bytes` — the largest message, for mail received, submitted and delivered over LMTP
  (advertised as `SIZE`), IMAP `APPEND`, webmail, JMAP and ActiveSync (default: `36700160`, 35 MiB).
  Base64 encoding makes attachments 37% larger, so the default carries 25 MiB of files and leaves
  room for the text. IMAP takes 64 KiB more (`APPENDLIMIT`), because delivery adds headers and a
  message that arrived must fit when a mail app moves it to another account. Raise it before
  copying an old mailbox with larger messages to this server. Restart `rmail_smtpd`, `rmail_imapd`
  and `rmail_webmail` after a change

  Messages being received are held in memory. Each may use 256 KiB freely; what is beyond that
  comes from a budget shared by all sessions, 256 MiB or four messages of the largest size,
  whichever is more. When it is used up, further large messages get `452 4.3.1` and the sender
  tries again later, while small ones still come in. One client (an account, or an IP address or
  IPv6 /64 that did not sign in) gets a quarter of the budget at most, and the last quarter is kept
  for signed-in users. LMTP has a second budget of the same size to itself, without a limit per
  client, so allow for both where a relay delivers over LMTP. Processing a complete message takes a
  few times its size for a moment

  A client may pause for five minutes in all while it sends a message, and earns that time back at
  2 KiB per second; one that stays slower is disconnected with `421 4.4.2`

- `imap_max_concurrent_sessions` — process-wide concurrent IMAP/IMAPS sessions (default: `1000`)
- `imap_max_connections_per_minute` — accepted IMAP/IMAPS connections per source IP in a rolling minute (default: `60`)
- `imap_max_commands_per_minute` — per-session rolling IMAP command limit (default: `300`)

- `smtp_max_concurrent_sessions` — process-wide concurrent SMTP sessions (default: `1000`)
- `smtp_max_connections_per_minute` — accepted TCP connections per source IP in a rolling minute (default: `60`). Webmail's own submissions and scheduled mail, which come from loopback, do not count. When other programs on the host have used up the rate, up to 128 more connections have two seconds each to sign in as webmail does. That is enough for a busy monitor, but not against a local program that keeps taking all of these places
- `smtp_max_commands_per_minute` — per-session rolling command limit (default: `120`)
- `smtp_max_recipients` — recipients per port-25 transaction (default: `100`)
- `submission_max_recipients` — recipients per authenticated submission transaction (default: `50`)
- `submission_max_messages_per_minute` — accepted messages per authenticated account in a rolling minute (default: `30`)
- `http_max_connections` — open connections the admin console and webmail each accept (default: `4096`)
- `http_max_connections_per_client` — of those, the most from one address, or one IPv6 /64 (default: `512`). Everyone behind one NAT shares an address, and each phone (ActiveSync) and JMAP app holds a connection open while it waits for mail, so raise it for a large office
- `http_trusted_proxies` — reverse proxies whose `X-Forwarded-For` or `Forwarded` header names the client (default: none; see [Behind a reverse proxy](#behind-a-reverse-proxy))
- `submission_require_from_alignment` — when `true`, every parsed RFC 5322 `From` mailbox on authenticated submission must be the authenticated mailbox or an alias that delivers to it; missing, malformed, or mismatched author fields are rejected (default: `false`)
- `admin_password_policy` — rules for the admin console password, applied when it is set or changed: `min_length` (default `10`), `max_length` (`128`), `require_lowercase`, `require_uppercase`, `require_digit`, `require_symbol` (all `false`) and `forbid_username` (`true`). Also editable in the console under Settings → Authentication.

OAuth bearer authentication uses an RFC 7662 token-introspection authority configured under
the `security.oauth.*` settings. The endpoint must use HTTPS unless `allow_insecure_http = true` is explicitly
set for a trusted development environment. Configure `client_id` and `client_secret` together,
select the claim (`username`, `sub`, or `email`) that contains the local mailbox address, and use
`required_scopes`, `issuer`, and `audience` to constrain accepted tokens. Client secrets and access
tokens are redacted from diagnostics. Adding `OAUTHBEARER` or `XOAUTH2` to an IMAP or SMTP SASL
mechanism list without valid OAuth settings is a startup error.

Give the final address of every service that gets a token, a key or mail: introspection, DNS and AI
providers, off-site backups and Rspamd. A redirect from one of them is not followed; the error names
the address it led to.

## Delivery routes and smarthost

Outbound mail goes to each recipient domain's MX hosts unless a delivery route says otherwise.
Routes are stored in the database and managed on the console's **Routing** page or with
`rmail_ctl transport`:

```bash
# Send everything through a provider's submission port (a smarthost).
rmail_ctl transport relay '*' smtp.provider.example:587 --user relay@example.com
# A route for one domain wins over '*'; --implicit-tls uses TLS from the first byte (465).
rmail_ctl transport relay partner.example mx.partner.example:25
# Refuse a domain: 5xx bounces at once, 4xx keeps the message queued.
rmail_ctl transport reject old.example "550 5.1.2 This domain no longer accepts mail"
rmail_ctl transport list
```

Relay credentials are sent with AUTH PLAIN and only over TLS with a certificate that verifies
against the system's trusted CAs (or the relay's DNSSEC-signed TLSA records); a relay that offers
no TLS, or a certificate that does not verify, is not used. Install a private CA's certificate in
the system trust store to use a relay with an internal certificate. MTA-STS and DANE apply to MX delivery only, while REQUIRETLS messages still need TLS to the
relay.

When a relay refuses the username or password, its mail stays in the queue instead of bouncing.
The console's setup check names the relay and marks the route on the **Routing** page,
and `rmail_outbound` logs `relay_login_refused`. Correct the route and the waiting messages go out
at their next retry, or at once with **Retry now** on the **Delivery** page.

### Domains shared with another server

Capitals in an address of this server make no difference (`Bob@example.com` is `bob@example.com`),
neither to mail nor to signing in, and a new mailbox or alias cannot differ from another in capitals
only. This is so for the letters A to Z; others, such as `é`, have to be written as in the mailbox.
Should the database have two addresses that differ in capitals only, each is reached by writing it
exactly, and the one in lower case in any other way. The part before the `@` of addresses on other
servers, as in the targets of an alias, is passed on unchanged.

A domain counts as hosted here as soon as it has one mailbox, alias or catchall. Mail that signed-in
users send to any other address in it is refused with `550 5.1.1 No such user`. While mailboxes are
moving here one by one, or when a domain is split for good, tell rMail where the others are:

```bash
rmail_ctl transport relay example.com old-server.example.com:25
```

Mail to addresses that do not exist here then goes to that server. Its mailbox names are not known
here, so a mistyped address is accepted and bounces from there. Remove the route after the last
mailbox has moved (`rmail_ctl transport remove example.com`).

**Upgrading:** earlier versions relayed such mail by the domain's MX records. If the MX still points
at the other server, add the route before you upgrade, or your users cannot write to colleagues who
have no mailbox here yet.

## Outbound queue

A message that cannot be delivered yet is tried again after growing pauses until it is too old,
then returned to its sender. These settings (**Settings → Outbound queue**, or
`rmail_ctl settings set`) take effect when `rmail_outbound` restarts:

- `outbound.message_lifetime_hours` — how long mail is tried (default: `120`, 5 days)
- `outbound.bounce_lifetime_hours` — the same for bounces and other mail with an empty sender
  (default: `48`)
- `outbound.max_retry_interval_minutes` — the longest pause between attempts (default: `120`)
- `outbound.delay_notice_hours` — when the sender is told that a message is still waiting
  (default: `4`; `0` sends no such notice). Senders who did not authenticate only get the notice
  if they asked for it with `NOTIFY=DELAY`
- `outbound.sent_retention_days` — how long a copy of delivered mail is kept in
  `<mail_root>/outbound/sent/`, where it can be requeued (default: `3`; `0` keeps none)

A queued message for a mailbox of this server (a bounce to one of your users, say) goes out by the
domain's MX records too, and comes back in through the filter rules. When it finds no server that
way, because the domain has no MX record or this host cannot reach its own public address for an
hour, it is filed in the mailbox's inbox directly (`filed_locally` in the log; check the domain's
DNS when you see this). What a server answered stands, with one exception: nobody would hear that a
report written by this server was refused, so it is filed when another server refuses it. When this
server refuses it, by the recipient's own rules for example, it is not. Only this server's own
reports are filed for someone with filter rules; other mail for them is returned to its sender when
it is too old, since rules run only on mail that comes in over SMTP. A message that cannot be filed
is tried again, and returned when it is too old; one without a sender waits until the mailbox can be
written, but not for a full one. Of several mailboxes behind one address only those that do not have
it yet are tried again. A report for forwarded mail goes on to the original sender, and one to an
account that is gone to the domain's `postmaster`. A `reject` route for the domain stops all of
this.

A refusal by the recipient's server, or a recipient domain that does not exist, returns the message
at once. DNS timeouts and server failures never do. Messages queued by earlier versions follow the
same rules, counted from when they were queued. Earlier versions kept delivered mail for ever: the
first start of this version deletes copies older than the retention time.

## Forwarding and SRS

Aliases, catchalls and Sieve `redirect` that point at other servers forward mail with ARC sealing.
The next hop still checks SPF against the original envelope sender, which fails for most senders.
Set an SRS domain to rewrite that sender (Sender Rewriting Scheme):

```bash
rmail_ctl settings set security.srs_domain fwd.example.com
```

Forwarded mail then leaves with a sender like `SRS0=HHHHHHHH=TT=example.org=alice@fwd.example.com`,
and bounces to it within 21 days go back to `alice@example.org`. The SRS domain needs an MX
pointing at this server and an SPF record that authorizes it (for example `v=spf1 mx -all`; with a
backup MX, name the servers instead of `mx`).
Senders in hosted domains and null senders are not rewritten. The signing key is generated on
first start and kept in the settings database.

### Mail that names a domain of this server

A message from another server is passed on to a third only with a proof, when it would leave with a
domain this server sends for and its `From` address is in that domain or another of the same
organisation. The domain it leaves with is the sender's, the SRS domain for a rewritten sender, or
this server's host name when there is no sender. A proof is a valid DKIM signature of the `From`
domain's organisation, or SPF for a sender in it whose server hands the message over itself. SPF
does not count for mail that came over LMTP or was forwarded before. Without a proof,

- a Sieve `redirect` is left out and the message stays in the mailbox;
- an alias delivers to its mailboxes here and leaves the other servers out;
- an alias or catchall that leads only to other servers refuses the message with `550 5.7.1`. When
  other recipients of the same message have it, it is accepted for them, and the sender's address
  gets no report, since it may not be the sender's.

When a DNS failure may be the reason, the message is asked for again (`451 4.7.1`), and a `redirect`
is left out. The history on the **Messages** page gives the reason, and the log has it as
`not_passed_on`.

The rule does not apply to senders who signed in, to mail that leads to mailboxes here only, and to
mail that leaves with a sender domain (or, without a sender, a host name) that has no SPF record.
For mail over LMTP that last exception does not exist. What one address here passes on to another
goes out and comes back in. It counts as staying here when the domain has no
[delivery route](#delivery-routes-and-smarthost), a smarthost included, and its MX records name only
this server. Where the server's host name leads to a private address from the inside (NAT, split
DNS), the MX records have to carry that host name.

What this asks of an administrator:

- A service that sends in the name of one of your domains (a newsletter or shop system, a website, a
  printer) needs a DKIM signature of the domain, or the service's servers in the domain's SPF record
  and a return address in the domain. Where its mail goes through two aliases here before it leaves,
  it needs the signature.
- Programs on this machine that send without signing in (cron, web applications) are no exception.
  Let them sign in with an account.
- Name in a domain's SPF record only servers that check who sends in the domain's name. A backup MX
  or a gateway that takes mail from anybody should do that check itself, or stay out of the record.

### Mail loops

A message with more than 100 `Received` headers is refused with `554 5.4.6`. To stop most loops
long before that, a forwarded copy (alias, catchall or Sieve `redirect`) carries an
`X-RMail-Forwarded` header. It is computed from the address the copy was forwarded for and the
message's `Message-ID` with the server's own key, so senders cannot make one up. When such a copy
comes back to the same address it is not forwarded again: a `redirect` keeps it in the inbox, and an
alias refuses it with `554 5.4.6`, unless the alias also delivers to someone here. Loops are logged
as `forwarding_loop`. Delivery to a mailbox never looks at the header, so resent mail and mailing
list copies arrive as usual.

### When some recipients fail

A full mailbox is refused at `RCPT` with `452 4.2.2` when the message size is declared or nothing
fits any more, so the other recipients are not affected. (Accounts with a Sieve script that
redirects are not judged until the message is there.) If a message reaches some recipients and then
fails for others, it is accepted, and the envelope sender gets one failure report that names the
addresses they wrote to. When an alias reached some of its members, the report says only that, not
who they are or what went wrong. Who gets a report follows the rules for outbound mail:

- a sender who signed in gets the message back, or only its headers with `RET=HDRS`;
- any other sender gets the headers only (32 KiB at most), and no report when a mail loop is all
  that went wrong;
- a null sender, and one whose domain disowns the message (SPF `fail`, or a failed DMARC policy of
  quarantine or reject), gets no report, since it would go to a bystander. SPF `fail` does not count
  when the message passes DMARC and the envelope sender is in the `From` domain. For these senders,
  the space in every mailbox is checked before anything is delivered, and when an address they wrote
  to has no room at all, the server answers `452 4.2.2` for the whole message, so the client keeps
  it. Other failures, such as one full mailbox behind an alias or a disk error in the middle of
  delivery, are only logged, as `delivery_failure_unreported`.

### Malformed mail from other servers

Port 25 and LMTP accept lines longer than 1000 bytes, 8-bit text without `BODY=8BITMIME` and raw
8-bit headers without `SMTPUTF8`, as other servers do, and store them as they came. A forwarded copy
is put right for the next hop: long lines are folded and 8-bit header text is encoded (RFC 2047).
That breaks a DKIM signature over the original, which is what the ARC seal is for. Signed-in clients
are held to the standard. Bare CR and LF are refused everywhere, and an end-of-data sequence that
another server might read differently closes the connection (SMTP smuggling).

## LMTP local delivery

LMTP is disabled by default. Enable a TCP endpoint with, for example,
`rmail_ctl settings set global.listeners.lmtp '["127.0.0.1:24"]'`. The service requires `LHLO`, rejects SMTP
`HELO`/`EHLO`, does not offer `AUTH` or `STARTTLS`, and never queues remote delivery. Exact local
mailboxes, local catchalls, and aliases resolving to one local mailbox are accepted. Multi-target
or remote aliases are rejected during `RCPT` to prevent partial delivery and duplicate mail when an
upstream retries.

After `DATA` or the final `BDAT`, rMail returns one enhanced-status reply for every accepted `RCPT`.
This allows one mailbox to succeed while another reports a temporary condition such as quota
exhaustion. LMTP deliveries use the same scanners, indexed Maildir publication, quota enforcement,
tracking, and graceful shutdown as SMTP delivery.

## DKIM signing and inbound authentication

Inbound SMTP verifies SPF, DKIM, DMARC, and ARC with the system asynchronous DNS resolver. The DMARC
policy applies to mail from other servers on port 25, not to signed-in users or LMTP:

- with `global.enforce_dmarc` on, mail that fails a `p=reject` policy is refused with `554 5.7.1`;
  off, it goes to the Junk folder. `p=quarantine` always means the Junk folder;
- when a DNS failure hides an SPF or DKIM result that could have made DMARC pass, the message is
  deferred with `451 4.7.1` (or filed in Junk when not enforcing). If the policy itself cannot be
  looked up, the message is delivered;
- a message has one `From` header; more are refused with `554 5.6.0` (also from signed-in clients;
  over LMTP the message goes to Junk). Every author that a mail app may show is checked, also when
  the header is malformed. If they are in several domains, each domain is evaluated and the
  strictest result counts. A `From` with an address that cannot be read goes to Junk.

A signature counts when it is written as RFC 6376 has it, covers the whole body and the `From`
header, and has a key that is meant for mail and strong enough (RSA from 1024 bits, or Ed25519).
A signature that does not count is no fault of the message: it is treated as if it were not there,
and one good signature is enough.

**Signatures with `rsa-sha1` do not count any more** (RFC 8301 forbids them since 2018). Mail from a
sender that signs with nothing else is mail without a signature. When SPF does not pass for the
sender's domain either and its DMARC policy is `p=reject`, such mail is refused, or goes to Junk with
`global.enforce_dmarc` off. The result in `Authentication-Results` is `dkim=permerror`. Only the
sender can change this, by signing with `rsa-sha256`.

So that nobody can keep the server busy with one message, there are limits:

- of the DKIM signatures of a message, 10 are checked, those of the author's domain first. The
  others have the result `neutral`. Ordinary mail has one to four;
- a signature may name 256 header fields. One with more has the result `permerror`;
- an ARC chain may have 50 sets (RFC 8617). A longer one has the result `fail`.

A message that reaches one of them is delivered as its other results allow, and the log of
`rmail_smtpd` has a line `signature_limit_reached` that says which limit it was. When a key cannot
be looked up for now, the result is `temperror`, for that signature alone.

A header of more than 500 KiB or 5,000 fields is refused with `552 5.3.4`, as Gmail does: filters
could not read it in full. Over LMTP such a message goes to Junk.

Mail stored in a mailbox starts with `Return-Path` (the envelope sender) and
`Authentication-Results` (RFC 8601) under this server's host name. Incoming `Return-Path` headers
and `Authentication-Results` that claim to be from this server are removed, so a mail app or Sieve
script can rely on what it finds under that name. This also goes for LMTP: give a relay in front of
rMail a host name of its own if its results are to be kept. Over LMTP the header has no SPF result
and no DMARC failure, because the peer is not the sender's server.

Outbound messages are signed immediately before their atomic queue publication, with the keys
stored in the database. Create them with `rmail_ctl dkim` (or on the admin console's **Domains & DNS** page),
which prints the TXT record to publish:

```bash
rmail_ctl dkim add example.com mail2026                       # 2048-bit RSA
rmail_ctl dkim add example.com ed2026 --algorithm ed25519     # optional, RFC 8463
rmail_ctl dkim add example.com old --private-key key.pem      # import an existing key
rmail_ctl dkim list
```

The server signs what it answers for: mail of senders who signed in (webmail and mail apps included)
and what it writes itself. Mail from other servers that an alias, a catchall or a Sieve `redirect`
sends on is signed only when its sender was proved, for the domain of the envelope sender: that
domain has a key here, and the message arrived with a valid DKIM signature of the domain. That
signature has to cover the whole body and From, Subject, Date, To and Content-Type where the message
has them, with a key that is not in test mode (`t=y`). SPF does not count, since it is about the
server that handed the message over and not about who wrote it. A rewritten return address (SRS)
never makes a message this server's own. Everything else is forwarded without a new signature.
Signatures it came with stay, and the ARC set says how it arrived.

Every key of a sender domain signs its mail, so RSA and Ed25519 signatures go out side by side;
keep an RSA key, since many verifiers still ignore Ed25519. Signatures cover From, To, Subject,
Date, Message-ID, MIME-Version and Content-Type, and when the message has them Reply-To, Cc,
Content-Transfer-Encoding, In-Reply-To, References, List-Unsubscribe and List-Unsubscribe-Post. All
but the last four and MIME-Version are named once more than the message has them (RFC 6376 section
8.15), so a second one added on the way breaks the signature. A blank between the name of a header
and its colon is taken out before signing. Mail that already has a signature, and mail that is
forwarded, stays as it is: a header written like that is left out of the signature, and there is none
when it is the From header. Headers that servers and mailing lists add to a message,
such as Received or List-Id, change nothing. Bounces and TLS reports that
`rmail_outbound` writes are signed with the key of the server's host name, or of a domain above it
(`example.com` for `mail.example.com`). A domain without keys is sent unsigned; a key that
fails to sign stops the message from entering the queue.

`rmail_ctl dkim set-arc example.com mail2026` makes an RSA key the ARC identity. rMail then verifies
the incoming ARC chain of mail it forwards to remote targets (aliases, catchalls and Sieve
redirects) and adds an ARC-Authentication-Results, ARC-Message-Signature, and ARC-Seal set. A
chain with invalid continuity is forwarded unchanged rather than being extended with a misleading
local seal. `rmail_ctl dkim clear-arc` turns sealing off.

### Checking the published DNS records

The admin console's **Domains & DNS** page lists the records each hosted domain should publish and
looks every one of them up, with the server's own resolver. Each record is marked:

- **OK**, or **Can improve** when it works but is weak (DMARC still at `p=none`, or without a
  reporting address);
- **Missing**;
- **Different**, when something else is published (the page shows it next to the expected value);
- **Problem**, when what is published breaks the feature: more than one SPF record, an SPF record
  that does not cover the address `global.hostname` resolves to, a DKIM key that is not the one the
  server signs with, MX pointing at another host, or a service name behind Cloudflare's proxy;
- **Not checked**, when the lookup itself failed.

Records are judged by what they do rather than by their text, so an SPF record of your own that
covers the server is fine. The checks run every 30 minutes and when you press **Check again**;
broken required records (MX, SPF, DKIM, DMARC) appear in the overview's
[setup check](#security-and-setup-check) and are logged by `rmail_web` as `dns_check_failed`. A change you just made can take until the record's
TTL runs out to show, because the resolver in front of the server remembers the old answer.

### Zone file, provider hints and the authentication test

Each domain on **Domains & DNS** has three helpers:

- **Zone file** downloads the suggested records in BIND format (also at
  `/api/discovery/zone?domain=<domain>`), with long TXT values such as DKIM keys already split into
  255-byte strings. Most DNS providers can import it. It holds only the records mail needs, so
  import it into the zone rather than replacing the zone with it.
- When the domain's name servers belong to **Cloudflare** or **Amazon Route 53**, the page shows
  the quirks of that provider's control panel (proxied records, quoting of TXT values, how to
  import).
- **Test a message** signs a test message with the domain's DKIM keys, as outgoing mail is signed,
  and verifies it the way inbound mail is verified: against live DNS, as if it arrived from the
  server's sending address. It reports DKIM, SPF and DMARC with a sentence each. Nothing is sent,
  so it tests your DNS and keys, not a particular receiver's filtering.

### Received DMARC reports

The DMARC record suggested for each domain sends aggregate reports (`rua=`) to
`postmaster@<domain>`. Large receivers mail one a day. They are delivered like any other message,
and when one is about a hosted domain `rmail_smtpd` also keeps its totals (messages, how many
passed DMARC, and the sources that failed most) for 180 days. Reports are recognised by the
subject the RFC prescribes (`Report Domain: ...`) and may be gzip, zip or plain XML. A report whose
own message fails DMARC is stored but not counted. One that passes is filed under the domain it was
authenticated as, not the name it gives itself, and the console names those domains: nothing in the
protocol proves a reporter is entitled to report on your domain, so judge the numbers by who sent
them.

**Domains & DNS** shows the last 14 days per domain, and the
[setup check](#security-and-setup-check) turns what the server has seen into advice:

- **Tighten DMARC**: the domain is at `p=none`, the reports come from at least two senders, span
  about a week and at least 20 messages, and 98% or more passed. Change `p=none` to `p=quarantine`.
- **Mail is failing DMARC**: fewer than 90% passed. The suggestion names the top failing sources,
  which are either servers of yours missing from SPF and DKIM, or forgeries.
- **Record the abuse reports you are receiving**: ARF reports arrived (and passed DMARC) while
  `security.feedback_addresses` is empty. They were delivered but not recorded; the advice
  names the address they came to.

On the **Settings** page, features an admin is likely to wonder about carry a *Recommended* or
*Optional* label with a sentence on why, so optional features do not look like unfinished setup.

### Deliverability checks

Three things outside the domain's own DNS decide whether mail from a new server is accepted, and
the console checks them on the same schedule, once the server has a domain (results are on the
**Delivery** page):

- **Outbound port 25.** `rmail_web` connects to the MX hosts of gmail.com and outlook.com on
  port 25, over IPv4 and IPv6, says `EHLO` and `QUIT`, and sends nothing else. If none answers,
  the port is blocked (common at cloud and home providers): ask the provider to open it or
  set a smarthost under **Routing**.
- **Reverse DNS.** The address the server sends from must have a PTR record naming
  `global.hostname`, and that name must resolve back to the address. A valid PTR with another
  name is reported as "Can improve". The sending address is the one the probed server reports
  seeing, or else the machine's own public address, or else the host name's address record.
  IPv6 is only judged when the server can actually send over it.
- **Blocklists.** The sending address is looked up in Spamhaus ZEN, SpamCop, Barracuda and PSBL.
  Spamhaus refuses queries that arrive through large public resolvers; those show as "not
  checked" rather than as clean.

A blocked port or a listing appears in the setup check and in the log as `dns_check_failed`. With a default smarthost route (`*`), none of this is probed: receivers see
the smarthost's address, not the server's.

Optional outbound-worker tuning in `/etc/default/rmail`:

- `RMAIL_OUTBOUND_CONCURRENCY` — maximum simultaneous delivery tasks (default: `20`)
- `RMAIL_PER_DEST_LIMIT` — maximum simultaneous deliveries for one recipient domain (default: `5`)
- `RMAIL_IDLE_CONNECTIONS_PER_DEST` — reusable idle SMTP sessions retained for one MX host (default: `2`)
- `RMAIL_MAX_IDLE_CONNECTIONS` — total reusable idle SMTP sessions (default: outbound concurrency)
- `RMAIL_REQUIRE_DNSSEC` — check DNSSEC for every DNS answer about a recipient's domain (default:
  `false`). Unsigned domains still get their mail; an answer that cannot be shown to be genuine or
  unsigned makes mail wait. The name servers in `/etc/resolv.conf` must pass DNSSEC records on,
  otherwise all mail waits. DANE does not need this

When a name server gives no usable answer, mail waits. With several in `/etc/resolv.conf`, an answer
with records from any of them counts, and mail is returned for a domain that does not exist only when
none of them knows it and none fails. One that answers nothing at all for five seconds is waited for
once; after that it is still asked, but gets one second until it answers again, and five where mail
would go elsewhere or be returned without it. One that answers, but never a certain kind of question,
costs all its time (about 15 seconds) whenever the others have no such record: leave it out. When one
always fails, mail to a domain that does not exist waits until it expires
(`outbound.message_lifetime_hours`) instead of coming back at once. Restart `rmail_outbound` after a
change to that file.

While a name server is silent, and until its first answer after that, an MTA-STS policy whose DNS
record only this server knows can be missed. Policies that were fetched before stay in force until
their `max_age` ends or `rmail_outbound` restarts.

SQLite access uses shared, path-keyed connection pools. Each database is limited to eight open
connections with a five-second acquisition/busy timeout. Idle connections are retired after five
minutes; inactive database pools are evicted after fifteen minutes, and at most 1,024 mailbox
database pools are retained. This bounds file descriptors and prevents concurrent IMAP, SMTP, and
admin requests from creating a new connection for every command. A database that is replaced while
the services run (one account restored from a backup) is noticed the next time it is used.
Messages for one account are written one after the other, and 64 accounts at a time, so a burst to
one of them does not hold up the rest. A message waits for its turn for up to five minutes, with at
most a quarter of `smtp_max_concurrent_sessions` others for the same account; beyond that the
client gets `451` and sends it again. When the server stops, messages that still wait get `421` at
once. IMAP `APPEND` takes turns in the same way, for a minute.

When something keeps one of a mailbox's databases in use for longer than those five seconds (a long
import, a backup tool, a slow disk), apps are told to try again and never that a folder, calendar or
message is gone: webmail, CalDAV, CardDAV, ActiveSync and the files answer `503` with `Retry-After`,
JMAP `serverUnavailable`, IMAP `NO [UNAVAILABLE]` without ending the connection, and ManageSieve
`NO (TRYLATER)`. Webmail keeps showing what it has, says so, and asks again by itself. If only the
mail classifier's database is in use, messages are shown at once, without their labels and
suggestions (`labels_not_shown` in the log).

When a message from another server reaches some of its recipients and not others, and the failure
may pass, the client gets `451` and keeps the message (`message_wanted_again` in the log). Those
that have it already do not get it again when the client comes back within a day of its last try
(`delivered_earlier`). A full mailbox can last, so the sender gets a report about it at once. A
bounce, or mail whose sender domain disowns it, has nobody to tell: its client gets `452` for a full
mailbox and keeps it as well. All this needs a `Message-ID` and a `Date`, which nearly all mail has.
Without them the same message cannot be told from a new one: the sender gets a report, or, when
there is nobody to tell, everyone gets the message again until it was accepted. A mail program that
is signed in is not asked to send again, as it would send a new message: its user always gets the
report.

While the settings database cannot be read, nobody can say whose a message is. It is not sent on to
other servers then, nor refused for good: the client gets `451` before anyone has the message, and
sends it again. The same goes for the recipients' filter scripts and their domains' journal archives.

Never copy a database over one that is in use: use `rmail_ctl backup restore`, which swaps it.

Other programs may deliver into an account's Maildir (`tmp/`, then a rename into `new/`), move
messages to `cur/` or delete them. rMail notices from the directories' timestamps, normally the
next time anything looks at the folder. A file that lands in the same instant as one of rMail's own
deliveries can take up to a minute, because rMail lists a folder it writes to itself at most once
in that time. The first look at a folder with many new files indexes them in steps of about half a
second, so that deliveries continue meanwhile.

## Complaint feedback loops (ARF)

Large mailbox providers send an abuse report (ARF, RFC 5965) each time one of their users marks
mail from your server as spam, if you register for their feedback loop: for example Yahoo's
Complaint Feedback Loop, Microsoft's JMRP (with SNDS), and the loops of Fastmail, Comcast and
other ISPs, many listed by the providers' postmaster pages. Registration usually asks for the
sending IP addresses or DKIM domains and an address that receives the reports.

1. Create a mailbox or alias for the reports, e.g. `fbl@example.com` (an alias to an operator's
   mailbox works; the reports are ordinary mail and are delivered there too).
2. Tell rMail which addresses receive reports. A bare local part matches it in every hosted
   domain:

   ```bash
   rmail_ctl settings set security.feedback_addresses '["fbl@example.com"]'
   rmail_ctl settings set security.feedback_complaint_threshold 5   # 0 disables the warning
   rmail_ctl service restart --unit smtpd
   ```

   or set **Feedback loop addresses** under Settings → Filtering in the admin console.
3. Register that address with each provider's feedback loop. Keep DKIM signing on: several loops
   identify your mail by its DKIM domain.

Each report is stored (once per report Message-ID, for 180 days) and tied to the local sender: the
first of Original-Mail-From, the original Return-Path, Sender, From and DKIM `i=` that is a local
mailbox names the account; otherwise a hosted domain among them, or the DKIM `d=` domain, names
the domain. Reports that fail DMARC are kept but marked unverified, since anyone can send one. An
account that collects `security.feedback_complaint_threshold` authenticated complaints within 24
hours logs a `feedback_complaint_threshold` warning in the smtpd log, the usual sign of a
compromised account or an unwanted mailing.

See them in the admin console's **Delivery** page, or with:

```bash
rmail_ctl feedback summary --days 30          # complaints per account or domain
rmail_ctl feedback list --account alice@example.com
rmail_ctl feedback list --json --limit 500    # one JSON object per report
rmail_ctl feedback delete 42
```

Prometheus exposes `rmail_feedback_reports_total{type="abuse"}` (and `fraud`, `virus`, `other`,
`not-spam`, `auth-failure`, `unknown`). Reports larger than 4 MiB are delivered but not parsed.

## Retention and legal hold

**Retention** limits how long each domain keeps mail, in days (the **Retention** panel on the
console's Mailboxes page, or `rmail_ctl retention set <domain> --trash-days 30 --junk-days 30
--max-age-days 3650`; `retention list`, `retention clear <domain>`, and `retention run` to apply
it at once). Trash and Junk are emptied of messages that have been there longer than their limit
(counted from when they were moved there); the all-mail limit deletes anything older, by when it
was received, in every folder. Webmail applies the limits hourly. A domain without limits keeps
everything.

A **legal hold** on a mailbox (Legal hold in the console's mailbox editor, or
`rmail_ctl hold on|off|show <address>`) stops anything in it from being permanently deleted: by
the user in any mail app (IMAP EXPUNGE answers `NO [NOPERM]`), in webmail, over JMAP, POP3 or
ActiveSync (the phone gets the message back), and by retention, which leaves held mailboxes alone. Moving messages between folders
still works, and a folder can only be deleted once it is empty.

Removing a mailbox keeps its data, held or not: see
[Creating, changing and deleting mailboxes](#creating-changing-and-deleting-mailboxes).

## Journaling

**Journaling** keeps a copy of every message a domain sends or receives in an archive mailbox, for
compliance: set it in the **Journaling** panel on the console's Mailboxes page, or with
`rmail_ctl journal set <domain> <archive mailbox>` (`none` stops it; `journal list` shows them).
smtpd stores the copy when it accepts a message, so mail sent from webmail, mail apps and phones is
included, as is mail between the domain's own people (marked `internal`). Each copy is the message
as it arrived, below headers recording the direction and domain (`X-Rmail-Journal: inbound;
domain=example.com`), the envelope sender and every envelope recipient, Bcc included
(`X-Rmail-Journal-Recipient`, one per line). A message addressed to the archive mailbox itself is
not copied twice. Use a mailbox of its own for the archive and put it on legal hold (see above) so
nothing in it can be deleted; journaling failures are logged (`journal_failed`) and do not hold up
delivery.

## Backup and restore

The console's **Backups** page shows when the last backup worked, how large it is, where it is, whether
the nightly one is on and how the copy elsewhere went, and why one failed. From there:

- **Back up now** starts the same backup as the timer, with the same folder and number of days to
  keep. Further ones on the same day replace only each other. The
  console cannot write to that folder: it asks through `<mail_root>/restart-request`, as it does for
  restarts, and `rmail_restart.path` starts `rmail_backup.service`, which runs as `rmail`. Without
  these units the page shows the command.
- **Restore one mailbox** takes a mailbox out of any backup in the folder of the last backup or in
  `/var/backups/rmail`. The console first reads the backup and says when it was made, how many messages it
  has, how many are there now and when the newest of each arrived, and changes nothing until you confirm. It then does what `rmail_ctl
  backup restore --account … --force` does (see *Restoring* below). The mailbox has to exist, there
  has to be room for both, and a mailbox on legal hold is refused, since the mark itself would be
  exchanged. If the console is restarted meanwhile, the mailbox is as it was, or restored in full;
  look into the backup again to see which.
- **Moved aside by restores** lists the folders with what restores have replaced, for as long as they
  are there. The log has the path as well (`account_restored`, `aside`).
- The whole server is only restored at the command line; the page shows the commands.

The console offers no backup for download and shows none of the credentials for the copy elsewhere.

One backup or restore of an account runs at a time, whoever started it. One that is started at the command line
or by the timer waits up to six hours for its turn. While a backup is only being uploaded, a mailbox
can be restored already. A restore of the whole server is not part of
this: stop the services, and the timer if it is about to run.

Each backup is read back in full before it gets its name: every file has to be there, the
checksum has to match and the database has to be whole. Only then are older ones deleted. One that cannot be read
back is deleted and counts as failed, so what has the name of a backup was in order when it was made. (It
does not show that the disk is in order later on: `rmail_ctl backup restore` finds that out, and
changes nothing then.)

`rmail_ctl backup` makes and restores zstd-compressed tar archives of the server's data, while the
services keep running:

- `rmail_ctl backup create /path/rmail.tar.zst` backs up everything: the configuration file (when
  readable), the database (mailboxes, settings, DKIM keys, ACME state), the TLS certificate and key
  files, and the mail root (every account's mail, calendars, contacts, notes and settings, and the
  outbound queue). SQLite databases are copied with `VACUUM INTO`, a consistent snapshot; messages
  still being written (maildir `tmp/`) and SQLite side files are left out.
- `rmail_ctl backup create /path/ann.tar.zst --account ann@example.com` backs up one account.
- `rmail_ctl backup show <file>` says what a backup holds.
- Nightly backups: `systemctl enable --now rmail_backup.timer` runs `rmail_ctl backup rotate
  /var/backups/rmail --keep 7` at about 03:15 (`rmail-YYYYMMDD-HHMMSS.tar.zst`). Change the directory
  and the number of days with `RMAIL_BACKUP_DIR` and `RMAIL_BACKUP_KEEP` (`systemctl edit
  rmail_backup.service`). Copy the files off the machine too: a backup on the same disk does not
  survive the disk.

`--keep N` counts days: the newest backup of each of the last N days that have one is kept. Days without
one do not count, so nothing goes just because the server was off for a while. As long as there are fewer
than N days, the newest others are kept too, up to N in all. Backups with a date after the one
just made come from a clock that was wrong: they are counted by themselves and push out no others.
With `--keep 0` all are kept, and a file with another name than `rmail-YYYYMMDD-HHMMSS.tar.zst`, such as one
you made with `backup create`, is never deleted. If you run `rotate` several times a day with a timer of your own,
you have one backup from each earlier day, not one from each run; to keep every run, use `--keep 0` and
delete old ones yourself.

Off-site copies (optional): pick a target under **Backup upload** in the console's settings and the
nightly backup is copied there after it is made, keeping those of the last `backup_upload.keep` days by
the same rule (0 keeps all). A failed upload leaves the local backup in place and fails the timer's run, so it shows in
`systemctl status rmail_backup` and the journal.

**Each server needs its own prefix, container or folder there.** The names of backups do not say which
server they are from, and one is kept of each day: two servers that copy to the same place delete each
other's backups, and one of them can end up with none. The same goes for two servers whose
`RMAIL_BACKUP_DIR` is the same folder on a shared disk. If yours share a place now, give each its own
before the next night.

- **S3-compatible**: AWS S3, Google Cloud Storage (`https://storage.googleapis.com` with an HMAC key
  from *Cloud Storage → Settings → Interoperability*), Cloudflare R2, Backblaze B2, Wasabi, and
  self-hosted servers such as Garage, SeaweedFS or Ceph (turn on path-style addresses for those).
  Requests are signed with AWS Signature Version 4; backups above 64 MB go up as multipart uploads.
  A storage class can be set: `STANDARD_IA`, `GLACIER_IR` or `DEEP_ARCHIVE` on AWS, `NEARLINE`,
  `COLDLINE` or `ARCHIVE` on Google Cloud.
- **Azure Blob Storage**: a storage account and container, with the account key or a SAS token for
  the container (read, write, list, delete), and an optional access tier (`Cool`, `Cold`,
  `Archive`).
- **SFTP**: any SSH server, with a private key file without a passphrase that the `rmail` user can
  read. The OpenSSH `sftp` client is used; the server's host key is trusted on first connection and
  checked after that (kept in `<mail_root>/backup-known-hosts`). Files are uploaded under a
  `.partial` name and renamed when complete.

Archive classes and tiers (`DEEP_ARCHIVE`, `ARCHIVE`, Azure `Archive`) are by far the cheapest per
GB, but they charge for a minimum storage time (90 to 365 days, depending on provider and tier) even
when a backup is deleted sooner, and reading one back takes hours (a rehydration or restore request
at the provider first). Set `keep` with that in mind, or use a cool class (`STANDARD_IA`,
`NEARLINE`, `Cool`) for the recent copies. Backups hold password hashes, DKIM keys and every
message, and rMail does not encrypt them: use a private bucket or container, with the provider's
encryption at rest. `rmail_ctl backup upload <file>` uploads one by hand, `backup remote` lists the
uploaded backups, and `backup fetch <name> <file>` downloads one to restore it. On a new machine with no
database yet, give the same settings in the configuration file's `[backup_upload]` section (for
example `target = "s3"`, `s3_bucket = "…"`, `s3_secret_access_key = "…"`), fetch the newest backup
and restore it; the restored database brings the console's settings back.

Restoring:

- Run by root, `rmail_ctl` works as the services' user (see
  [Running the command-line tools](#running-the-command-line-tools)), so what it restores belongs to
  them. The backup must be somewhere that user can read, such as `/var/backups/rmail`.
- **A whole server**: `sudo rmail_ctl service stop`, then `sudo rmail_ctl backup restore <file>`. It
  refuses to write over an existing database or mail root; `--force` moves them aside first rather
  than deleting them, and is needed as soon as the services have been started once.
- **One account**: `sudo rmail_ctl backup restore <file> --account ann@example.com` takes it out of a
  backup of the server. From a backup of that account alone, `sudo rmail_ctl backup restore <file>` restores it under its own address, or
  `--as other@example.com` under another (the mailbox must exist to sign in). With `--force` the
  account's current data is moved aside. The services can keep running: the new data is swapped with
  the old in one step, so the account is complete at every moment. A command that is running just then
  may fail once. An account on legal hold is refused; take it off hold first.
- The restored folders are as they were in the backup, but everything that programs remember
  them by is new (UIDVALIDITY in IMAP, states in JMAP, sync tokens of calendars and contacts, sync keys and
  folder numbers of ActiveSync). Otherwise a program could take a new message for one it already knows. So mail
  programs and phones load the account again, which can take a while, IMAP sessions that have a folder open
  are ended, and `URLAUTH` addresses made before stop working. A whole server is restored in the same way, and
  accounts that were on legal hold still are.
- Either way the backup is unpacked in full and written to disk before anything in place is touched,
  so there has to be room for both. A restore that fails says why and leaves the data as it was; it
  can simply be run again.
- The configuration file in place is kept (the backup's is written beside it as
  `<config>.from-backup`), and so are TLS files that exist. Where the services' user may not write, as
  in `/etc/rmail`, both go next to the database instead and the command names them.

The command prints where the previous data is: `<database>.before-restore-<time>` and
`.before-restore-<time>` inside the mail root for a server, `Maildir.before-restore-<time>` beside the
new `Maildir` for an account. **Mail that arrived after the backup was made is only there.** Delete it
once you are sure that you need nothing from it. No backup contains it: otherwise each restore would make
every later backup larger by as much.

### After a restore that was killed

A restore that was killed, or cut short by a power failure, can leave more. The names are the same
beside the database, the configuration and the certificates, in the mail root (where they start with
the dot) and beside an account's `Maildir`:

- `….restoring-…` is an unpacked part of the backup. Nothing uses it, and it can be deleted. In the mail
  root and beside an account, the next backup or restore of an account does so, once it is ten minutes old. The
  same goes for what a killed backup leaves in its folder: `rmail-….tar.partial` and `.rmail-backup-…`.
- `….before-restore-<time>` is previous data whose replacement is complete, as above.
- `….swapping…` means that the restore stopped during the exchange. Delete nothing with such a name
  before you have the data you want in its place:
  - `….swapping-old…` is the previous data. For a server it can be a part of it, the rest being where
    it always was.
  - `….swapping-new-<time>` is what of the backup was not in its place yet.
  - `Maildir.swapping` is either the account's previous data or the unpacked backup. The one of `Maildir`
    and `Maildir.swapping` that has mail newer than the backup is the previous data (with no such
    mail, they hold the same messages, but flags and calendars may differ).

To go on, run the restore again with `--force`, for a server before you start its services. What is in
place by then goes aside too, with any mail that a service put there in the meantime, and what has
`swapping` in its name stays where it is. To go back to the previous data of an account instead, stop
the services, rename `Maildir` to another name if it exists, and rename `Maildir.swapping-old` (or
`Maildir.swapping`, if that is the previous data) to `Maildir`. For a server, finish the restore
first. Then stop the services, move what is in the mail root to another directory, and move there what
is in `.swapping-old-<time>`, and what that lacks from the new `.before-restore-<time>`; the database
goes the same way.

## Creating, changing and deleting mailboxes

Mailboxes are managed on the console's **Mailboxes** page or with `rmail_ctl`:

```bash
sudo rmail_ctl add-mailbox user@example.com --quota-mib 10240   # asks for the password
sudo rmail_ctl set-password user@example.com       # asks for the new password
sudo rmail_ctl set-quota user@example.com 20480    # 0 removes the quota
sudo rmail_ctl delete-mailbox user@example.com     # asks first; --yes in scripts
```

Both ask for the password twice without showing it. In a script, pipe it in as one line:
`pass show mail/user | sudo rmail_ctl set-password user@example.com`. `--password` also works, but other
users of the machine can see it in the process list while the command runs, and it ends up in the
shell history. `add-mailbox --no-password` creates a mailbox that only receives mail until a
password is set.

`add-mailbox` only creates: an address that already has a mailbox is refused with a non-zero exit
status and left as it is. Scripts that ran it again to change a password or quota should use
`set-password` and `set-quota`. A new password also ends the mailbox's app passwords; see
[Two-factor sign-in and app passwords](#two-factor-sign-in-and-app-passwords).

**Removing a mailbox** (in the console, or `rmail_ctl delete-mailbox <address>`) ends everything
the account could do or had shared: its password, app passwords and two-factor sign-in, filters,
vacation reply, shared folders and calendars in both directions, file links and scheduled
messages. Nothing stored is destroyed, held or not: the account's directory moves to
`<mail_root>/removed-accounts/<domain>/<name>-<time>/`, with its filters, shares and file list in
`account.json` and unsent scheduled messages in `scheduled/`. Retention does not reach it there,
and a new mailbox with the same address starts empty. To bring an account back, create the mailbox
again, stop the services and put the kept `Maildir` in place of the new one; to erase it, delete
the directory. The services can keep running, and the address can be used again at once;
`rmail_ctl` stays for ten seconds more so that sessions let go of the old data. A removal that was
interrupted is finished when `rmail_web` starts, or by running
`rmail_ctl delete-mailbox` again; until then the address cannot be given to a new mailbox. A mailbox
that is a journaling archive cannot be removed until journaling is changed. `rmail_ctl delete-domain <domain>` does the same for every mailbox of a domain and removes
its aliases, catchall, retention, journaling, two-factor and directory policies; DKIM keys and
delivery routes stay (`rmail_ctl dkim`, `rmail_ctl transport`). Aliases elsewhere that point at a
removed address are not changed.

## Account storage quotas

Storage quotas are optional and account-wide across every IMAP folder. Configure them from the
admin console's Mailboxes page, with `rmail_ctl add-mailbox --quota-mib` or later with
`rmail_ctl set-quota`; a quota of 0 removes the limit. Quota admission and message-index publication
share one immediate SQLite transaction, so concurrent SMTP deliveries and IMAP APPEND/COPY
operations cannot overrun a limit through a check-then-write race. SMTP reports `452 4.2.2` and
IMAP reports `[OVERQUOTA]`; IMAP clients can inspect usage with GETQUOTA/GETQUOTAROOT, and
JMAP clients with `Quota/get`. MOVE does not consume additional quota.

## Shared folders

Users can share a folder with other accounts on the server. In webmail **Share…** in the menu of a
folder offers "Can read" and "Can read and change" (mark, flag, add and delete messages, never
move them out); mail apps that support IMAP ACL (RFC 4314) can grant any rights with SETACL. The
recipient sees the folder under "Shared with me" in webmail and under `Other Users/<owner>/` in
mail apps. Flags such as read and starred are shared by everyone with access, and messages added
to a shared folder count towards the owner's quota.

Grants are kept in the database and follow a folder across renames. Administrators see every
share on the admin portal's Mailboxes page and can revoke them there or from the CLI:

```bash
rmail_ctl share list user@example.com
rmail_ctl share set user@example.com Projects colleague@example.com lr     # read
rmail_ctl share set user@example.com Projects colleague@example.com lrswite # read and change
rmail_ctl share set user@example.com Projects colleague@example.com none   # stop sharing
```

Deleting a folder or a mailbox removes its grants.

## Sending saved messages (URLAUTH and BURL)

Mail apps that support IMAP URLAUTH (RFC 4467) and SMTP BURL (RFC 4468), such as Apple Mail and
Trojitá, can send a message already saved in IMAP (usually a draft) without uploading it again:
the app asks IMAP to sign a URL for the message and hands that URL to the submission service,
which reads the message straight from the mail store. Thunderbird does not use BURL. Nothing
needs to be configured, but the URL must name this server: `global.hostname`, one of the
`acme.domains`, or a DNS name on the configured certificate. Set `global.hostname` (or the
certificate names) to the name mail apps connect to; otherwise GENURLAUTH is refused and apps fall
back to uploading the message.

Signed URLs act like passwords for one message, so they are not written to logs. Users revoke
them with RESETKEY from their mail app; a URL also stops working when its mailbox is deleted or
renamed, its message is expunged, or the user loses read access to a shared folder.

## Live SMTP watch and message tracking

`rmail_smtpd` and `rmail_outbound` publish protocol events over Unix datagram sockets beneath the
mail root. Events are also stored in `_tracking/events.sqlite`; watch mode consumes the IPC feed
directly and does not tail text logs.

The outbound worker, IMAP, SMTP/LMTP, admin web, and webmail services write one JSON object per
operational log event. Every record includes
`timestamp_unix_ms`, `level`, `component`, `event`, and a `fields` object. Delivery-related records
include stable `connection_id` and `message_id` fields where available, so operators can filter and
join events without parsing human-readable messages. IMAP events separately expose peer, transport,
command, tag, and session-state context while redacting authentication payloads. SMTP session events
include the same connection IDs used by live tracking, plus message IDs when a transaction has one;
low-frequency subsystem diagnostics retain their original message under a structured `message` field.
HTTP completion events expose a request ID, peer, method, path, status, and response size.

```bash
sudo rmail_ctl watch
sudo rmail_ctl watch --plain
sudo rmail_ctl track message-19abc123
```

The full-screen SSH-friendly view shows active inbound/outbound connections, reverse-DNS names,
SMTP phases and commands, reply codes, message IDs, and cumulative RX/TX bytes. `--plain` provides
a streaming format for pipes and minimal terminals. AUTH payloads and message bodies are not
recorded.

Durable history is bounded through the `global.tracking.*` settings: `retention_days` and `max_events`
set the age and count limits, and `max_refused_events` (200,000) is a separate count limit for mail
that was refused or never finished, so that a flood of it does not shorten the history of the mail
that arrived. Zero disables a limit. Every `prune_interval_seconds` one of the services removes what
is over the limits, in short steps of at most `prune_batch_size` rows with pauses between them; the
others do not wait for it longer than a step takes. Before it removes events because there are too
many, it counts them, in steps as well, and does so again when the last count is more than a day old.
An event dated more than a day ahead, from a time when the clock was wrong, is removed together with
the ones that were recorded after it.

### What happened to a message

The console's **Messages** page and `rmail_ctl messages` answer that from the same history:

```bash
sudo rmail_ctl messages search ann@example.org                       # sent or received
sudo rmail_ctl messages search example.org --role recipient --outcome waiting
sudo rmail_ctl messages search '<20261224.1@example.org>' --since 3d
sudo rmail_ctl messages show message-19abc123                        # --events adds the SMTP dialogue
```

- Search for a whole address or how it starts, a domain, a Message-ID, a tracking ID or the name of a
  queue file, and narrow the list by outcome and time. Letters are matched as they are: there are no
  wildcards. Both commands take `--json`.
- A history starts with where the message is now for each recipient, for example that the server for
  `example.net` answered `451 4.7.1` and when the next try is. Below it are the steps, oldest first:
  refusals and greylisting with the reply that was given, the reason for Junk (DMARC, the content
  scanner, a filter rule or the classifier), folders chosen by filters, forwarding, each attempt to
  send it, reports to the sender, and what administrators did in the queue. Copies, reports and
  automatic replies link to the message they came from.
- **What is kept**: envelope senders and recipients, Message-IDs, folder and server names, and what
  the servers and filters answered. Subjects and message content are never recorded. It is removed
  after the limits above.
- Only administrators can see it, in the console after signing in and on the server as a user who
  may read the mail root.
- An address that is refused again and again has its first 50 refusals of each hour recorded one by
  one; the others are only counted, and the count is shown with the results. An IPv6 `/64` is one
  address here. If a message from it is taken after all, that message has its history like any other.
- Mail never waits for the history, and a mail service starts whatever is wrong with it. While the
  database is locked, cannot be opened or has no room on the disk, `rmail_smtpd` and `rmail_outbound`
  each keep up to 8,192 steps in memory and try again every few seconds; what is beyond that, or cannot
  be written because the file is damaged, is left out. They log `history_unavailable` once, and again
  after an hour if it is still so, and `history_available` when it is over.
- A service that is stopped takes up to 5 seconds to write the steps that are waiting. If that is not
  enough, it logs `history_not_written` with their number, and they are lost, as they are when it is
  killed. A `rmail_queuectl` command that cannot record what it did within 30 seconds says so.
- A damaged history is not repaired. To start a new one, stop the services, move the directory
  `_tracking` in the mail root away and start them again.
- A search that takes longer than a few seconds, for example while the disk is busy, shows what it
  found so far; go on from there with **Older**, or with `--after` as the command prints it.
- After an update from a version without this page, older messages are not converted. They can still
  be opened by their tracking ID, and the page says from when on searches are complete. Services of
  both versions can run side by side; what an older one does is missing from the searches until it
  is restarted. After going back to an older version for a while, searches are complete again only
  from the next update on, and the page shows that time.

Outbound transport security:

- rMail advertises and relays RFC 8689 `REQUIRETLS`; such messages are never sent over plaintext, and the next hop must advertise `REQUIRETLS`
- rMail advertises RFC 3461 `DSN`, validates `ENVID`, `RET`, `NOTIFY`, and `ORCPT`, preserves those parameters through aliases and the private queue, and relays them to DSN-capable next hops. Requested success, delayed-delivery, and terminal-failure notifications use a null reverse path and `multipart/report; report-type=delivery-status`; `NOTIFY=NEVER` suppresses local bounces. A client that did not authenticate can write any address into `MAIL FROM`, so for its mail `NOTIFY=SUCCESS` is not honored (no success or relayed report is sent, and the request is not passed on) and failure or delay reports return the message headers only, whatever `RET` asked for.
- RFC 6710 `MT-PRIORITY` (MIXER policy) orders the outbound queue: urgent mail is claimed before normal and non-urgent mail. Only authenticated senders can raise a message's priority; mail from unauthenticated inbound clients can only be lowered. The priority is relayed to next hops that advertise the extension.
- RFC 2852 `DELIVERBY` deadlines are kept in the queue. When a `BY=...;R` deadline passes the message is returned with a 5.4.7 failure DSN and not tried again; a `BY=...;N` deadline sends one 4.4.7 delay DSN and delivery continues. `R` mail is only relayed to next hops that advertise `DELIVERBY`.
- RFC 1985 `ETRN` is offered on the inbound (port 25) service: `ETRN example.org` or `ETRN @example.org` makes mail queued for that domain due now. Requests are written to `<mail_root>/outbound/etrn/` and picked up by `rmail_outbound` within a few seconds. Each client may send 5 per minute and each domain gets at most one run per 5 minutes; unauthenticated clients are never told whether mail is waiting. Nothing needs configuring.
- MTA-STS policies are discovered through `_mta-sts.<domain>` TXT records, fetched over authenticated HTTPS, cached for `max_age`, and enforced against MX names and TLS certificate validation. When an enforced policy stops a delivery, the policy id in DNS is looked up again, and a new policy is fetched and applied at once
- Without DANE, an enforced MTA-STS policy, `REQUIRETLS` or relay credentials, TLS is opportunistic: a server that refuses STARTTLS or fails the handshake gets the message in plaintext, as one without TLS would. `rmail_outbound` logs `tls_fallback_to_plaintext`. Use DANE or MTA-STS, or REQUIRETLS, where that is not acceptable
- TLS failures are reported to the `mailto:` and `https:` destinations in `_smtp._tls.<domain>` RFC 8460 records as daily gzipped JSON (`application/tlsrpt+gzip`), by mail or HTTPS POST; mailed reports use a null reverse path to prevent loops and are DKIM signed (receivers must ignore unsigned ones, so the server's domain needs a key)

TLS policy is configured once with the `global.tls.*` settings. `minimum_version` accepts
`"1.2"` (the default, enabling TLS 1.2 and 1.3) or `"1.3"`. `cipher_suites` may be left empty for
Rustls safe defaults or set to an allow-list of Rustls cipher-suite names. Unknown suites, a suite
set incompatible with the selected protocol versions, partial cert/key configuration, and invalid
replacement certificates fail validation. The private key is a PEM file in PKCS#8, PKCS#1 (`RSA PRIVATE KEY`) or
SEC1 (`EC PRIVATE KEY`) form, without a passphrase. Of several keys in the file, the one that belongs
to the certificate is used, and a chain in the wrong order is put right.

TLS 1.3 connections use the hybrid key exchange `X25519MLKEM768` when both sides have it, and X25519,
P-256 or P-384 otherwise. Somebody may record encrypted connections now and wait for a quantum
computer; with the hybrid, such a recording is not expected to be decrypted. It protects nothing else:
certificates and DKIM signatures are of the usual kinds, and TLS 1.2 does not have it. There is
nothing to configure.

- **Connections to rMail** (webmail, admin console, IMAP, POP3, ManageSieve, SMTP and submission) and
  rMail's own HTTPS requests have it on every system. Current browsers use it by themselves; with
  mail apps it depends on the app and its system. The order of the client counts: one that has the
  hybrid but prefers X25519 gets X25519. To see it:
  `openssl s_client -connect mail.example.com:993 </dev/null | grep group` with OpenSSL 3.5 or newer.
- **Outgoing mail** uses the OpenSSL of the system, which has it from version 3.5 on: Debian 13 and
  Ubuntu 26.04 do, Debian 12, Ubuntu 22.04 and Ubuntu 24.04 do not. There, outgoing mail is encrypted
  as before, and an upgrade of the system is all it takes. What `/etc/ssl/openssl.cnf` says about
  groups applies.
- The first message of such a handshake no longer fits in one packet, and a few old servers and
  firewalls hang or hang up on that. When one does, outgoing mail tries once more without the hybrid
  on a new connection (`tls_retry_without_hybrid` in the log) and leaves it out for that server for a
  day. DANE, MTA-STS, `REQUIRETLS` and relay credentials demand the same of both tries.

The security check says under "Protection against quantum computers" what this server does.

A certificate and key that cannot be used, for example because they do not belong together, never
stop incoming mail. A running service keeps the pair it has. A service that starts logs
`tls_unavailable` with the reason and the repair, and runs without TLS: port 25 takes mail but does
not offer STARTTLS, ports 465, 993 and 995 close every connection, nobody can sign in over an
unencrypted connection from another machine, and the admin console and webmail use the self-signed
certificate. The files are looked at every 30 seconds, so a repaired pair is used within a minute
and without a restart (a changed setting needs one). With automatic certificates on, a key that does
not belong to the certificate, or a key file without one, also makes rMail request a new pair.

Set `ocsp_response` to a DER-encoded OCSP response file to staple it on every TLS service. The file
must be non-empty and no larger than 1 MiB; keep it with the certificate rather than under `/run`,
which is emptied at every boot. SMTP, IMAP, admin web, and webmail load the same
certificate, private key, policy, and optional OCSP response.

When `tls_cert` and `tls_key` are configured, SMTP, IMAP, admin web, and webmail share those
credentials and the web services serve HTTPS. Set `web_http_only = true` when a reverse proxy
terminates TLS; this affects only admin web and webmail and leaves mail-protocol TLS enabled.
Without configured credentials, admin web and webmail serve HTTPS with a self-signed certificate that
is generated once and kept in `<mail_root>/tls/selfsigned.pem` (browsers will warn); configure
`tls_cert`/`tls_key` or automatic certificates to replace it. SMTP and IMAP stay without TLS.

Each TLS daemon reloads its certificate when the certificate, key or OCSP file changes on disk
(checked every 30 seconds, after the files have stopped changing) and on SIGHUP
(`systemctl reload rmail_smtpd rmail_imapd rmail_web rmail_webmail`). The replacement certificate,
private key, version policy, and cipher policy are parsed and validated before the context used by
new connections is swapped atomically. Existing TLS sessions continue uninterrupted; a failed reload
keeps the previous context and is repeated every 30 seconds until it succeeds, so repaired
permissions are enough. Validation also requires a configured OCSP response to remain readable
and structurally usable. An external ACME client therefore only needs to replace the files.

### Automatic certificates (ACME / Let's Encrypt)

rMail requests and renews certificates itself; no certbot or other ACME client is needed. Configure
it on the admin console's **Certificates** page, or with `rmail_ctl settings set acme.<key> ...`
(settings database required). Changes apply to the next request without a restart.

- `acme.domains` lists the certificate names (empty uses `global.hostname`); `acme.email` is the
  optional account contact.
- `acme.ca` is `letsencrypt` (default), `letsencrypt-staging`, `zerossl` (needs `acme.eab_kid` and
  `acme.eab_hmac_key`), or `custom` with `acme.directory_url` (for example step-ca).
- `acme.challenge = "http-01"` needs the names to reach this server on port 80. Add
  `0.0.0.0:80` and `[::]:80` to `global.listeners.http`: `rmail_web` then answers challenges there and redirects every
  other request to HTTPS (to `global.http_redirect_url` when set, otherwise the requested host). The
  packaged unit grants `rmail_web` `CAP_NET_BIND_SERVICE` for this. If another web server owns port 80,
  forward `/.well-known/acme-challenge/` to the admin listener instead, which answers the same paths.
- `acme.challenge = "dns-01"` publishes `_acme-challenge` TXT records through `acme.dns.provider`:
  `cloudflare` (API token with Zone:Read and DNS:Edit), `digitalocean`, `desec`, `gandi` (personal
  access token) — all via `acme.dns.api_token` — `route53` (`acme.dns.aws_access_key_id` /
  `aws_secret_access_key`, allowed `route53:ListHostedZonesByName` and
  `route53:ChangeResourceRecordSets`), or `rfc2136` (`acme.dns.rfc2136_server`, `tsig_key_name`,
  base64 `tsig_secret`, `tsig_algorithm`) for BIND, PowerDNS, Knot and other servers accepting dynamic
  updates. The zone is found from DNS unless `acme.dns.zone` is set. Before asking the CA to validate,
  rMail waits (up to `acme.dns.propagation_timeout_seconds`) until every authoritative name server
  serves the records. DNS validation is required for wildcard names.

The certificate is written with atomic renames to `global.tls_cert` / `global.tls_key`. When those are
unset, it goes to `<mail_root>/tls/fullchain.pem` and `privkey.pem` (key mode 0600) and the settings
are pointed there automatically. Until one restart, the running services keep the certificate they
have, or stay without TLS: the log and the result say so, the Certificates page offers a **Restart**
button once the settings change, and `rmail_ctl acme issue` asks interactively. Later renewals are picked up by the file watch above. The key is ECDSA P-256. OCSP stapling (`global.tls.ocsp_response`) cannot
be combined with ACME certificates.

When both settings lead to one file, by the same path or through links, it keeps holding certificate
chain and key. The new file has mode 0600 and nothing else in it: the log says when other contents,
such as DH parameters, or read access for a group or everyone were lost. Symbolic links stay, also
those to a file that does not exist yet. Hard links are renewed one name after the other, so for a
moment one name leads to the new pair and the other to the old one. Where they cannot be linked again,
for example across mounts, each name gets a complete file of its own.

The services run sandboxed and can only write under their mail root, so certificates live in
`<mail_root>/tls` by default. If `global.tls_cert`/`global.tls_key` point somewhere rMail cannot write
(for example a leftover certbot path under `/etc/letsencrypt`), issuing installs into `<mail_root>/tls`
instead and points both settings there; the old certificate keeps serving until the services are
restarted once, and a service that could not use the old one has no TLS until then. To keep a custom directory, give it to the `rmail` user (`chown`) and run
`sudo rmail_ctl service paths --allow <directory>`, which lets `rmail_web` write there. The directory is checked before the CA is
asked for a certificate, so a failure never wastes an issuance.

`rmail_web` checks hourly and renews when the CA's ACME Renewal Information (RFC 9773) window opens,
or after two thirds of the certificate's lifetime when the CA offers none; renewal orders name the
certificate they replace. Failed attempts are retried after one hour, doubling up to a day. Account
keys, pending challenges and the last run's log live in the settings database, so the Certificates
page and `rmail_ctl acme status` show exactly what happened.

- `rmail_ctl acme issue` requests a certificate now (`--test` issues from Let's Encrypt staging and
  installs nothing).
- `rmail_ctl acme renew` renews only if due; `rmail_ctl acme status` shows the certificate and last run.

Health probes are exposed by `rmail_web` without authentication so an orchestrator can use them:

- `GET /healthz` (also `/health`) is a process-liveness check and returns `200` while the HTTP service is responsive.
- `GET /readyz` (also `/ready`) returns JSON and `200` only when every configured dependency is ready. It verifies queue writability, SQLite access, asynchronous DNS resolution, the complete TLS certificate/key/policy/OCSP bundle, connectivity to enabled ClamAV and Rspamd services, and that the services this server needs are running (see below). Unconfigured optional dependencies are reported as `skipped`; failures return `503` with per-component details.

Each service writes a small heartbeat file to `<mail_root>/run/heartbeat/` every 20 seconds and counts
as stopped once that is 90 seconds old. Age is measured on the monotonic clock, so setting the clock or
suspending the machine raises no alarm; heartbeats written on another host that shares the mail root
are compared by wall clock with five minutes of slack. The System page shows each service as running or
stopped with the time it was last seen, and the overview's setup check lists stopped ones. `/readyz` fails for the
services in `global.expected_services` (by default `smtpd`, `imapd`, `outbound` and `webmail`) that ran on
this server and stopped. Take a service off that list if you stopped using it. The classifier is
optional and never affects readiness unless you add it.

The web listener binds to loopback by default. If it is exposed on a public address, restrict these
probe paths at the reverse proxy or firewall because readiness details are intentionally useful to
operators.

The admin console uses dedicated browser routes for its main operating areas: `/` (overview),
`/setup`, `/accounts`, `/routing`, `/domains`, `/delivery`, `/messages`, `/organization`, `/settings`, `/certificates`,
`/observability`, and `/system`. These routes are served through the same single-page frontend, so a reverse proxy should pass unknown non-API paths to
`rmail_web` rather than returning its own 404 page.

### The outbound queue

The console's **Delivery** page and `rmail_queuectl` show the queue, the messages being delivered, the
failed ones and copies of sent ones. Every action applies to exactly the messages you chose in one of
these, never to messages being delivered:

```bash
sudo rmail_queuectl list --spool failed --domain example.org
sudo rmail_queuectl requeue --name 1712345678.12.ab.user_example.org     # one message, wherever it is
sudo rmail_queuectl requeue --spool failed --domain example.org          # asks, with the count
sudo rmail_queuectl delete --spool failed --sender news@example.com --yes
sudo rmail_queuectl delete --spool queue --pattern '1712*'
```

- `--pattern` has to match the whole file name, with `*` for any characters, and needs `--spool`.
  `--sender` and `--recipient` match part of the address, `--domain` the whole recipient domain.
- Waiting messages show how often they were tried and when they are given up (see
  [Outbound queue](#outbound-queue)). Requeueing a queued or failed message gives it the full time
  again. Requeueing a sent message sends it again; that works for one named message at a time, never
  in bulk.
- Deleting removes the message and its control record for good. Nobody is notified, not even the sender
  of a message that was still queued.
- A failed or sent message whose sender set a deadline for delivery (DELIVERBY `R`) that has passed is
  not requeued: it would only fail again and send a second report.
- `rmail_queuectl` exits with a non-zero status when a chosen message could not be changed or opened,
  when a named one had moved on, or when nothing was changed. No match for a filter is not an error.

**History** at a message in the queue opens what happened to it so far (see
[What happened to a message](#what-happened-to-a-message)).

### Settings and admin access

The configuration file only bootstraps `mail_root` and `db_path`. Every other setting lives in the
`settings` table of that database:

- Settings are edited on the console's **Settings** page or with
  `rmail_ctl settings list|get|set|unset`. Other keys left in the file are ignored, and each daemon
  logs their names at startup.
- Daemons read settings at startup and record the revision they loaded. The Settings and System
  pages show which services must be restarted (for example
  `rmail_ctl service restart --unit smtpd`) and which changed keys each one is waiting for.
- The Settings page's **Restart** button queues `<mail_root>/restart-request`; the root-owned
  `rmail_restart.path` unit (enabled by the package) runs `rmail_ctl service apply-request`, which
  restarts only the services waiting on saved changes. **Back up now** on the Backups page uses the
  same file to start `rmail_backup.service`; nothing else can be asked for there. The packaged units watch `/opt/rmail/mail`;
  edit `rmail_restart.path` and `rmail_restart.service` if `mail_root` differs (see
  [Where the services may write](#where-the-services-may-write)). Without the unit the
  page shows the `rmail_ctl service restart` command instead.
- Secrets (admin password hash, OAuth client secret, session signing keys) are stored in the same
  database and are never returned by the API.

Admin access uses a session cookie after signing in on the console; `/metrics` and the JSON API also
accept HTTP Basic authentication for scripts and Prometheus. State-changing API requests must send an
`X-Rmail-Admin: 1` header (CSRF protection).

Failed sign-ins to the console and webmail are limited in two ways. Five from one address within
ten minutes lock that address out for 30 minutes. After 20 at one account from addresses it has not
signed in from, further tries from such addresses are let through once every 30 seconds until an
hour has passed without failures. The account's owner is not held up by that on a browser or from
an address used before, with an app password, or where they are signed in already. An account that
has signed in from an address is counted apart there, so one user's wrong passwords do not lock out
colleagues behind the same address, and a phone that goes on trying an old password counts once.

Set the admin credentials with `sudo rmail_ctl admin-password`, or in the browser: without credentials,
`rmail_web` refuses to listen on non-loopback addresses, and on loopback it offers nothing but
creating the admin account. That takes a **setup code**, which shows that you run the server. A new
one is made each time `rmail_web` starts without an admin account; `sudo rmail_ctl setup-code` prints
it, and it is in the `rmail_web` log (`admin_setup_mode`). Open the console as `localhost`, by
address, or under the server's own host name; other names are refused during setup.

**Two-factor sign-in** for the console is turned on under **System**: the console then asks for a
code from an authenticator app (or a one-time recovery code) after the password. HTTP Basic cannot
ask for one, so it stops taking the password and takes only **app passwords** made on the same
page; give Prometheus and scripts one each, before turning it on. An app password cannot change the
admin account, its two-factor sign-in or its app passwords. Without phone and recovery codes,
`rmail_ctl two-factor reset-admin` on the server turns it off; app passwords stay until they are
revoked. Changing the admin password removes them, on the System page and with `rmail_ctl
admin-password` alike, unless you clear **Remove app passwords** or pass `--keep-app-passwords`;
scripts and Prometheus then need new ones.

Prometheus metrics are available from authenticated `GET /metrics`. Each daemon publishes an
atomic snapshot every 15 seconds, and the web service aggregates them with a bounded `component`
label (`smtpd`, `outbound`, `imapd`, or `web`). In addition to counters, rMail exports cumulative
histograms for:

- `rmail_dns_duration_seconds`
- `rmail_tls_handshake_duration_seconds`
- `rmail_scanner_duration_seconds`
- `rmail_queue_delay_seconds`
- `rmail_imap_command_duration_seconds`
- `rmail_database_wait_duration_seconds`

SMTP reply counts are exported as `rmail_smtp_responses_total` with bounded `direction` and `code`
labels. No hostname, address, mailbox, message ID, or command label is used in Prometheus metrics;
those high-cardinality details belong in message tracking instead.

## Webmail

`rmail_webmail` is the users' mail client: folders (create, rename, delete, nest with `/`), search,
paging, stars, move, archive, junk and delete (also in bulk), keyboard shortcuts, attachments
(downloaded under a sandbox; PNG, JPEG, GIF and WebP previewed inline), the raw source of any message
with its headers (**View source**, or download as `.eml`), light and dark themes, and a phone layout.
When mail organization is enabled with a fallback model, messages also offer **Summarize**,
**Suggest labels** and, with a model that writes text, **Find dates and contacts**: meetings,
appointments and deadlines the message mentions (relative dates read from the day it was sent)
with **Add to calendar**, and the sender's signature with **Save contact** (a known contact's card
opens with the new phone, company or title added). Nothing is added without the user's click.
Hosted models only receive a message when the user has agreed to that provider.

Archive, delete, junk and move offer **Undo**, which moves the messages back; deleting from Trash is
permanent and asks first. Mail deleted from someone else's shared folder goes to the owner's Trash,
and only the owner can bring it back. An Undo that could not reach the server offers **Try again**.
Sending waits ten seconds for **Undo** unless the user has
chosen another delay under **Settings → Writing**. When the server can't be reached, a bar says so
until it answers again. When the session ends while a message is being written, the message is kept in
the page (not with single sign-on, which leaves it) until the same user signs in there again.

The web apps' own files are served compressed (Brotli or gzip, made by `bun run build` next to each
file in `dist`) and cached by browsers: files under `/assets/` for good, as their names change with
their content, and the page itself after checking that it is current. API answers are never
compressed. A reverse proxy should pass `Accept-Encoding`, `ETag` and `If-None-Match` through and not
compress `/api/` either.

Webmail keeps its place (folder, message, calendar date, path in Files, settings section) after the
`#` of the address. Browsers do not send that part, so it is in no server's or proxy's log, and a
reverse proxy needs no rule for it. Browsers do keep it in their history and bookmarks. A search and
a contact are therefore only a random key there: the text is in the tab's session storage, for the
signed-in account, so Back and reload work and a bookmark or another tab shows the folder without the
search. Names of folders and files are in the address. Signing out clears the session storage and
takes the places visited since webmail was opened in that tab out of its Back list; the browser's own
history of visited pages stays, as for every site.

**Tasks**: webmail's Tasks view lists the to-dos (`VTODO`) of the user's calendars and of
calendars shared with them, grouped as overdue, today, upcoming, no date and done. Tasks are added,
ticked off, given a due date (with or without a time), a priority and notes, or deleted; other
properties (subtasks, alarms, categories, repeat rules) are kept. They are the same tasks CalDAV
apps show (Apple Reminders, Thunderbird, Tasks.org or jtx Board through DAVx5) and phones get over
ActiveSync. Ticking off a repeating task marks the whole task done.

**Notes**: webmail's Notes view keeps notes in the account's `Notes` folder, in the form Apple
Notes uses over IMAP, so iPhone and Mac Notes show the same notes for the mail account, and phones
get them over ActiveSync. A note's first line is its title. Webmail and phones edit notes as plain
text: formatting made in Apple Notes (bold, lists, checklists) is not kept when a note is edited
there. Pictures and files in it are kept, after the text. The folder is not shown among webmail's mail folders.

**Search by meaning** (with an embedding model configured): users turn it on under **Organize my
mail**; the classifier then indexes their folders (not Trash or Junk) in the background, newest
first, up to 256 messages per account per cycle, and forgets messages that are deleted or moved.
The search box then offers **By meaning**, which lists the open folder's messages closest to the
query, best first. An open message also lists up to five **Related messages** from any of the
user's folders, compared from the stored index alone (nothing is sent to a model). Turning it off
deletes the index. With a hosted embedding model, indexing and
searches only happen for users who agreed to that provider.

### Exchange ActiveSync

With **ActiveSync** turned on in the console's settings (`activesync.enabled`, off by default),
the mail apps built into phones (iOS Mail, Android's and Outlook's Exchange accounts) can sync
over Exchange ActiveSync (protocol 14.1) at `https://<webmail host>/Microsoft-Server-ActiveSync`,
without IMAP. In the phone, add an Exchange account with the address, the password (or an app
password when two-factor sign-in is on) and the webmail host as the server.

- Mail: the folder list (and creating, renaming and deleting folders), mail with read and flagged
  state both ways, deleting (to Trash) and moving, whole messages and attachments on request,
  sending, replying and forwarding (with a copy in Sent; the original is quoted or attached by
  the server when the phone leaves that to it, without whom it was secretly sent to), push (Ping)
  and the sync window the phone picks. A message the phone sends again because it got no answer
  goes out once.
- Search on the server: mail in every folder, or one, by text and date; and people in the
  domain's address list, if the domain has its directory turned on.
- Out of office: the phone's automatic reply is the account's vacation response, the same one
  webmail edits. There is one message for everyone; a phone can limit replies outside the
  organization to people in the contacts, but asking for replies only inside, or only outside,
  is refused.
- Contacts and calendars: the user's own address books and event calendars, both ways, through
  the same fields webmail edits (other vCard and iCalendar properties are kept). Events have
  their time zone, reminder, repeats and changed or cancelled occurrences both ways. A repeat
  ActiveSync has no words for is shown as the nearest it has, and kept unless the phone changes
  it. Of a meeting someone else organizes, only the reminder, privacy and busy state can be
  changed on the phone; anything else goes back as it was. Inviting guests from the phone sends
  invitations as webmail does, and a change only the user sees (a reminder) tells nobody.
  Subscribed calendars are read-only, and calendars shared with the user stay in webmail and CalDAV.
- Tasks: each calendar that takes to-dos is also a tasks folder (the default one is the phone's
  Tasks), with the title, notes, due date, importance (high, normal, low) and done state both ways;
  repeat rules and alarms stay as they are.
- Notes: the `Notes` folder is the phone's Notes (not a mail folder); each note keeps its id
  across edits, with the subject as its first line.
- Invitations show as meeting requests: accepting, declining or answering tentatively on the
  phone replies to the organizer and updates the calendar, as webmail's invitation card does.
- Provisioning answers with a policy that asks nothing of the device, and is not enforced:
  rMail does not manage or wipe devices.
- What each device has been sent is kept per account (`rmail-eas.sqlite` in the account's
  directory), so each sync sends only what changed.
- Requests may be 40 MB when they send a message and 4 MB otherwise. One answer carries about
  48 MB of messages and attachments; the rest follows in the next sync.
- A reverse proxy must pass `/Microsoft-Server-ActiveSync` through with request bodies up to
  40 MB and a read timeout above 30 minutes: push holds a request open until mail arrives.

### File storage (WebDAV)

With **File storage** turned on in the console's settings (`files.enabled`, off by default), every
user gets their own files: in webmail's **Files** view (folders, upload by button or drag and
drop, rename, delete, download) and over WebDAV at `https://<webmail host>/webdav/` for file
managers and sync apps (Windows "Map network drive", macOS Finder "Connect to Server", GNOME
Files, rclone, DAVx5 and the like). Clients sign in with the address and its password, or an app
password when two-factor sign-in is on.

- Files live in the account's directory under `rmail-drive/`, outside the mail folders, within
  `files.quota_mb` per user (1024) and `files.max_file_mb` per file (1024). Uploads stream to disk
  and stop when they would go over either. Every file and folder counts 4 KB besides its content,
  and properties count too; a folder holds up to 10,000 entries.
- WebDAV class 1, plus locks that are granted but not enforced (Finder and Windows ask for them
  before writing). Properties clients set are kept (up to 100 per file or folder). Quota is reported (RFC 4331).
- Downloads are always offered as files to save, never shown in the browser.
- A reverse proxy must pass `/webdav/` through with request bodies up to the largest file and a
  long enough timeout; webmail itself allows four hours per request there.

### Large files as links

With **Large files** turned on in the console's settings (`file_links.enabled`, off by default),
webmail offers files too large to attach (25 MB in all by default) as download links instead. The file is
uploaded in 8 MB pieces and kept in the account's directory (outside its mail folders); the
message gets a link (`https://<webmail host>/f/<token>`) that anyone who has it can use until it
expires, after which the file is deleted. Downloads are always offered as a file to save, never
shown in the browser. Limits: `file_links.max_file_mb` per file (512), `file_links.per_user_mb`
shared at a time per user (2048), `file_links.days` a link works (30). Users see and delete their
shared files, with download counts, under **Settings → Scheduled and shared files**. A reverse proxy must pass `/f/`
through and allow request bodies of at least 16 MB.

### OpenPGP and S/MIME

Users sign and encrypt mail with OpenPGP (RFC 9580, PGP/MIME as in RFC 3156) or S/MIME (RFC 8551)
under **Encryption** in webmail. Nothing needs enabling.

- All cryptography runs in the browser (OpenPGP.js and node-forge, loaded only when used). The
  server builds the message body (`/api/compose/entity`), the browser signs or encrypts it, and the
  server sends what it is given byte for byte; it never holds a usable private key or a decrypted
  message.
- Each user chooses where their own keys live: **in this browser only** (IndexedDB; other devices
  need the key imported too) or **on the server, locked** (stored in the account's store, still
  locked with the user's passphrase, so any device they sign in on can use them). Switching moves
  the keys; the server deletes its copies when keys go to the browser. A forgotten passphrase
  cannot be recovered.
- OpenPGP keys are made in webmail (Curve25519) or imported; S/MIME certificates are imported as
  `.p12`/`.pfx` (RSA). Other people's public keys and certificates are kept on the server for every
  device; a certificate from S/MIME-signed mail can be kept for its sender from the message, never on
  its own. Webmail always asks first and shows the address, the issuer (not checked) and the
  fingerprint: compare it with the owner in another way than by mail. When another key or
  certificate is kept for that address already, both are shown with their dates.
- Each address has one key and one certificate in use: the one that its user kept or chose last,
  whatever dates it gives itself. Mail to the address is encrypted with that one, and only its
  signatures count as the address's. The others stay in the list under **Encryption**, which shows
  what each one is used for and can put it to use again. When the one in use is deleted, none is in
  use until another is chosen, which webmail asks for there. While any is kept for an address, in use
  or not, somebody else's never counts as the address's. Before it encrypts, webmail loads the keys
  again: when another one is in use than when the message was begun, it asks first, and when they
  cannot be loaded, nothing is sent. Opening a signed message loads them again as well when that was
  more than a minute ago. The note says so while it lasts, and follows what they are now. When they
  cannot be loaded, it says from when the keys are that it goes by, does not call the signature good,
  and offers to try again. For databases from before this rule the key in use is the one added last.
  A certificate that is only good for signatures can be kept, but mail to its owner cannot be
  encrypted while it is in use. Where there is no key to encrypt with, the message says whose is missing.
  Signing with S/MIME uses the certificate for the From address.
- Signatures are checked when a signed message is opened; encrypted mail is decrypted on request,
  after the passphrase (keys stay unlocked until the tab is closed). Mail encrypted to someone is
  also encrypted to the sender, so the Sent copy can be read. Encrypted mail cannot have Bcc
  recipients (whose keys would show). Decrypted HTML is shown
  under a policy that loads nothing from the network. Lines in the headers inside a signed or
  encrypted message that are no header fields are listed above the message, up to 1000 characters.
- Whether a message is to be signed or encrypted, and with which kind of key, is kept with its draft
  and holds until the message is sent or its author changes it: on another device, after an undone or
  cancelled sending, and after another program has edited the draft (webmail says so then). When it
  is not known any more what was chosen, webmail asks before it sends. When in doubt it asks once too
  often: another program's draft can be taken for one that is gone, above all when it has the same
  subject or goes to the same people. For 30 days after a draft was found to be gone, one with
  nothing in common can be, too. When the chosen kind of key is gone, or the keys cannot be loaded,
  nothing is sent.
- When a draft is open in two windows and one chooses more protection, or sends it so, the other sends
  nothing before its user has been told. A page that was loaded before an update that brought this
  cannot send a draft that is to be signed or encrypted; it asks to be loaded again.
- An answer to an encrypted message starts as "Sign and encrypt", with the same kind of key, when the
  user has one. Every other message starts as "Not signed"; there is no setting for that.
- A draft is stored unencrypted until the message is sent, also that of a message to be encrypted;
  webmail says so beside the choice. The draft goes away when the message is sent. While the mailbox
  is busy that is tried again for about half an hour, as is keeping the copy in Sent, and the user is
  told what is still open. What the classifier does in the background (search by meaning,
  learning folders, labels) leaves out a draft that is to be encrypted, in whichever folder it is,
  and the **Assist** menu (summary, labels, dates) does nothing with one, whichever model is used.
  When another program has saved drafts while webmail knows of one to be encrypted, it cannot be
  told for sure which one that became, and all of those are left out, until 30 days after that one
  was missed. One that was changed elsewhere is read like other mail when nobody opened it in webmail
  for that long, or when it was moved out of Drafts by a program that does not mark it as a draft. Text that went to a hosted model before the choice was made, or before an update
  that brought this, cannot be taken back.
- The choice is in the draft's header (`X-Rmail-Draft-Protection`), which stays in the account: the
  submission service, JMAP and ActiveSync take it off before a message goes out. They refuse a draft
  that is to be signed or encrypted and is not (SMTP `554 5.7.1`, JMAP `forbiddenToSend`, ActiveSync
  status 120), as another mail app cannot know of the choice: send it from webmail, or choose "Not
  signed" there first. A mail app that writes the draft anew and sends that itself is not stopped.
- A signature counts as the sender's (green) only when the address in the key or the certificate is
  the one shown above the message. A valid signature by anybody else says that the signer is not the
  sender, and on a message without a valid sender address no signature counts. When the address is
  not the one the key is kept for, the note names the owner of the key, and it is a warning when
  another key is kept for that address. All addresses of a key are listed when it is added and in
  the settings; user IDs that the key has revoked are ignored.
- What stands under the note about a signature is what was signed and nothing else, for the text,
  the attachments, invitations, the preview in the list, and what an answer or a forwarded message
  takes over. Other parts of such a message are shown below it, under "Not part of the signed
  message". The server and the browser each find the signed part; when they do not agree, no
  signature counts and the message says so. A signed part inside a message that is not signed as a
  whole, such as one with the footer of a mailing list, is shown without a note.
- S/MIME signatures are read beside the message (`multipart/signed`) and around it
  (`application/pkcs7-mime` with signed-data, as Outlook can send), made with RSA (PKCS #1 v1.5) or
  ECDSA (P-256, P-384, P-521) and SHA-2; SHA-1 is noted as weak, MD5 counts for nothing. With several
  signers all signatures must be valid, and the others are named. A signature that is made in another
  way, such as with RSA-PSS or Ed25519, or that is not built as the standard says, is said not to be
  checkable. A signature around more than 5 MB is checked on request. Up to four signatures and
  encryptions around each other are opened.
- Limits: S/MIME certificates are not checked against trusted certificate authorities (the reader
  names the issuer); S/MIME signs and encrypts with RSA keys and AES-CBC content encryption (no `authEnveloped-data`);
  encrypted mail cannot be searched on the server; keys are not looked up automatically (no WKD or
  Autocrypt yet).

### Two-factor sign-in and app passwords

Users manage both under **Security** in webmail.

- **App passwords** are random per-device passwords (four groups of four letters, about 75 bits)
  for mail apps: IMAP, POP3, SMTP submission, ManageSieve, CalDAV/CardDAV and JMAP. Each has a
  name and shows when it was last used, and can be revoked without changing the account's
  password. Anyone can make them, with or without 2FA (at most 50 per account). Only their
  SHA-256 digest is stored, in the accounts database.
- **Two-factor sign-in** uses TOTP (RFC 6238: 30-second, six-digit codes from any authenticator
  app, set up from a QR code or the key shown) and ten one-time recovery codes. A code is accepted
  one step either side of now and never twice. Webmail then asks for a code after the password.
- With 2FA on, the account's password works only for webmail (with a code). **Mail apps must use
  an app password**; the main password is refused over every protocol, and SCRAM sign-in is not
  available for the account (its verifier comes from the main password), so clients use PLAIN
  over TLS with the app password.
- Turning 2FA on or off, making an app password or new recovery codes all ask for the password
  again; turning 2FA off or new recovery codes also take a code. Turning 2FA on or off signs out
  the user's other webmail sessions.
- Administrators can **require 2FA per domain** (the **Two-factor sign-in** panel on the Mailboxes
  page, or `rmail_ctl two-factor require <domain>` / `allow <domain>`). A user without it is
  then shown the setup instead of their mail at the next webmail sign-in, and webmail's API
  refuses everything else until it is on. Their mail apps keep working with the password until
  then, so devices are not locked out before the user can make app passwords. Webmail's Files
  view is held back in the same way.
- **Changing a user's password** as an administrator (the mailbox editor, or `rmail_ctl
  set-password`) signs them out of webmail and removes their app passwords
  and signed IMAP URLs, since whoever knew the old password may have made some. To keep the app
  passwords, clear **Remove app passwords** in the editor or pass `--keep-app-passwords`. Mail
  apps that are connected at that moment (IMAP, POP3, ManageSieve and SMTP submission) are signed
  out, as they are when an app password or the mailbox is removed. Filters are not touched: check
  them for forwarding you do not recognise.
- A user who lost both their phone and recovery codes gets **2FA turned off** by an administrator:
  the shield button on the Mailboxes page, or `rmail_ctl two-factor reset <address>` (their app
  passwords stay). `rmail_ctl two-factor status <address>` shows the state and app passwords.

### Single sign-on (OpenID Connect)

Webmail can sign people in through an OpenID Connect provider (Google, Microsoft Entra ID,
Keycloak, Authentik and others) next to the password form. Register a web application with the
provider, with `https://<webmail host>/api/oidc/callback` as its redirect URI and the `openid` and
`email` scopes, then fill in the console's **Single sign-on** settings (`oidc.issuer`,
`oidc.client_id`, `oidc.client_secret`, `oidc.button_label`) and turn it on.

- The provider's email address must be an existing mailbox (not an alias);
  sign-in does not create mailboxes. By default the provider must mark it verified
  (`email_verified`). Turning `oidc.require_verified_email` off lets anyone whose provider account
  can set its own email address sign in as that mailbox, so leave it on unless the provider only
  ever issues addresses it controls. The issuer is checked when the settings are saved.
- Signing in this way stands in for the password and the two-factor code: the provider is trusted
  to ask for its own. A domain that requires two-factor sign-in still has users set it up.
- It uses the authorization code flow with PKCE, a nonce and a state cookie. The ID token comes
  directly from the provider's token endpoint over TLS, so its issuer, audience, expiry and nonce
  are checked rather than its signature (OIDC Core 3.1.3.7). The issuer must be HTTPS (plain HTTP
  only on the loopback address).
- Mail apps (IMAP, SMTP, CalDAV, ActiveSync) keep using passwords or app passwords, and the admin
  console keeps its own sign-in.

### Sending

Compose, reply, reply all and forward (with attachments up to 25 MB in total by default, see `security.max_message_bytes`) go through this
server's own submission service. Webmail does not hold users' passwords, so it signs in to submission
over loopback with SASL `X-RMAIL-WEBMAIL`, presenting a shared secret and acting as the signed-in user:

- The secret is `<mail_root>/run/webmail-submission.key`, created on first use with mode `0600`.
  Webmail and SMTP run as the same `rmail` user; no other local user can read it.
- `rmail_smtpd` accepts the mechanism only on the submission service and only from a loopback
  address, never advertises it, and counts failures towards the usual authentication lockout.
- After that the session is an ordinary authenticated submission for that user: the sender must be
  the user's own address or an alias that delivers to them, and rate limits, content scanning, DKIM
  signing and local, alias and remote routing all apply as for any mail client.
- Webmail needs a submission listener it can reach on loopback: a wildcard (`0.0.0.0:587`,
  `[::]:587`) or loopback address in `listeners.submission`. Without one, sending is off and webmail
  hides Compose. Restart webmail after changing the submission listeners.

Scheduled sending (SMTP `FUTURERELEASE`, JMAP delayed send) keeps messages in
`<mail_root>/outbound/held/` until their release time, up to 30 days ahead. The outbound worker
then submits each one to the submission service as its sender, the same way webmail does, so it
needs the same loopback submission listener; without one, neither form of scheduling is offered. A
recipient refused at release (an address that no longer exists, say) does not keep the message from
the others: the sender gets a notice in their inbox with the message attached. Temporary refusals,
such as a full mailbox, and an unreachable submission service are tried again for two days first,
not counting time the worker was not running. When the service got a message but its answer was
lost, or the worker was killed before it heard, the message may have been sent, so it is sent again
only twice, one and six hours later, before the sender is told. The message is deleted only when
everyone has it or the sender got it back. If the notice cannot be stored, because the sender's own
mailbox is full, say, it is tried again every hour.

Webmail lists all of these under Settings → Scheduled and shared files, with the reason for a delay.
A message can be taken back as a draft until it is handed over (an encrypted one is opened with the
user's key to be edited); one that may have been sent can
only be stopped from being sent again. The worker hands over four messages at a time, one of each
user, so a user with many due messages does not hold up the others; one that takes longer than 30
seconds makes room for another, up to 32 of them. When it is stopped it finishes those first, for
up to 80 seconds; `TimeoutStopSec=90s` in its unit allows for that. An entry that cannot be read is
logged as `held_entry_damaged` and left in place.

- The mail root needs a file system with `flock`. Without it no scheduled message is sent: each
  attempt is logged as `held_release_failed`, and webmail says so once a message is 15 minutes late.
- Versions before this one do not know how often a message may have been sent. After a downgrade
  such messages are sent again as if they were new, so stop them in webmail first.

A copy of each sent message (including Bcc) is saved to Sent; replies mark the original
`\Answered` and forwards `$Forwarded`. Drafts are saved to Drafts and can be reopened and sent.
A draft stays from the address it was saved with. When that is not one of the user's any more (an
alias was removed, say), webmail says so and sends nothing until they have chosen another one. A
sender field that cannot be kept becomes `unknown@sender.invalid`; the submission service refuses
mail from that address, whatever `security.submission_require_from_alignment` says. When no answer
comes to a message that is being sent, webmail offers to stop waiting after 30 seconds and says that
the message may have been sent: look in Sent before sending it again.

### Writing suggestions (AI)

Composing can offer AI suggestions: a short continuation shown in grey after the cursor when the
user pauses typing (Tab or a tap accepts it, Esc or typing on dismisses it), in the rich-text and
the plain-text editor, and a **Rewrite** menu that makes the selected text shorter, more formal,
friendlier or fixes its grammar; the result is shown first and replaces the selection only when the
user accepts it (one undo step).

Suggestions come from any OpenAI-compatible Chat Completions endpoint: OpenAI, OpenRouter, or a
local server such as Ollama or vLLM. They are off by default. Set them up under **Writing
suggestions** on the admin console's Settings page (or the `compose_ai.*` settings); changes apply
without a restart:

| Setting | Meaning |
| --- | --- |
| `compose_ai.enabled` | Offer suggestions to users who opt in. |
| `compose_ai.base_url` | API base; `/chat/completions` is appended. Default `https://api.openai.com/v1`; e.g. `https://openrouter.ai/api/v1`, or `http://127.0.0.1:11434/v1` for Ollama. |
| `compose_ai.api_key` | Bearer token, write-only (the console only shows whether it is set). Empty for servers without keys. |
| `compose_ai.model` | Model id at the provider. Empty keeps suggestions off. |
| `compose_ai.timeout_ms` | A request taking longer is dropped (default 8000). |
| `compose_ai.requests_per_minute` | Per user; continuations and rewrites both count (default 30). |

Then each user turns on **Writing suggestions** in webmail under **Settings → Writing**, which names the
service's host so they know where their draft goes.

Choosing a model: ghost text is only useful if it appears within a second or so of a pause, so
small, fast, non-reasoning models suit it best (a "mini" or "nano" class model from a hosted
provider, or a 1–8B instruction-tuned model on a local GPU). Good starting points are
`gpt-6-luna` on OpenAI, `openai/gpt-6-luna` on OpenRouter, or `qwen2.5:7b-instruct` on Ollama.
OpenRouter model ids look like `provider/model`; OpenAI's own API takes the bare name. Hosted
providers retire small models often, so check their deprecation lists when picking one.

Reasoning models (OpenAI's o-series and GPT-5) work but add seconds of hidden thinking, so raise
the timeout if you use one. They refuse `max_tokens` and `temperature`; when a model answers the
first request that way, webmail retries with `max_completion_tokens` (plus room for the
reasoning), low reasoning effort and the instructions as a `developer` message, and keeps using
that form for the model until it restarts. Any model choice is yours; rMail does not pick one.

How requests are made:

- The browser only talks to webmail; webmail calls the provider, so the API key never reaches a
  browser. A suggestion is requested about 400 ms after the last keystroke and asks for about 30
  tokens (one sentence); each keystroke cancels the pending one. Webmail streams whitespace while
  waiting, so a browser that has given up is noticed within half a second and the provider request
  is dropped with it. Reverse proxies should not buffer `/api/compose/assist` (webmail sends
  `X-Accel-Buffering: no` for nginx).
- What is sent: the draft around the cursor (up to 2,000 characters before and 500 after, without
  the signature), the subject and, in a reply, the start of the quoted original (up to 1,500
  characters). A rewrite sends the selection and the subject; selections over 4,000 characters are refused rather than cut, since the result replaces the whole selection. Nothing else
  from the mailbox is read. Webmail trims to these limits whatever the browser sends.
- While **Encrypt** or **Sign and encrypt** is chosen for a message, nothing of it is sent, and there
  are neither suggestions nor rewrites. What was written before that may have been sent already.
- Prompts and answers are not logged. Failures are logged by kind with the provider's status and
  error code only, since provider error messages can quote part of the key.
- The quoted original was written by someone else and may try to instruct the model; suggestions
  are only ever inserted as plain text after the user accepts them.

### JMAP

Webmail also serves JMAP (RFC 8620, RFC 8621, RFC 9404 blobs, RFC 9425 quotas, and RFC 9610
contacts) for clients that speak it, on the same listener: the session resource at
`https://<webmail host>/.well-known/jmap` (also `/jmap/session`), with the API, uploads, downloads
and push under `/jmap/`. Nothing needs enabling.

- Clients sign in with HTTP Basic, the account's address and password, on every request.
  Failures count towards the same lockout as webmail sign-in. A verified password is remembered
  for 15 minutes, as long as the stored password is unchanged. With `[security.oauth]` configured,
  Bearer tokens are accepted too.
- Clients find the server through the `_jmap._tcp.<domain>` SRV record in the domain's suggested
  DNS records. It names port 443 when webmail listens on loopback or `web_http_only` is set (a
  reverse proxy in front), otherwise webmail's own port.
- A reverse proxy must pass `/.well-known/jmap` and `/jmap/` through, and must not buffer
  `/jmap/eventsource/`: push is a long-lived response (for nginx, `proxy_buffering off` and a
  `proxy_read_timeout` above 30 minutes, after which the server ends the stream and the client
  reconnects).
- Sending uses the submission service as webmail does, so it needs the same loopback submission
  listener; without one the server does not offer the submission capability. The From address
  and envelope sender must be the identity's address, and the submission service decides whether
  the user may send as it.
- Files that apps upload, or put together from others (`Blob/upload`), are kept for a day in
  `jmap-uploads` next to the user's mail and do not count towards the storage quota. For one user
  they take up at most 1 GiB, or eight times the largest upload where that is more, and there are at
  most 4000; beyond that the oldest are deleted first, right after a new one is stored.
- Apps see the user's own storage quota, the same numbers as over IMAP, and are told when it
  changes.
- Mailboxes shared with the user appear as one more JMAP account per owner, within the rights
  granted (see Shared folders).
- Calendars over JMAP (following the JMAP Calendars Internet-Draft, revision 32) are the user's
  CalDAV calendars, with events as JSCalendar: title, description, a location, times and time
  zone, all day, a simple recurrence and attendees. Other iCalendar properties are kept on edits;
  JSCalendar properties the server cannot store are refused. Guests hear of a JMAP change only
  when the client asks (`sendSchedulingMessages`). Invitations are answered in webmail or a
  CalDAV client.
- Contacts over JMAP are the user's CardDAV address books (not those shared with them), so a card
  changed in a JMAP client reaches CardDAV apps and webmail and the other way round. Clients edit
  the fields webmail shows (name, emails, phones, organization, title, birthday, note, addresses);
  any other line of a vCard is kept, and JSContact properties the server cannot store are refused
  rather than dropped. The directory address book is read-only.
- A client's vacation response (out of office) is kept in the database and answered at delivery,
  alongside the account's own Sieve script rather than replacing it. It follows Sieve vacation's
  rules: one reply per sender per week, and none to lists, automated mail or the user's own
  address. Webmail edits the same reply under **Out of office** (with optional start and end
  dates, and an option to reply only to senders in the user's address books, the directory
  included) and shows a banner while it is on.
- **Filters** in webmail edit the account's Sieve script, so the rules run at delivery whatever app
  the mail is read in. Rules match From, To/Cc, Subject, any header or the size, and move, mark
  read, star, label, forward (keeping a copy or not) or delete. Webmail keeps them in a script
  named `webmail` with the rules recorded in a comment at its top. An active script from
  elsewhere (ManageSieve, or `webmail` edited by hand) is never overwritten unasked: webmail shows
  it as text and checks edits with the delivery parser, and replacing it with rules keeps it,
  switched off.
- Hand-written scripts can use the Sieve extensions listed in the README. Some behaviour to know:
  - `reject` and `ereject` refuse the message in the SMTP reply when none of its recipients took
    it. When others did, a sender that signed in gets a report. Any other sender address may be
    forged, so nothing is sent to it, and the message stays in the inbox of the account that
    refused it (`sieve_reject_kept` in the log).
  - `envelope "to"` and `:detail` see the address the sender wrote. Mail for `user+detail` needs
    an alias or a catchall that leads to the account.
  - `fileinto` creates missing folders until the account has 1000; mail for further ones goes to
    the inbox. So does a message whose copies cannot all be stored, for example for lack of
    space: then the inbox gets one copy and the folders none.
  - A script answers a message once (`vacation`). Like failure reports, automatic replies are not
    sent to a sender whose domain disowns the message; this also goes for the vacation setting.
  - Limits: 1 MiB of script, 32 levels of nesting, 64 different actions with 4 redirects among
    them, and a fixed amount of work for each message, stopped after 4 seconds in any case. Regular
    expressions are not supported.
  - Two messages for the same account are filtered at a time, and 16 in all. One that waits
    longer than 10 seconds, or needs more than 2 minutes for all its recipients, is delivered to
    the inbox without its filter (`sieve_script_failed` in the log).
  - When none of the account's own copies can be stored (a full mailbox, say), the script does
    nothing else and the client hears of the failure: no redirect, reply or `discard`. A rule that
    forwards and keeps a copy therefore forwards once there is room for the copy. If another
    recipient took the message, it is forwarded at once and the sender gets a failure report.
  - A script that fails while it runs is logged as `sieve_script_failed`, one that cannot be read
    as `sieve_script_invalid`, and the message goes to the inbox.
- Uploads are limited to the largest message (`security.max_message_bytes`, at least 16 MiB) and are removed after a day unless used.

### Calendars and contacts

Webmail also serves CalDAV and CardDAV under `/dav/`, on the same listener and with the same
sign-in as JMAP (address and password, or a Bearer token with OAuth configured). Every account
starts with a calendar and an address book; clients can create more, and deleting the defaults is
respected.

- Clients that ask for a server name find the service through `/.well-known/caldav` and
  `/.well-known/carddav`, or through the `_caldavs._tcp` and `_carddavs._tcp` SRV records (and
  their `path=/dav/` TXT records) in the domain's suggested DNS records. Thunderbird's autoconfig
  lists the calendar and address book too. In DAVx⁵ or on Apple devices, the address is the
  webmail host name; some clients want the full `https://<host>/dav/` URL.
- A reverse proxy must pass `/.well-known/caldav`, `/.well-known/carddav` and `/dav/` through,
  with every method (PROPFIND, REPORT, MKCALENDAR and the rest), and also PROPFIND, REPORT and
  OPTIONS on `/`, where some clients start.
- Clients can move and copy events and contacts between calendars and address books. Guests hear
  nothing when a meeting moves between its owner's calendars. A meeting cannot be moved into
  another account's calendar, since the guests answer to the organizer's account.
- Calendars and contacts are stored in each account's state database next to its mail index, so
  they are backed up with the mail directory. One object may be up to 5 MiB.
- The server schedules meetings (CalDAV scheduling, RFC 6638), so clients such as Thunderbird and
  Apple Calendar leave invitations to it. Attendees with an account in the organizer's domain get
  invitations, updates and cancellations straight into their calendar (and schedule inbox), and
  their answers update the organizer's copy. Everyone else, including accounts in other domains on
  the same server, gets an invitation email with the event attached, sent through the submission
  service like any other mail; with no loopback submission listener, those attendees are marked
  undeliverable (`SCHEDULE-STATUS` 5.1). Each attendee gets only the occurrences of a recurring
  meeting they are invited to. A message that cannot be delivered at the moment (the attendee's
  mailbox is busy, or the submission service is down) is kept and mailed later, like a scheduled
  message. It then arrives as an invitation email like one from outside: a kept invitation is not in
  the calendar until it is accepted, and a kept change or cancellation leaves the guest's copy as it
  is until they apply it. When that is not possible, or the attendee's address is refused, the
  sender gets a message in their inbox that says who was not told. Messages about one event reach
  each person in order: a kept one is withdrawn when something newer about the event is sent to
  them, and someone whose invitation never went out is not sent a cancellation either. A kept
  message that has already left as an email, and is delayed on its way, counts when it arrives, like
  any other email. Free-busy lookups answer for accounts in the asker's domain, and for accounts in
  other domains here whose administrator shares the domain's free-busy times with the whole server
  (the **Free-busy** column of the console's **Directory and free-busy** panel, or `rmail_ctl
  directory free-busy <domain> on`). Free-busy shows only when someone is busy, never what the
  events are; it is off by default. A calendar a client marks as not affecting availability
  (`schedule-calendar-transp`, such as birthdays) is left out.
- Invitation emails received from other servers (and from accounts in other domains here) are
  delivered as usual and their invitation, cancellation or reply is also put in the account's
  schedule inbox, where calendar clients offer it. Invitations and cancellations are never written
  into calendars by the server, since anyone can send mail; the user accepts them in their client
  or in webmail, where a message carrying an invitation shows the event with Accept, Maybe and
  Decline. Answering there stores the event in the user's default calendar (or updates their
  copy) and sends the reply through scheduling, as a CalDAV client's change would; an older
  version of an invitation than the calendar holds can no longer be answered.
  A reply updates the organizer's event at once only when the replying attendee is invited and the
  message passed DMARC for the attendee's domain (or was submitted here by the attendee's own
  account); a domain without a DMARC record is not vouched for, so its replies stay in the inbox
  for the client to apply, or for the organizer to apply with **Update my calendar** on the reply
  in webmail. A cancellation is applied the same way, with **Mark cancelled in my calendar**.
  A guest can also **Propose a new time** from the invitation card, with a note; the proposal
  (iTIP `COUNTER`, RFC 5546) goes to the organizer by email, whose webmail shows the event's
  current and proposed times with **Accept new time** (the event moves, its sequence goes up and
  every guest is sent the update) or **Decline** (the guest gets a `DECLINECOUNTER`). Proposals
  are never applied automatically. Quarantined mail and mail a Sieve script discards or only forwards are
  not looked at. The logs show each one as `imip_received` (with `applied` and the reason when
  not), `imip_skipped` or `imip_failed`; none of them affects delivery.
- An alias that delivers to exactly one account counts as that account's calendar address:
  invitations to it reach the account (by email and from accounts here), clients see it in the
  account's `calendar-user-address-set`, and answers and events organized under it are sent from
  the alias. Aliases with several targets are groups and are not calendar addresses.
- **Calendar** in webmail shows the user's calendars and those shared with them by
  week, month or as an agenda, with each calendar's color and a switch to hide it. Events are
  created, edited and deleted in the same store CalDAV clients sync. Times are written in the
  browser's time zone (`DTSTART;TZID=...`), so a weekly meeting keeps its local time across
  daylight-saving changes; all-day events are dates. Guests added in webmail get an invitation
  (by email, or straight into the calendar of an account in the same domain), and an update or a
  cancellation when the event is moved or deleted, through the same scheduling as a CalDAV
  client. Editing a recurring event edits the series. A repeat rule webmail cannot show (every
  other Tuesday, say), guests' answers, alarms and other properties are kept unless changed.
  Events the user is invited to show their answer and are answered from the invitation in mail;
  saves check the version the user saw.
- **Calendar subscriptions**: **Subscribe…** in the calendar adds a read-only calendar filled from
  a webcal or https iCalendar feed (public holidays, a team's published calendar). Webmail fetches
  it when subscribing, every six hours after (a background task checks every 30 minutes), and on
  **Refresh**. It is an ordinary calendar in the account's store, so CalDAV clients show it too,
  but neither they nor webmail can change it. Because the address comes from the user, the
  server only fetches from the public internet: every address the name resolves to must be
  public (no loopback, private, link-local, CGNAT, multicast or reserved ranges), it connects to
  the address it checked, and each redirect (at most three) is checked again. Feeds are capped
  at 5 MB, 20 seconds and 5,000 events, with 20 subscriptions per account. A failed refresh keeps
  the last events and shows a warning next to the calendar.
- **Rooms and equipment** are mailboxes marked as resources (Type in the console's mailbox editor,
  or `rmail_ctl resource set <address> room|equipment|person`). People in the same domain book
  one by inviting it, for example with **Book a room or equipment** in webmail's event editor,
  which marks it `CUTYPE=ROOM` or `RESOURCE`. The server answers for it at once: accepted when
  its calendar is free for every occurrence in the next 400 days, declined when one overlaps
  another booking (declined, cancelled and free-time events do not count). The reply reaches the
  organizer like any guest's, and a moved meeting is checked again. When a resource's calendar
  could not be reached, the organizer gets a message in their inbox and has to invite it again.
  Invitations from other domains arrive by email and wait in the resource's inbox for a person.
- A resource can have an **approver** (Approver in the console's mailbox editor, or
  `rmail_ctl resource approver <address> <mailbox|none>`), a local mailbox. A booking that fits is
  then answered tentative and the approver gets a booking request in their inbox; webmail shows it
  with **Approve** and **Decline**, which send the resource's answer to the organizer. Clashes are
  still declined at once. Only the approver can answer, and a moved meeting asks again.
- **Directory** (global address list): an administrator can give a domain's people a read-only
  **Directory** address book listing everyone in the domain, named as they sign their mail
  (their JMAP identity name) or by their address, plus its aliases (an alias reaching several
  people is a group). Turn it on per domain in the **Directory and free-busy** panel on the
  console's Mailboxes page or with `rmail_ctl directory enable <domain>`; it is off by default, since not every
  domain's users know each other. Each user gets the book in their own store, so it shows in
  webmail contacts, in compose suggestions and in CardDAV apps; webmail brings every account's
  book in step every 30 minutes (and at once when the setting changes). Nobody can edit it.
- **Contacts** in webmail lists the user's address books and those shared with them,
  with search, and adds, edits and deletes contacts in the same store CardDAV clients sync, so
  changes reach phones and the other way round. Webmail edits the name, email addresses, phone
  numbers, company, job title, postal addresses, birthday and note; every other line of a card
  (a photo, labels phones group with a field, a client's own fields) is kept as it was. Saves
  check the version the user saw, so a change made meanwhile on another device is not
  overwritten. **Add sender to contacts** in a message's More menu opens that person's card, or a new
  one filled in with their name and address. Address books shared read-only cannot be changed.
- Users can share a calendar or address book with other accounts on the server, read-only or
  with changes allowed. In webmail, **Settings → Sharing** lists the user's
  calendars and address books with a share button on each, since Thunderbird and DAVx⁵ cannot
  share; Apple Calendar shares from its own calendar settings. The recipient's apps show the
  shared collection next to their own (it appears in their home as `<owner>~<name>`), marked
  read-only when it is; its name and color can be changed for themselves without affecting the
  owner, and deleting it there only stops receiving it. Like shared folders, any account on the
  server can be named, in any domain. Administrators see every share on the admin portal's
  Mailboxes page and can revoke it there or from the CLI:

  ```bash
  rmail_ctl share list user@example.com
  rmail_ctl share calendar user@example.com default colleague@example.com read        # read
  rmail_ctl share calendar user@example.com default colleague@example.com read-write  # change
  rmail_ctl share addressbook user@example.com default colleague@example.com none     # stop
  ```

  The name is the collection's URL segment (`default` for the ones every account starts with).
  A change in a calendar shared with changes allowed is scheduled as the owner: when the
  recipient sends or updates an invitation of the owner's there, it goes out from the owner's
  address, as from a delegate. Deleting a calendar, address book or account removes its grants.

## Mail organization

`rmail_classifier` suggests folders for new INBOX mail. It learns from how each user files their mail.
By default it runs small GGUF models in-process with llama.cpp: no external model server, and mail
never leaves the machine. Hosted providers are optional (see [Hosted providers](#hosted-providers)).
It never runs in the SMTP path; mail always lands in INBOX first.

1. On the admin console **Organization** page, download an embedding model (required) and, if you want,
   a chat model (optional fallback for uncertain messages). Models are stored in `<mail_root>/models`.
   Every download records its SHA-256. A model added by URL can require a specific checksum.
2. Click **Use** on each model and turn on **Enabled**. The console saves the `classifier.*` settings and
   tells the daemon to reload over its control socket (`<mail_root>/run/classifier.sock`), so no
   restart is needed. `systemctl reload rmail_classifier` does the same.
3. Users opt in from webmail (**Organize my mail**). Each opted-in account gets
   `Maildir/classifier.sqlite` next to its IMAP state. That file holds the learned examples,
   suggestions and preferences, and it only exists once the account opts in.
4. Use **Try it** on the Organization page to check an embedding and a chat answer and their timings.

How it decides:

- The daemon learns from messages in the user's own folders, excluding special-use folders (Sent,
  Drafts, Trash, Junk, Archive) and anything the user excludes. Mail filed from any IMAP client counts.
- New INBOX mail gets a suggestion when earlier mail from the same sender or list went to one folder,
  or when the embedding vote among similar filed messages is confident. Otherwise the chat model (if
  configured) picks from the user's folder list, and a grammar keeps it from inventing a folder.
- Suggestions show in webmail with Move and Dismiss buttons, and IMAP clients see the `$Suggested`
  keyword. A message is moved automatically only when the user turned on auto-move for that folder,
  the confidence is at least `classifier.autofile_confidence`, and the vote came from the user's own
  filing (never from the chat model alone).

### Labels

Users can also have new INBOX mail labeled automatically. This is a separate switch in
**Organize my mail**: it works without folder suggestions, and folder suggestions work without it.

- Turning it on seeds common labels (Action needed, Receipts, Shipping, Travel, Finance, Events,
  Security, Newsletters, Promotions, Notifications, Social, Work, Personal). The fallback model
  (local chat model, OpenRouter, OpenAI, Anthropic or Jev) then decides which labels apply to each new message. A label
  is applied when its probability reaches `classifier.label_confidence` (70% by default), with at
  most three labels per message.
- When no label fits, the chat models that write text (all but Jev) may create a new label: one to three
  words, with a short description, applied to that message and offered for later mail. Set
  `classifier.label_discovery` to `false` to turn this off. Jev only picks from existing labels; it
  gets one yes/no question per label in a single request.
- Each account has at most 30 labels, at most 15 of them created by the AI. A starter or AI label
  the user removes is never created again. Users can add their own labels and reword descriptions
  to steer the model; webmail marks the labels the AI created.
- Labels are stored as IMAP keywords, so IMAP clients that show keywords (Thunderbird, for example)
  see them too. Keywords must be ASCII atoms, so "Action needed" becomes `Action_needed` and
  letters such as "Ø" become `_`. Webmail always shows the label's name. Removing a label in webmail
  or any IMAP client removes the keyword.
- Labels need a fallback model. With a cloud fallback, every new INBOX message of a user who turned
  labels on goes to that provider, so the same per-user consent applies (see above).
- When a label has been applied to 10 or more messages and the user has no folder with that name,
  webmail suggests creating one, at the top level or inside an existing folder.

Resource notes: embedding models cost roughly 100–900 MB RAM and milliseconds per message on CPU.
Chat models (1–2 GB) take seconds per uncertain message. The unit runs at `Nice=10` with a reduced
CPU weight so inference yields to the mail daemons. Building `rmail_classifier` needs cmake and a C/C++
compiler. Build with `--no-default-features` to leave out llama.cpp (and with it the libgomp and C++
runtime dependencies); only hosted providers work then. For GPU inference, pass the `cuda`, `vulkan`
or `metal` feature.

### Hosted providers

Each model role can use a hosted provider instead of a local model, under **Providers** on the
Organization page (or the `classifier.*` settings):

| Role | Setting | Options |
| --- | --- | --- |
| Embeddings (required) | `classifier.embed_provider` | `local`, `openrouter`, `openai` |
| Fallback for uncertain mail | `classifier.chat_provider` | `local`, `openrouter`, `openai`, `anthropic`, `jev` |

- **OpenRouter** (`classifier.openrouter_api_key`, `openrouter_embed_model`, `openrouter_chat_model`)
  uses the OpenAI-compatible `/embeddings` and `/chat/completions` APIs. `classifier.openrouter_base_url`
  can point at any compatible endpoint, such as a self-hosted vLLM or Ollama. Chat answers are
  constrained to the folder list with a JSON schema, and answers naming other folders are discarded.
  Claude Haiku 5.5 is available there as `anthropic/claude-haiku-5-5`.
- **OpenAI** (`classifier.openai_api_key`, `openai_embed_model`, `openai_chat_model`) calls
  `api.openai.com` directly, so users consent to OpenAI rather than to OpenRouter. With
  `classifier.background_tier` set to `flex`, the background worker's chat calls (labels and
  fallback decisions for new mail) use OpenAI's flex tier: billed at batch rates, but queued, and
  refused with 429 when OpenAI is short of capacity. Those are retried with growing pauses, then
  sent at the standard tier; a model without the flex tier, or a flex request that gets no
  answer within 15 minutes, goes to the standard tier at once. Other errors (a bad key) are not retried.
  Calls a user waits for (summaries and labels asked for in webmail) always use the standard tier.
- **Anthropic** (`classifier.anthropic_api_key`, `classifier.anthropic_chat_model`, default
  `claude-haiku-5-5`) uses the Messages API with the same JSON schemas (`output_config.format`)
  and a low effort. Anthropic has no embeddings; pair it with a local or OpenAI embedder.
- **Batch labels** (`classifier.background_tier` = `batch`, with the `openai`, `anthropic` or
  `openrouter` chat provider) send labeling questions for new mail through the provider's batch
  API (OpenAI Batch, Anthropic Message Batches, OpenRouter's Batch API for the models it batches,
  such as OpenAI, Anthropic and Gemini ones) at half price. With `openrouter`, batches are used
  only when `openrouter_base_url` is OpenRouter's own API (another OpenAI-compatible endpoint is
  asked directly), and questions with different label sets go in separate batches. Each question waits in the account's own
  `classifier.sqlite`, so message text only leaves the account's directory for the provider. The
  worker sends the waiting questions of all accounts as one batch once 100 have gathered or the
  oldest has waited 15 minutes, asks about running batches once a minute, and applies the answers
  as it would a direct answer. Labels therefore appear minutes to hours after delivery; a message
  filed out of INBOX by then (by the user or by auto-move) is not labeled. Questions a batch ends
  without answering are sent again, up to three times. Questions of users who withdraw consent or
  turn labels off, or that were asked of another provider or model, are dropped. Folder decisions
  for uncertain mail stay immediate, since a late suggestion is no use.
- **Jev** (`classifier.typesafe_api_key`, `classifier.jev_model`) is TypeSafe's decision model. It
  gets one choice question whose options are the user's folders (described by example subjects) plus
  "none", and returns the chosen option with a confidence instead of generated text.

Hosted providers receive message text: the sender, subject and the first
`classifier.max_input_bytes` of the body. A cloud embedder receives every message learned or
classified, including the backfill when an account opts in. A cloud fallback receives only
messages the vote is unsure about. So mail only goes to a provider whose name the user saw and
agreed to in webmail under **Settings → Organize**:

- Consent is per account and per provider, and is stored in `classifier.sqlite`. Accounts that
  opted in before hosted providers were configured start without consent.
- Without consent, a cloud embedder skips the account entirely. With a cloud fallback, the account
  still gets sender and embedding suggestions from this server, without the fallback.
- Adding or switching to another provider requires consent again. Users can withdraw at any time.
- The Organization page shows how many opted-in mailboxes have agreed. API keys are never returned
  to the browser.

Suggestions from either fallback never move mail automatically, same as the local chat model.
