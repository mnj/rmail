#!/usr/bin/env python3
"""Time webmail, JMAP, ActiveSync and IMAP on one large mailbox.

Makes a throwaway mail root with one account, fills its inbox and a few hundred
other folders, starts rmail_webmail and rmail_imapd from --bin on loopback
ports and times the requests a mail app makes. Compare two revisions by running
it once with the binaries of each, on an otherwise idle machine:

    cargo build --release -p rmail_ctl -p rmail_webmail -p rmail_imapd
    python3 scripts/bench/mailbox.py --bin target/release --messages 100000

Prints the median time per request and the most memory the process had in use
while it answered. Needs openssl, and Linux for the memory column.
"""

import argparse
import base64
import http.client
import imaplib
import json
import os
import shutil
import sqlite3
import ssl
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.parse
from email.utils import formatdate

DOMAIN = "example.test"
USER = f"bench@{DOMAIN}"
WEBMAIL, IMAP = 41881, 41143
WORDS = ["invoice", "meeting", "project", "lunch", "report", "budget", "travel", "server"]
START = 1_700_000_000


def message(number):
    """Conversations of five messages; one message in a thousand has a rare word."""
    first = number - number % 5
    refs = "" if number == first else f"References: <{first}@{DOMAIN}>\r\n"
    word = "zebra" if number % 1000 == 0 else WORDS[number % len(WORDS)]
    line = f"The {word} of {number} is {WORDS[number % 7]} and {WORDS[number % 5]}.\r\n"
    return (
        f"From: Person {number % 500} <p{number % 500}@{DOMAIN}>\r\nTo: {USER}\r\n"
        f"Subject: {'' if number == first else 'Re: '}{WORDS[first % len(WORDS)]} {first}\r\nMessage-ID: <{number}@{DOMAIN}>\r\n{refs}"
        f"Date: {formatdate(START + number * 60)}\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n\r\n{line * 20}"
    ).encode()


def write_long(folder, first, count):
    """The newest messages: one conversation of so many, each naming the one before."""
    for number in range(first, first + count):
        path = os.path.join(folder, "cur", f"{number:012}.bench")
        refs = "" if number == first else f"In-Reply-To: <{number - 1}@{DOMAIN}>\r\n"
        with open(path, "wb") as file:
            file.write((
                f"From: Person {number % 9} <p{number % 9}@{DOMAIN}>\r\nTo: {USER}\r\n"
                f"Subject: Re: a long talk\r\nMessage-ID: <{number}@{DOMAIN}>\r\n{refs}"
                f"Date: {formatdate(START + number * 60)}\r\n"
                f"Content-Type: text/plain; charset=utf-8\r\n\r\nAnswer {number - first} of a long talk.\r\n"
            ).encode())
        os.utime(path, (START + number * 60,) * 2)


def write_messages(folder, first, count):
    for part in ("cur", "new", "tmp"):
        os.makedirs(os.path.join(folder, part), exist_ok=True)
    for number in range(first, first + count):
        path = os.path.join(folder, "cur", f"{number:012}.bench")
        with open(path, "wb") as file:
            file.write(message(number))
        # Every third message arrived in the same second as the one before.
        when = START + (number - (number % 3 == 0)) * 60
        os.utime(path, (when, when))


def indexed_messages(root):
    path = os.path.join(root, "mail", DOMAIN, "bench", "Maildir", "search-index.db")
    if not os.path.exists(path):
        return 0
    index = sqlite3.connect(path)
    try:
        return index.execute("SELECT COUNT(*) FROM docs WHERE folder = 'INBOX'").fetchone()[0]
    finally:
        index.close()


class Client:
    """One keep-alive connection to webmail."""

    def __init__(self, password):
        self.basic = "Basic " + base64.b64encode(f"{USER}:{password}".encode()).decode()
        self.http = http.client.HTTPConnection("127.0.0.1", WEBMAIL, timeout=600)
        body = json.dumps({"address": USER, "password": password})
        self.cookie = ""
        self.request("POST", "/api/login", body)

    def request(self, method, path, body=None, headers=None):
        defaults = {
            "X-Rmail-Webmail": "1",
            "Content-Type": "application/json",
            "Cookie": self.cookie,
        }
        self.http.request(method, path, body, {**defaults, **(headers or {})})
        response = self.http.getresponse()
        data = response.read()
        if response.status >= 300:
            sys.exit(f"{method} {path}: {response.status} {data[:200]!r}")
        cookies = [value.split(";")[0] for name, value in response.getheaders() if name.lower() == "set-cookie"]
        self.cookie = self.cookie or "; ".join(cookies)
        return data

    def get(self, path):
        return json.loads(self.request("GET", path))

    def bulk(self, folder, **change):
        path = f"/api/folders/{urllib.parse.quote(folder, safe='')}/messages/bulk"
        data = self.request("POST", path, json.dumps(change))
        return json.loads(data) if data else None

    def jmap(self, *calls):
        body = {
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
            "methodCalls": [[name, args, str(at)] for at, (name, args) in enumerate(calls)],
        }
        data = self.request("POST", "/jmap/api", json.dumps(body), {"Authorization": self.basic})
        answers = json.loads(data)["methodResponses"]
        for name, answer, _ in answers:
            if name == "error":
                sys.exit(f"JMAP: {answer}")
        return [answer for _, answer, _ in answers]

    def activesync(self, command, body):
        path = f"/Microsoft-Server-ActiveSync?Cmd={command}&User=bench&DeviceId=bench1&DeviceType=bench"
        headers = {
            "Authorization": self.basic,
            "Content-Type": "application/vnd.ms-sync.wbxml",
            "MS-ASProtocolVersion": "14.1",
        }
        return self.request("POST", path, body, headers)


def wbxml(tag, *children):
    """An element of the current code page: a text or more elements."""
    inside = b"".join(b"\x03" + c.encode() + b"\0" if isinstance(c, str) else c for c in children)
    return bytes([tag | 0x40]) + inside + b"\x01"


WBXML = b"\x03\x01\x6a\x00"


def activesync_sync(key):
    collection = wbxml(0x0F, wbxml(0x0B, key), wbxml(0x12, "1"), wbxml(0x15, "50"))
    return WBXML + wbxml(0x05, wbxml(0x1C, collection))


class Bench:
    def __init__(self, options, pid):
        self.options, self.pid, self.rows = options, pid, []

    def reset_peak(self):
        with open(f"/proc/{self.pid}/clear_refs", "w") as file:
            file.write("5")

    def peak(self):
        with open(f"/proc/{self.pid}/status") as file:
            return next(int(line.split()[1]) / 1024 for line in file if line.startswith("VmHWM"))

    def run(self, name, work, runs=None):
        """Time `work`, which gets the number of the run. The first is not counted."""
        times, peak = [], 0
        for run in range((runs or self.options.runs) + 1):
            self.reset_peak()
            started = time.perf_counter()
            work(run)
            if run:
                times.append((time.perf_counter() - started) * 1000)
            peak = max(peak, self.peak())
        self.rows.append({"request": name, "ms": round(statistics.median(times), 2), "peak_mib": round(peak)})
        if not self.options.json:
            print(f"{name:44} {statistics.median(times):9.2f} ms {peak:7.0f} MiB", flush=True)


def maildir(root):
    return os.path.join(root, "mail", DOMAIN, "bench", "Maildir")


def prepare(root, options, password):
    """The settings, the account and its messages."""
    ctl = os.path.join(options.bin, "rmail_ctl")
    config = os.path.join(root, "rmail.toml")
    with open(config, "w") as file:
        file.write(f'[global]\nmail_root = "{root}/mail"\ndb_path = "{root}/rmail.db"\n')

    def run(*arguments):
        subprocess.run([ctl, *arguments, "--config", config], check=True, stdout=subprocess.DEVNULL)

    run("init-db")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-subj", "/CN=localhost",
         "-addext", "subjectAltName=DNS:localhost", "-keyout", f"{root}/key.pem", "-out", f"{root}/cert.pem"],
        check=True, stderr=subprocess.DEVNULL)
    for name, value in {
        "global.tls_cert": f"{root}/cert.pem",
        "global.tls_key": f"{root}/key.pem",
        "global.tls.web_http_only": "true",
        "global.listeners.webmail": f'["127.0.0.1:{WEBMAIL}"]',
        "global.listeners.imap": f'["127.0.0.1:{IMAP}"]',
        "global.listeners.imaps": "[]",
        "activesync.enabled": "true",
    }.items():
        run("settings", "set", name, value)
    run("add-mailbox", USER, "--password", password)
    write_messages(maildir(root), 0, options.messages - options.long)
    write_long(maildir(root), options.messages - options.long, options.long)


def imap_login(root, password):
    session = imaplib.IMAP4("127.0.0.1", IMAP)
    context = ssl.create_default_context(cafile=f"{root}/cert.pem")
    session.host = "localhost"
    session.starttls(context)
    session.login(USER, password)
    return session


def wait_for(port):
    for _ in range(200):
        try:
            http.client.HTTPConnection("127.0.0.1", port, timeout=1).connect()
            return
        except OSError:
            time.sleep(0.05)
    sys.exit(f"nothing listens on port {port}")


def conversations(client, bench, inbox, options):
    """The same list by conversations, once the server has sorted the messages into them."""
    talks = f"{inbox}?limit=50&conversations=1"
    started = time.perf_counter()
    page = client.get(talks)
    if "conversation" not in page["messages"][0]:
        return  # A version without them.
    first = time.perf_counter() - started
    while client.get(talks).get("sorting"):
        time.sleep(0.25)
    if not options.json:
        print(f"conversations: first page after {first * 1000:.0f} ms, all sorted after {time.perf_counter() - started:.1f} s")
    page = client.get(talks)
    middle, end, uid = page["total"] // 2, page["total"] - 50, page["messages"][10]["uid"]
    bench.run("webmail: conversations, open the inbox", lambda _: client.get(talks))
    bench.run("webmail: conversations, middle", lambda _: client.get(f"{talks}&offset={middle}"))
    bench.run("webmail: conversations, end", lambda _: client.get(f"{talks}&offset={end}"))
    bench.run("webmail: open a conversation", lambda _: client.get(f"{inbox}/{uid}/conversation"))
    longest = max((row["conversation"]["count"], row["uid"]) for row in page["messages"])
    bench.run(f"webmail: open one of {longest[0]} messages", lambda _: client.get(f"{inbox}/{longest[1]}/conversation"))


def measure(root, options, password, webmail, imapd):
    session = imap_login(root, password)
    for number in range(options.folders - 6):
        folder = os.path.join(maildir(root), f".Folder{number:03}")
        if not os.path.exists(folder):
            session.create(f"Folder{number:03}")
            write_messages(folder, options.messages + number * 20, 20)
    session.select("INBOX")
    session.uid("STORE", f"1:{options.messages * 9 // 10}", "+FLAGS.SILENT", "(\\Seen)")

    client = Client(password)
    bench = Bench(options, webmail)
    inbox = "/api/folders/INBOX/messages"
    middle, end = options.messages // 2, options.messages - 50
    folders = client.get("/api/folders")
    if len(folders) < options.folders or folders[0]["messages"] + folders[1]["messages"] == 0:
        sys.exit(f"the mailbox was not filled: {folders[:2]}")
    page = client.get(f"{inbox}?limit=50")
    assert page["total"] == options.messages, page["total"]
    uid = page["messages"][10]["uid"]

    bench.run("webmail: open the inbox", lambda _: client.get(f"{inbox}?limit=50"))
    bench.run("webmail: scroll to the middle", lambda _: client.get(f"{inbox}?limit=50&offset={middle}"))
    bench.run("webmail: scroll to the end", lambda _: client.get(f"{inbox}?limit=50&offset={end}"))
    conversations(client, bench, inbox, options)
    bench.run("webmail: open a message", lambda _: client.get(f"{inbox}/{uid}"))
    bench.run("webmail: unread counts of all folders", lambda _: client.get("/api/folders"))

    def refresh(_):
        client.get("/api/folders")
        client.get(f"{inbox}?limit=50")

    bench.run("webmail: refresh, nothing changed", refresh)

    def mark_one(run):
        change = {"seen": run % 2 == 0, "uidvalidity": page["uidvalidity"]}
        client.request("PATCH", f"{inbox}/{uid}", json.dumps(change))

    bench.run("webmail: mark a message read", mark_one)

    def move_hundred(run):
        source, target = ("INBOX", "Folder000") if run % 2 == 0 else ("Folder000", "INBOX")
        client.bulk(source, action="move", uids=move_hundred.uids, target=target)
        listing = client.get(f"/api/folders/{target}/messages?limit=200")
        moved = sorted((m["uid"] for m in listing["messages"]), reverse=True)
        move_hundred.uids = moved[:100]

    move_hundred.uids = [m["uid"] for m in client.get(f"{inbox}?limit=100&offset=1000")["messages"]]
    bench.run("webmail: move 100 and show the folder", move_hundred, runs=options.runs // 2 * 2 + 1)

    if options.search:
        # Each search adds up to 1,000 messages to the index; wait for the rest.
        while indexed_messages(root) < options.messages:
            client.get(f"{inbox}?limit=50&q=zebra")
        bench.run("webmail: search, rare word", lambda _: client.get(f"{inbox}?limit=50&q=zebra"))
        bench.run("webmail: search, common word", lambda _: client.get(f"{inbox}?limit=50&q=meeting"))

    boxes = client.jmap(("Mailbox/get", {}))[0]
    inbox_id = next(box["id"] for box in boxes["list"] if box["role"] == "inbox")

    def query(**more):
        base = {"filter": {"inMailbox": inbox_id}, "sort": [{"property": "receivedAt", "isAscending": False}], "limit": 50}
        return "Email/query", {**base, **more}

    ids = client.jmap(query(position=middle))[0]["ids"]
    state = client.jmap(("Email/get", {"ids": ids[:1]}))[0]["state"]
    fields = ["id", "threadId", "mailboxIds", "keywords", "from", "subject", "receivedAt", "preview"]

    bench.run("JMAP: Mailbox/get", lambda _: client.jmap(("Mailbox/get", {})))
    bench.run("JMAP: Email/query, first page", lambda _: client.jmap(query()))
    bench.run("JMAP: Email/query, with total", lambda _: client.jmap(query(calculateTotal=True)))
    bench.run("JMAP: Email/query, middle", lambda _: client.jmap(query(position=middle)))
    bench.run("JMAP: Email/query, anchor", lambda _: client.jmap(query(anchor=ids[0], anchorOffset=-10)))
    threads = {"collapseThreads": True, "calculateTotal": True}
    bench.run("JMAP: Email/query, conversations", lambda _: client.jmap(query(**threads)))
    unread = {"inMailbox": inbox_id, "notKeyword": "$seen"}
    bench.run("JMAP: Email/query, unread", lambda _: client.jmap(query(filter=unread)))
    subject = {"inMailbox": inbox_id, "subject": "zebra"}
    bench.run("JMAP: Email/query, subject", lambda _: client.jmap(query(filter=subject)))
    bench.run("JMAP: Email/get, 50 for a list", lambda _: client.jmap(("Email/get", {"ids": ids, "properties": fields})))
    bench.run("JMAP: Email/get, one with its body",
              lambda _: client.jmap(("Email/get", {"ids": ids[:1], "fetchAllBodyValues": True})))
    bench.run("JMAP: Email/changes, none", lambda _: client.jmap(("Email/changes", {"sinceState": state})))

    def conversation(_):
        thread = client.jmap(("Email/get", {"ids": ids[:1], "properties": ["threadId"]}))[0]["list"][0]["threadId"]
        members = client.jmap(("Thread/get", {"ids": [thread]}))[0]["list"][0]["emailIds"]
        client.jmap(("Email/get", {"ids": members, "fetchAllBodyValues": True}))

    bench.run("JMAP: conversation view", conversation)

    def set_seen(run):
        client.jmap(("Email/set", {"update": {ids[0]: {"keywords/$seen": True if run % 2 else None}}}))

    bench.run("JMAP: Email/set, mark one read", set_seen)
    bench.run("JMAP: Email/changes and get after it", lambda run: (
        set_seen(run),
        client.jmap(("Email/changes", {"sinceState": state}), ("Mailbox/get", {}), query()),
    ))

    client.activesync("FolderSync", WBXML + b"\x00\x07" + wbxml(0x16, wbxml(0x12, "0")))
    client.activesync("Sync", activesync_sync("0"))
    client.activesync("Sync", activesync_sync("1"))
    bench.run("ActiveSync: Sync, 50 messages", lambda _: client.activesync("Sync", activesync_sync("1")))

    bench.pid = imapd
    bench.run("IMAP: SELECT", lambda _: session.select("INBOX"))
    session.logout()
    return bench.rows


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bin", required=True, help="directory with the rmail_* binaries")
    parser.add_argument("--messages", type=int, default=100_000)
    parser.add_argument("--folders", type=int, default=200, help="folders in total, at least 7")
    parser.add_argument("--long", type=int, default=1000, help="messages of the inbox that are one conversation")
    parser.add_argument("--runs", type=int, default=7)
    parser.add_argument("--search", action="store_true", help="also search; building the index takes minutes")
    parser.add_argument("--root", help="keep the mail root here and use it again")
    parser.add_argument("--json", action="store_true")
    options = parser.parse_args()
    options.bin = os.path.abspath(options.bin)

    root = options.root or tempfile.mkdtemp(prefix="rmail-bench-")
    root = os.path.abspath(root)
    os.makedirs(root, exist_ok=True)
    password = "bench-only-password"
    processes = []
    try:
        config = os.path.join(root, "rmail.toml")
        if not os.path.exists(config):
            prepare(root, options, password)
        environment = {**os.environ, "RMAIL_CONFIG": config}
        for service in ("rmail_webmail", "rmail_imapd"):
            with open(os.path.join(root, f"{service}.log"), "ab") as log:
                processes.append(subprocess.Popen(
                    [os.path.join(options.bin, service)], env=environment, stdout=log, stderr=log, cwd=root))
        wait_for(WEBMAIL)
        wait_for(IMAP)
        rows = measure(root, options, password, processes[0].pid, processes[1].pid)
        if options.json:
            print(json.dumps(rows))
    finally:
        for process in processes:
            process.terminate()
        for process in processes:
            process.wait()
        if not options.root:
            shutil.rmtree(root)


if __name__ == "__main__":
    main()
