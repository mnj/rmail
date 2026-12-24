#!/usr/bin/env bash
# Regenerate the screenshots used by the project site (site/assets/screenshots).
#
#   capture.sh [--without-isolation] [out-dir]
#
# Builds the daemons and both frontends, starts a throwaway demo instance on
# loopback ports in a temporary directory, fills it with sample data (seed.py),
# captures the admin console and webmail with Playwright (capture.mjs) and uses
# them (check-webmail.mjs). A check that fails makes the exit code one.
#
# Only the build uses the network. The demo runs in isolate.sh: it cannot reach
# anything outside itself, where its console would ask name servers, blocklists
# and other people's mail servers about the sample domains, and it can write
# nowhere but in out-dir and its temporary directory. Where that is not
# possible, this stops, unless --without-isolation says to go on all the same.
#
# Requires: cargo, bun, node, python3, openssl, gpg (the OpenPGP check), and for
# isolate.sh iproute2; and util-linux. Chromium is downloaded by Playwright
# unless CHROMIUM_PATH points at an existing binary.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "${here}/../.." && pwd)"

usage() { echo "Usage: capture.sh [--without-isolation] [out-dir]" >&2; exit 2; }

# With the network and the rights of whoever runs this.
build() {
  cd "${root}"
  cargo build --bins
  for app in webui webmail; do
    (cd "crates/${app}/frontend" && bun install --frozen-lockfile && bun run build)
  done
  (cd "${here}" && bun install --frozen-lockfile)
  if [[ -z "${CHROMIUM_PATH:-}" ]]; then
    (cd "${here}" && bunx playwright install chromium)
  fi
}

# Run a part of this to its end, in a group of processes of its own and in the
# background, so that an interruption is answered at once and reaches them all.
running=
part() {
  local code=0
  setsid setpriv --pdeathsig TERM "${here}/capture.sh" --part "$$" "$@" &
  running=$!
  wait "${running}" || code=$?
  end_part
  ((code == 0)) || { echo "capture.sh: FAILED (${code})" >&2; exit "${code}"; }
}

# The first process of that group, which gets a TERM when this script is gone
# without a word (killed, or out of memory) and ends the group then.
supervise() {
  local parent="$1" code=0; shift
  trap 'end_own_group' TERM
  # Gone before that signal was asked for.
  [[ "${PPID}" == "${parent}" ]] || exit 143
  "$@" &
  wait $! || code=$?
  exit "${code}"
}

end_own_group() {
  trap '' TERM
  kill -TERM -- "-$$"
  # The others have a moment; jobs of this shell are waited for.
  for _ in $(seq 1 50); do [[ -n "$(jobs -rp)" ]] || break; sleep 0.1; done
  kill -KILL -- "-$$"
}

# What is still there of it is asked to end, and then made to.
end_part() {
  local group="${running}"
  running=
  [[ -n "${group}" ]] && kill -TERM -- "-${group}" 2>/dev/null || return 0
  for _ in $(seq 1 100); do kill -0 -- "-${group}" 2>/dev/null || return 0; sleep 0.1; done
  kill -KILL -- "-${group}" 2>/dev/null || true
}

# Whatever happened: no process and no temporary directory stays.
finish() {
  trap '' HUP INT TERM
  end_part
  [[ -z "${demo}" ]] || rm -rf -- "${demo}"
  exit "$1"
}

everything() {
  local isolation=("${here}/isolate.sh")
  if [[ "${1:-}" == --without-isolation ]]; then isolation=(); shift; fi
  if (($# > 1)) || [[ "${1:-}" == -* ]]; then usage; fi
  out="${1:-${root}/site/assets/screenshots}"
  mkdir -p "${out}"
  out="$(cd "${out}" && pwd)"
  # Where this was started may be hidden inside.
  cd "${root}"
  # Inside, the home directory is another one.
  export PLAYWRIGHT_BROWSERS_PATH="${PLAYWRIGHT_BROWSERS_PATH:-${XDG_CACHE_HOME:-${HOME}/.cache}/ms-playwright}"

  # The folder is made after that: an interruption finds its name or none.
  demo=
  trap 'finish $?' EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  demo="$(mktemp -d)"
  # What the build and the browser leave there goes too.
  export TMPDIR="${demo}/tmp"
  mkdir "${TMPDIR}"

  if ((${#isolation[@]})); then
    isolation+=(--write "${demo}" --write "${out}")
    # The browser may be where all else is hidden.
    local dir
    for dir in "${PLAYWRIGHT_BROWSERS_PATH}" "${CHROMIUM_PATH:+$(dirname "$(readlink -f "${CHROMIUM_PATH}")")}"; do
      [[ ! -d "${dir}" ]] || isolation+=(--read "${dir}")
    done
    isolation+=(--)
    # Tried before the build, which takes a while.
    "${isolation[@]}" true >/dev/null || {
      echo "capture.sh: the demo cannot be isolated here, for the reason above. With --without-isolation it runs all" >&2
      echo "the same, and then asks name servers, blocklists and other people's mail servers about its sample domains." >&2
      exit 1
    }
  else
    echo "capture.sh: NOT isolated, as asked for: the demo can reach other machines, and does." >&2
  fi
  part "${here}/capture.sh" --build
  part "${isolation[@]}" "${here}/capture.sh" --demo "${demo}" "${out}"
  echo "Screenshots written to ${out}"
}

case "${1:-}" in
  --build) build; exit ;;
  --part) shift; supervise "$@" ;;
  --demo) ;;
  *) everything "$@"; exit ;;
esac

# ---------------------------------------------------------------------------
# The demo, in the directory made for it

demo="$2"
out="$3"
cd "${demo}"

openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj /CN=mail.example.com \
  -keyout "${demo}/key.pem" -out "${demo}/cert.pem" 2>/dev/null
# Relative paths: the services run from ${demo}, and the console shows the
# config path, so this keeps the temporary directory name out of the shots.
cat > "${demo}/config.toml" <<TOML
[global]
mail_root = "mail"
db_path = "rmail.db"
TOML

bin="${root}/target/debug"
ctl="${bin}/rmail_ctl"
"${ctl}" init-db --config config.toml >/dev/null
demo_setting() { "${ctl}" settings set "$1" "$2" --config config.toml >/dev/null; }
# The host name appears in the suggested DNS records; never the build machine's.
demo_setting global.hostname mail.example.com
demo_setting global.tls_cert cert.pem
demo_setting global.tls_key key.pem
demo_setting global.listeners.smtp '["127.0.0.1:2525"]'
demo_setting global.listeners.submission '["127.0.0.1:2587"]'
demo_setting global.listeners.imap '["127.0.0.1:1143"]'
demo_setting global.listeners.admin '["127.0.0.1:18080"]'
demo_setting global.listeners.webmail '["127.0.0.1:18081"]'
# Writing suggestions answered by a canned stand-in (fake_ai.py), not a real AI service.
demo_setting compose_ai.enabled true
demo_setting compose_ai.base_url http://127.0.0.1:18090/v1
demo_setting compose_ai.model demo-model
# The mail classifier's fallback model (summaries, dates and contacts) is
# fake_ai.py too, as an OpenAI-compatible "OpenRouter" endpoint.
demo_setting file_links.enabled true
demo_setting files.enabled true
demo_setting activesync.enabled true
demo_setting classifier.enabled true
# Single sign-on, with fake_ai.py as the provider (it signs in as Alice).
demo_setting oidc.enabled true
demo_setting oidc.issuer http://127.0.0.1:18090
demo_setting oidc.client_id rmail-demo
demo_setting oidc.client_secret demo-secret
demo_setting oidc.button_label 'Sign in with Example SSO'
demo_setting classifier.chat_provider openrouter
demo_setting classifier.openrouter_base_url http://127.0.0.1:18090/v1
demo_setting classifier.openrouter_chat_model demo-model
demo_setting classifier.openrouter_api_key demo-key
# Embeddings for search by meaning, from fake_ai.py as well.
demo_setting classifier.embed_provider openrouter
demo_setting classifier.openrouter_embed_model demo-embed
demo_setting classifier.poll_interval_seconds 5
for mailbox in alice@example.com bob@example.com support@example.com ops@example.org; do
  "${ctl}" add-mailbox "${mailbox}" --password Demo-pass-123 --config config.toml >/dev/null
done
"${ctl}" admin-password --password Demo-pass-123 --config config.toml >/dev/null
"${ctl}" dkim add example.com mail2026 --config config.toml >/dev/null
"${ctl}" dkim add example.com ed2026 --algorithm ed25519 --config config.toml >/dev/null
"${ctl}" dkim set-arc example.com mail2026 --config config.toml
"${ctl}" transport relay partner.example smtp.partner.example:587 --user relay@example.com --password Demo-pass-123 --config config.toml >/dev/null
"${ctl}" transport reject old-brand.example "550 5.1.2 This domain no longer accepts mail" --config config.toml >/dev/null

export RMAIL_CONFIG=config.toml RMAIL_MAIL_ROOT=mail
export RMAIL_WEB_STATIC_DIR="${root}/crates/webui/frontend/dist"
export RMAIL_WEBMAIL_STATIC_DIR="${root}/crates/webmail/frontend/dist"
python3 "${here}/fake_ai.py" 18090 &
for service in smtpd imapd web webmail outbound classifier; do
  "${bin}/rmail_${service}" > "${service}.log" 2>&1 &
done
# A busy machine takes its time.
answers() {
  for _ in $(seq 1 600); do "$@" >/dev/null 2>&1 && return; sleep 0.2; done
  echo "capture.sh: no answer after two minutes: $*" >&2
  tail -n 5 ./*.log >&2
  exit 1
}
listens() { (exec 3<>"/dev/tcp/127.0.0.1/$1"); }
for port in 2525 2587 1143 18090; do answers listens "${port}"; done
answers curl -skf https://127.0.0.1:18080/health
answers curl -skf https://127.0.0.1:18081/

python3 "${here}/seed.py"
# An S/MIME certificate for Alice to import, and somewhere for the capture
# to leave signed and encrypted mail for crypto_check.py.
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=Alice Chen/emailAddress=alice@example.com" \
  -addext "subjectAltName=email:alice@example.com" -keyout alice-smime.key -out alice-smime.pem 2>/dev/null
openssl pkcs12 -export -inkey alice-smime.key -in alice-smime.pem -out alice.p12 -passout pass:Demo-pass-123
mkdir -p crypto
(cd "${here}" && DEMO_DIR="${demo}" node capture.mjs "${out}")
python3 "${here}/crypto_check.py" "${demo}"
# Every view of webmail by mouse, keyboard and touch, with Back and Forward.
(cd "${here}" && node check-webmail.mjs)
# WebDAV as a file manager uses it: create, upload, list, fetch, move, delete.
dav() { curl -sk -u "alice@example.com:Demo-pass-123" -o /dev/null -w '%{http_code}' "$@"; }
base=https://127.0.0.1:18081/webdav
printf 'quarterly numbers\n' > "${demo}/numbers.txt"
[[ "$(dav -X MKCOL "${base}/Client%20check")" == 201 ]]
[[ "$(dav -T "${demo}/numbers.txt" "${base}/Client%20check/numbers.txt")" == 201 ]]
[[ "$(dav -X PROPFIND -H 'Depth: 1' "${base}/Client%20check/")" == 207 ]]
[[ "$(curl -sk -u "alice@example.com:Demo-pass-123" "${base}/Client%20check/numbers.txt")" == "quarterly numbers" ]]
[[ "$(dav -X MOVE -H "Destination: ${base}/Client%20check/renamed.txt" "${base}/Client%20check/numbers.txt")" == 201 ]]
[[ "$(dav -X DELETE "${base}/Client%20check")" == 204 ]]
echo "WebDAV client check: good"
# ActiveSync as a phone starts: OPTIONS, then a first FolderSync in WBXML.
eas=https://127.0.0.1:18081/Microsoft-Server-ActiveSync
curl -sk -X OPTIONS -u "alice@example.com:Demo-pass-123" -D "${demo}/options.txt" -o /dev/null "${eas}"
grep -qi '^ms-asprotocolversions:.*14.1' "${demo}/options.txt"
printf '\x03\x01\x6a\x00\x00\x07\x56\x52\x03\x30\x00\x01\x01' > "${demo}/foldersync.wbxml"
curl -sk -u "alice@example.com:Demo-pass-123" -H 'Content-Type: application/vnd.ms-sync.wbxml' -H 'MS-ASProtocolVersion: 14.1' \
  --data-binary @"${demo}/foldersync.wbxml" -o "${demo}/folders.wbxml" "${eas}?Cmd=FolderSync&User=alice@example.com&DeviceId=demo1&DeviceType=Test"
grep -qa Inbox "${demo}/folders.wbxml"
echo "ActiveSync check: good"
