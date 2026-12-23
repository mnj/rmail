#!/usr/bin/env bash
# Regenerate the screenshots used by the project site (site/assets/screenshots).
#
# Builds the daemons and both frontends, starts a throwaway demo instance on
# loopback ports in a temporary directory, fills it with sample data (seed.py)
# and captures the admin console and webmail with Playwright (capture.mjs).
#
# Requires: cargo, bun, python3, openssl, gpg (the OpenPGP check). Chromium is downloaded by Playwright
# unless CHROMIUM_PATH points at an existing binary.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "${here}/../.." && pwd)"
out="${1:-${root}/site/assets/screenshots}"
mkdir -p "${out}"
out="$(cd "${out}" && pwd)"

cd "${root}"
cargo build --bins
for app in webui webmail; do
  (cd "crates/${app}/frontend" && bun install --frozen-lockfile && bun run build)
done
(cd "${here}" && bun install --frozen-lockfile)
if [[ -z "${CHROMIUM_PATH:-}" ]]; then
  (cd "${here}" && bunx playwright install chromium)
fi

demo="$(mktemp -d)"
pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill "${pid}" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf -- "${demo}"
}
trap cleanup EXIT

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
cd "${demo}"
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
pids+=("$!")
for service in smtpd imapd web webmail outbound classifier; do
  "${bin}/rmail_${service}" > "${service}.log" 2>&1 &
  pids+=("$!")
done

for _ in $(seq 1 50); do
  curl -skf https://127.0.0.1:18080/health >/dev/null && curl -skf https://127.0.0.1:18081/ >/dev/null && break
  sleep 0.2
done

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
curl -sk -X OPTIONS -u "alice@example.com:Demo-pass-123" -D - -o /dev/null "${eas}" | grep -qi '^ms-asprotocolversions:.*14.1'
printf '\x03\x01\x6a\x00\x00\x07\x56\x52\x03\x30\x00\x01\x01' > "${demo}/foldersync.wbxml"
curl -sk -u "alice@example.com:Demo-pass-123" -H 'Content-Type: application/vnd.ms-sync.wbxml' -H 'MS-ASProtocolVersion: 14.1' \
  --data-binary @"${demo}/foldersync.wbxml" -o "${demo}/folders.wbxml" "${eas}?Cmd=FolderSync&User=alice@example.com&DeviceId=demo1&DeviceType=Test"
grep -qa Inbox "${demo}/folders.wbxml"
echo "ActiveSync check: good"
echo "Screenshots written to ${out}"
