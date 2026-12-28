#!/usr/bin/env bash
set -euo pipefail

if ! command -v dpkg-deb >/dev/null 2>&1; then
  echo "dpkg-deb is required to build the package" >&2
  exit 1
fi

if ! command -v cargo >/dev/null 2>&1; then
  echo "cargo is required to build the Rust binaries" >&2
  exit 1
fi

if ! command -v cmake >/dev/null 2>&1; then
  echo "cmake and a C/C++ compiler are required to build rmail_classifier (llama.cpp)" >&2
  exit 1
fi

if ! command -v bun >/dev/null 2>&1; then
  echo "bun is required to build the webmail frontend" >&2
  exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="${1:-0.1.0}"
ARCH="${2:-amd64}"
TARGET_TRIPLE="${3:-}"
PKG_ROOT="${ROOT_DIR}/target/debian/rmail_${VERSION}_${ARCH}"
RELEASE_DIR="${ROOT_DIR}/target/release"

cd "${ROOT_DIR}"

"${ROOT_DIR}/scripts/set-rust-version.sh" "${VERSION}"

(
  cd "${ROOT_DIR}/crates/webmail/frontend"
  bun install --frozen-lockfile
  bun run build
)

(
  cd "${ROOT_DIR}/crates/webui/frontend"
  bun install --frozen-lockfile
  bun run build
)

for app in webmail webui; do
  if ! grep -rqF --include='*.js' /third-party-notices.txt "${ROOT_DIR}/crates/${app}/frontend/dist/assets"; then
    echo "the scripts of ${app} no longer say where the notices of their libraries are: see its main.tsx" >&2
    exit 1
  fi
done

# Before the long part: a library that may not be shipped stops the build here.
LICENCES="${ROOT_DIR}/target/debian/licences_${ARCH}"
bun "${ROOT_DIR}/scripts/licences.mjs" "${LICENCES}" ${TARGET_TRIPLE:+"${TARGET_TRIPLE}"}

if [[ -n "${TARGET_TRIPLE}" ]]; then
  cargo build --release --target "${TARGET_TRIPLE}"
  RELEASE_DIR="${ROOT_DIR}/target/${TARGET_TRIPLE}/release"
else
  cargo build --release
fi

rm -rf "${PKG_ROOT}"
mkdir -p \
  "${PKG_ROOT}/DEBIAN" \
  "${PKG_ROOT}/usr/bin" \
  "${PKG_ROOT}/usr/lib/systemd/system" \
  "${PKG_ROOT}/usr/share/doc/rmail" \
  "${PKG_ROOT}/usr/share/rmail/admin" \
  "${PKG_ROOT}/usr/share/rmail/webmail" \
  "${PKG_ROOT}/etc/rmail" \
  "${PKG_ROOT}/etc/default" \
  "${PKG_ROOT}/opt/rmail/mail" \
  "${PKG_ROOT}/opt/rmail/config"

install -m 0755 "${RELEASE_DIR}/rmail_smtpd" "${PKG_ROOT}/usr/bin/rmail_smtpd"
install -m 0755 "${RELEASE_DIR}/rmail_imapd" "${PKG_ROOT}/usr/bin/rmail_imapd"
install -m 0755 "${RELEASE_DIR}/rmail_web" "${PKG_ROOT}/usr/bin/rmail_web"
install -m 0755 "${RELEASE_DIR}/rmail_webmail" "${PKG_ROOT}/usr/bin/rmail_webmail"
install -m 0755 "${RELEASE_DIR}/rmail_outbound" "${PKG_ROOT}/usr/bin/rmail_outbound"
install -m 0755 "${RELEASE_DIR}/rmail_classifier" "${PKG_ROOT}/usr/bin/rmail_classifier"
install -m 0755 "${RELEASE_DIR}/rmail_ctl" "${PKG_ROOT}/usr/bin/rmail_ctl"
install -m 0755 "${RELEASE_DIR}/rmail_queuectl" "${PKG_ROOT}/usr/bin/rmail_queuectl"
cp -a "${ROOT_DIR}/crates/webmail/frontend/dist/." "${PKG_ROOT}/usr/share/rmail/webmail/"
cp -a "${ROOT_DIR}/crates/webui/frontend/dist/." "${PKG_ROOT}/usr/share/rmail/admin/"
# Browsers get the libraries in the scripts, so their notices are there too.
install -m 0644 "${LICENCES}/webmail.txt" "${PKG_ROOT}/usr/share/rmail/webmail/third-party-notices.txt"
install -m 0644 "${LICENCES}/webui.txt" "${PKG_ROOT}/usr/share/rmail/admin/third-party-notices.txt"
install -m 0644 "${ROOT_DIR}/packaging/systemd/rmail_smtpd.service" "${PKG_ROOT}/usr/lib/systemd/system/rmail_smtpd.service"
install -m 0644 "${ROOT_DIR}/packaging/systemd/rmail_imapd.service" "${PKG_ROOT}/usr/lib/systemd/system/rmail_imapd.service"
install -m 0644 "${ROOT_DIR}/packaging/systemd/rmail_web.service" "${PKG_ROOT}/usr/lib/systemd/system/rmail_web.service"
install -m 0644 "${ROOT_DIR}/packaging/systemd/rmail_webmail.service" "${PKG_ROOT}/usr/lib/systemd/system/rmail_webmail.service"
install -m 0644 "${ROOT_DIR}/packaging/systemd/rmail_outbound.service" "${PKG_ROOT}/usr/lib/systemd/system/rmail_outbound.service"
install -m 0644 "${ROOT_DIR}/packaging/systemd/rmail_classifier.service" "${PKG_ROOT}/usr/lib/systemd/system/rmail_classifier.service"
install -m 0644 "${ROOT_DIR}/packaging/systemd/rmail_restart.path" "${PKG_ROOT}/usr/lib/systemd/system/rmail_restart.path"
install -m 0644 "${ROOT_DIR}/packaging/systemd/rmail_restart.service" "${PKG_ROOT}/usr/lib/systemd/system/rmail_restart.service"
install -m 0644 "${ROOT_DIR}/packaging/systemd/rmail_backup.service" "${PKG_ROOT}/usr/lib/systemd/system/rmail_backup.service"
install -m 0644 "${ROOT_DIR}/packaging/systemd/rmail_backup.timer" "${PKG_ROOT}/usr/lib/systemd/system/rmail_backup.timer"
install -m 0644 "${ROOT_DIR}/packaging/systemd/rmail.env" "${PKG_ROOT}/etc/default/rmail"
install -m 0644 "${ROOT_DIR}/config/example.toml" "${PKG_ROOT}/etc/rmail/config.toml"
install -m 0644 "${LICENCES}/copyright" "${PKG_ROOT}/usr/share/doc/rmail/copyright"
install -m 0644 "${LICENCES}/THIRD-PARTY-NOTICES" "${PKG_ROOT}/usr/share/doc/rmail/THIRD-PARTY-NOTICES"
install -m 0644 "${LICENCES}/rust-standard-library.html" "${PKG_ROOT}/usr/share/doc/rmail/rust-standard-library.html"

# rmail_classifier links llama.cpp, which needs the C++ runtime and OpenMP
# (libgomp) at run time; minimal installs lack libgomp1.
cat > "${PKG_ROOT}/DEBIAN/control" <<EOF
Package: rmail
Version: ${VERSION}
Section: mail
Priority: optional
Architecture: ${ARCH}
Maintainer: rMail Maintainers <noreply@example.invalid>
Depends: systemd, adduser, ca-certificates, libssl3 | libssl3t64, libgomp1, libstdc++6, libgcc-s1
Description: rMail daemons and admin tools
 Minimal Rust mail stack packaged with SMTP, IMAP, web, outbound,
 webmail, mail classifier, and administrative CLI binaries for systemd-based
 Linux distributions.
EOF

cat > "${PKG_ROOT}/DEBIAN/conffiles" <<'EOF'
/etc/rmail/config.toml
/etc/default/rmail
EOF

cat > "${PKG_ROOT}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
# Restarts the services it is given, all at the same time, and leaves in $failed
# those that do not run then. Each has a command of its own, as systemd does
# nothing at all for one that names a unit it refuses: masked, or with a mistake
# in a drop-in. None of them waits; systemd keeps the order the units ask for.
restart_services() {
  restarting=
  for unit in "$@"; do
    if refused=$(systemctl --no-block restart "$unit.service" 2>&1); then
      restarting="$restarting $unit"
    else
      echo "rmail: WARNING: $unit was not restarted: $refused" >&2
    fi
  done
  # A start may take five minutes, and the stop before it a minute and a half.
  # Bringing a large database up to date takes longer; dpkg does not wait for it.
  seconds=0
  failed=
  for unit in $restarting; do
    while [ -n "$(systemctl show -p Job --value "$unit.service" 2>/dev/null)" ]; do
      if [ "$seconds" -ge 400 ]; then
        echo "rmail: WARNING: $unit is still starting; see systemctl status $unit.service" >&2
        continue 2
      fi
      sleep 1
      seconds=$((seconds + 1))
    done
    failed="$failed $unit"
  done
  # A moment for one that stops again. One that failed is started again by
  # systemd after five seconds and may run then: two that swap ports, say.
  tries=0
  for pause in 4 8; do
    [ -n "$failed" ] || break
    sleep "$pause"
    looked=$failed
    failed=
    for unit in $looked; do
      restarts=$(systemctl show -p NRestarts --value "$unit.service" 2>/dev/null || true)
      if ! systemctl is-active --quiet "$unit.service" || [ "${restarts:-0}" -gt "$tries" ]; then
        failed="$failed $unit"
      fi
    done
    tries=1
  done
}
if ! getent group rmail >/dev/null 2>&1; then
  addgroup --system rmail
fi
if ! id -u rmail >/dev/null 2>&1; then
  adduser --system --ingroup rmail --home /opt/rmail --no-create-home --disabled-login rmail
fi
mkdir -p /opt/rmail /etc/rmail
# The services own what is in /opt/rmail and could put a link anywhere there:
# root changes the links themselves, never what they lead to, and leaves the
# rest to a process without root's rights.
chown -R -h -P rmail:rmail /opt/rmail
# The database holds password hashes, DKIM keys and relay passwords.
setpriv --reuid=rmail --regid=rmail --init-groups sh -c \
  'cd / && mkdir -p /opt/rmail/mail /opt/rmail/config && chmod 0700 /opt/rmail/config' </dev/null ||
  echo "rmail: could not prepare /opt/rmail/mail and /opt/rmail/config; are they links?" >&2
# Nightly backups (rmail_backup.timer, off until enabled) go here.
mkdir -p /var/backups/rmail
chown rmail:rmail /var/backups/rmail
chmod 0700 /var/backups/rmail
# The units may write only under /opt/rmail. For a server whose data is
# elsewhere this writes the drop-ins that allow it there too.
if [ "$1" = "configure" ]; then
  /usr/bin/rmail_ctl service paths || echo "rmail: could not check where the data is; if it is outside /opt/rmail, see \"Where the services may write\" in the deployment guide" >&2
fi
systemctl daemon-reload || true
# Installed again after a removal, which noted what was enabled.
if [ "$1" = "configure" ] && [ -f /var/lib/rmail.enabled-units ]; then
  for unit in rmail_smtpd.service rmail_imapd.service rmail_web.service rmail_webmail.service rmail_outbound.service rmail_classifier.service rmail_restart.path rmail_backup.timer; do
    if grep -qx "$unit" /var/lib/rmail.enabled-units; then
      systemctl enable "$unit" >/dev/null 2>&1 || true
    fi
  done
  rm -f /var/lib/rmail.enabled-units
fi
if [ "$1" = "configure" ] && [ -z "${2:-}" ]; then
  # Lets the admin console restart services after settings changes.
  systemctl enable --now rmail_restart.path >/dev/null 2>&1 || true
  systemctl enable \
    rmail_smtpd.service \
    rmail_imapd.service \
    rmail_web.service \
    rmail_webmail.service \
    rmail_outbound.service \
    rmail_classifier.service >/dev/null 2>&1 || true
elif [ "$1" = "configure" ] && [ -d /run/systemd/system ]; then
  # An upgrade: run the new version. Started rather than only restarted when
  # running, because packages up to this one stopped the services in prerm.
  # What the administrator disabled stays off.
  for unit in rmail_restart.path rmail_backup.timer; do
    if systemctl is-enabled --quiet "$unit" 2>/dev/null; then
      systemctl restart "$unit" || true
    fi
  done
  enabled=
  for unit in rmail_smtpd rmail_imapd rmail_web rmail_webmail rmail_outbound rmail_classifier; do
    if systemctl is-enabled --quiet "$unit.service" 2>/dev/null; then
      enabled="$enabled $unit"
    fi
  done
  restart_services $enabled
  if [ -n "$failed" ]; then
    {
      echo "rmail: WARNING: not running after the upgrade:$failed"
      for unit in $failed; do
        journalctl -u "$unit.service" -p err -n 2 -o cat --no-pager 2>/dev/null | sed "s/^/rmail:   $unit: /" || true
      done
      echo "rmail: see journalctl -u <service>. \"Read-only file system\" means that the data is outside"
      echo "rmail: /opt/rmail: run 'rmail_ctl service paths', then 'rmail_ctl service restart'."
    } >&2
  fi
fi
EOF
chmod 0755 "${PKG_ROOT}/DEBIAN/postinst"

cat > "${PKG_ROOT}/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
# An upgrade keeps mail flowing; postinst restarts the services afterwards.
if [ "$1" = "remove" ]; then
  systemctl stop rmail_restart.path rmail_backup.timer rmail_classifier.service rmail_outbound.service rmail_webmail.service rmail_web.service rmail_imapd.service rmail_smtpd.service >/dev/null 2>&1 || true
  # No links to units that are gone; postinst enables the same ones again.
  : > /var/lib/rmail.enabled-units
  for unit in rmail_smtpd.service rmail_imapd.service rmail_web.service rmail_webmail.service rmail_outbound.service rmail_classifier.service rmail_restart.path rmail_backup.timer; do
    if systemctl is-enabled --quiet "$unit" 2>/dev/null; then
      echo "$unit" >> /var/lib/rmail.enabled-units
      systemctl disable "$unit" >/dev/null 2>&1 || true
    fi
  done
fi
EOF
chmod 0755 "${PKG_ROOT}/DEBIAN/prerm"

cat > "${PKG_ROOT}/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "purge" ]; then
  # Written by postinst through rmail_ctl service paths.
  for unit in rmail_smtpd rmail_imapd rmail_web rmail_webmail rmail_outbound rmail_classifier rmail_backup; do
    rm -f "/etc/systemd/system/$unit.service.d/50-rmail-paths.conf"
    rmdir "/etc/systemd/system/$unit.service.d" 2>/dev/null || true
    # systemctl disable no longer knows the units: their files are gone.
    rm -f "/etc/systemd/system/multi-user.target.wants/$unit.service"
  done
  rm -f /etc/systemd/system/multi-user.target.wants/rmail_restart.path
  rm -f /etc/systemd/system/timers.target.wants/rmail_backup.timer
  rm -f /var/lib/rmail.enabled-units
  # /opt/rmail (mail, database, keys), /var/backups/rmail and the user who
  # owns them stay: removing a package should not delete anyone's mail.
fi
systemctl daemon-reload || true
EOF
chmod 0755 "${PKG_ROOT}/DEBIAN/postrm"

OUT_DEB="${ROOT_DIR}/target/debian/rmail_${VERSION}_${ARCH}.deb"
dpkg-deb --root-owner-group --build "${PKG_ROOT}" "${OUT_DEB}"
echo "Built ${OUT_DEB}"

# Plain tarball of the same payload for non-Debian hosts.
OUT_TAR="${ROOT_DIR}/target/debian/rmail_${VERSION}_linux_${ARCH}.tar.gz"
tar --owner=0 --group=0 --exclude=./DEBIAN -C "${PKG_ROOT}" -czf "${OUT_TAR}" .
echo "Built ${OUT_TAR}"
