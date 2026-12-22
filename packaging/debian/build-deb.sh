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
if ! getent group rmail >/dev/null 2>&1; then
  addgroup --system rmail
fi
if ! id -u rmail >/dev/null 2>&1; then
  adduser --system --ingroup rmail --home /opt/rmail --no-create-home --disabled-login rmail
fi
mkdir -p /opt/rmail/mail /opt/rmail/config /etc/rmail
chown -R rmail:rmail /opt/rmail
# The database holds password hashes, DKIM keys and relay passwords.
chmod 0700 /opt/rmail/config
# Nightly backups (rmail_backup.timer, off until enabled) go here.
mkdir -p /var/backups/rmail
chown rmail:rmail /var/backups/rmail
chmod 0700 /var/backups/rmail
systemctl daemon-reload || true
# Lets the admin console restart services after settings changes.
systemctl enable --now rmail_restart.path >/dev/null 2>&1 || true
if [ "$1" = "configure" ] && [ -z "${2:-}" ]; then
  systemctl enable \
    rmail_smtpd.service \
    rmail_imapd.service \
    rmail_web.service \
    rmail_webmail.service \
    rmail_outbound.service \
    rmail_classifier.service >/dev/null 2>&1 || true
elif [ "$1" = "configure" ]; then
  # An upgrade: run the new version. Started rather than only restarted when
  # running, because packages up to this one stopped the services in prerm.
  for unit in rmail_smtpd rmail_imapd rmail_web rmail_webmail rmail_outbound rmail_classifier; do
    if systemctl is-enabled --quiet "$unit.service" 2>/dev/null; then
      systemctl restart "$unit.service" || echo "rmail: $unit did not start; see journalctl -u $unit" >&2
    fi
  done
fi
EOF
chmod 0755 "${PKG_ROOT}/DEBIAN/postinst"

cat > "${PKG_ROOT}/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
# An upgrade keeps mail flowing; postinst restarts the services afterwards.
if [ "$1" = "remove" ]; then
  systemctl stop rmail_restart.path rmail_backup.timer rmail_classifier.service rmail_outbound.service rmail_webmail.service rmail_web.service rmail_imapd.service rmail_smtpd.service >/dev/null 2>&1 || true
fi
EOF
chmod 0755 "${PKG_ROOT}/DEBIAN/prerm"

cat > "${PKG_ROOT}/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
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
