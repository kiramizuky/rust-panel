#!/usr/bin/env bash
set -euo pipefail

# Build release tarballs, .deb packages (via dpkg-deb), .rpm packages (via rpmbuild),
# and SHA256SUMS.txt for panelku-server, panelku-cli, and panelku-agent.
#
# Usage:
#   bash packaging/build-packages.sh [VERSION] [TARGET_DIR] [OUT_DIR]

RAW_VERSION="${1:-4.0.0-alpha.1}"
VERSION="${RAW_VERSION#v}"
TARGET_DIR="${2:-target/release}"
OUT_DIR="${3:-dist}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

detect_arch() {
  local machine
  machine="$(uname -m)"
  case "$machine" in
    x86_64|amd64)
      DEB_ARCH="amd64"
      RPM_ARCH="x86_64"
      TAR_ARCH="x86_64"
      ;;
    aarch64|arm64)
      DEB_ARCH="arm64"
      RPM_ARCH="aarch64"
      TAR_ARCH="aarch64"
      ;;
    *)
      DEB_ARCH="$machine"
      RPM_ARCH="$machine"
      TAR_ARCH="$machine"
      ;;
  esac
}

detect_arch

# RPM Version field cannot contain hyphens; move pre-release suffix to Release.
if [[ "$VERSION" == *-* ]]; then
  RPM_VERSION="${VERSION%%-*}"
  RPM_PRERELEASE="${VERSION#*-}"
  RPM_RELEASE="0.${RPM_PRERELEASE//-/_}"
else
  RPM_VERSION="$VERSION"
  RPM_RELEASE="1"
fi

for bin in panelku-server panelku-cli panelku-agent; do
  if [[ ! -f "${TARGET_DIR}/${bin}" ]]; then
    echo "ERROR: Binary not found: ${TARGET_DIR}/${bin}" >&2
    exit 1
  fi
done

mkdir -p "$OUT_DIR"
OUT_DIR_ABS="$(cd "$OUT_DIR" && pwd)"

WORKDIR="$(mktemp -d /tmp/panelku_pkg.XXXXXX)"
chmod 700 "$WORKDIR"
trap 'rm -rf "$WORKDIR"' EXIT

echo "==> Building release artifacts for version ${VERSION} (${TAR_ARCH}) -> ${OUT_DIR_ABS}"

build_tarballs() {
  local srv_stage="${WORKDIR}/tar-server/panelku-server-${VERSION}-linux-${TAR_ARCH}"
  mkdir -p "${srv_stage}/bin" "${srv_stage}/storage"
  cp "${TARGET_DIR}/panelku-server" "${srv_stage}/bin/panelku-server"
  chmod 755 "${srv_stage}/bin/panelku-server"
  cp -a "${REPO_ROOT}/templates" "${srv_stage}/templates"
  cp -a "${REPO_ROOT}/public" "${srv_stage}/public"
  cp -a "${REPO_ROOT}/migrations" "${srv_stage}/migrations"
  cp "${REPO_ROOT}/panelku-rust.service" "${srv_stage}/panelku-rust.service"
  cp "${REPO_ROOT}/install.sh" "${srv_stage}/install.sh"
  chmod 755 "${srv_stage}/install.sh"
  tar -C "${WORKDIR}/tar-server" -czf "${OUT_DIR_ABS}/panelku-server-${VERSION}-linux-${TAR_ARCH}.tar.gz" "panelku-server-${VERSION}-linux-${TAR_ARCH}"

  local cli_stage="${WORKDIR}/tar-cli/panelku-cli-${VERSION}-linux-${TAR_ARCH}"
  mkdir -p "$cli_stage"
  cp "${TARGET_DIR}/panelku-cli" "${cli_stage}/panelku-cli"
  chmod 755 "${cli_stage}/panelku-cli"
  tar -C "${WORKDIR}/tar-cli" -czf "${OUT_DIR_ABS}/panelku-cli-${VERSION}-linux-${TAR_ARCH}.tar.gz" "panelku-cli-${VERSION}-linux-${TAR_ARCH}"

  local agt_stage="${WORKDIR}/tar-agent/panelku-agent-${VERSION}-linux-${TAR_ARCH}"
  mkdir -p "$agt_stage"
  cp "${TARGET_DIR}/panelku-agent" "${agt_stage}/panelku-agent"
  chmod 755 "${agt_stage}/panelku-agent"
  cp "${REPO_ROOT}/packaging/panelku-agent.service" "${agt_stage}/panelku-agent.service"
  tar -C "${WORKDIR}/tar-agent" -czf "${OUT_DIR_ABS}/panelku-agent-${VERSION}-linux-${TAR_ARCH}.tar.gz" "panelku-agent-${VERSION}-linux-${TAR_ARCH}"
}

build_deb_server() {
  local pkg_root="${WORKDIR}/deb-server"
  mkdir -p "${pkg_root}/DEBIAN" \
           "${pkg_root}/opt/panelku-rust/bin" \
           "${pkg_root}/opt/panelku-rust/storage" \
           "${pkg_root}/etc/systemd/system"

  cp "${TARGET_DIR}/panelku-server" "${pkg_root}/opt/panelku-rust/bin/panelku-server"
  chmod 755 "${pkg_root}/opt/panelku-rust/bin/panelku-server"
  chmod 700 "${pkg_root}/opt/panelku-rust/storage"
  cp -a "${REPO_ROOT}/templates" "${pkg_root}/opt/panelku-rust/templates"
  cp -a "${REPO_ROOT}/public" "${pkg_root}/opt/panelku-rust/public"
  cp -a "${REPO_ROOT}/migrations" "${pkg_root}/opt/panelku-rust/migrations"
  cp "${REPO_ROOT}/panelku-rust.service" "${pkg_root}/etc/systemd/system/panelku-rust.service"
  chmod 644 "${pkg_root}/etc/systemd/system/panelku-rust.service"

  cat > "${pkg_root}/DEBIAN/control" <<EOF
Package: panelku-server
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: ${DEB_ARCH}
Maintainer: Phersa Creative Studio <maintainers@panelku.local>
Description: PanelKu Linux server control plane and security gateway
 High-performance Rust control plane (Axum + Tokio + SQLx) for web servers,
 databases, containers, backups, and cyber defense operations.
EOF

  cat > "${pkg_root}/DEBIAN/postinst" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
mkdir -p /opt/panelku-rust/storage
chmod 700 /opt/panelku-rust/storage
if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  systemctl daemon-reload || true
fi
EOF
  chmod 755 "${pkg_root}/DEBIAN/postinst"

  cat > "${pkg_root}/DEBIAN/prerm" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  if [[ "${1:-}" = "remove" ]]; then
    systemctl stop panelku-rust.service || true
    systemctl disable panelku-rust.service || true
  fi
fi
EOF
  chmod 755 "${pkg_root}/DEBIAN/prerm"

  dpkg-deb --build --root-owner-group "$pkg_root" "${OUT_DIR_ABS}/panelku-server_${VERSION}_${DEB_ARCH}.deb"
}

build_deb_cli() {
  local pkg_root="${WORKDIR}/deb-cli"
  mkdir -p "${pkg_root}/DEBIAN" "${pkg_root}/usr/local/bin"
  cp "${TARGET_DIR}/panelku-cli" "${pkg_root}/usr/local/bin/panelku-cli"
  chmod 755 "${pkg_root}/usr/local/bin/panelku-cli"

  cat > "${pkg_root}/DEBIAN/control" <<EOF
Package: panelku-cli
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: ${DEB_ARCH}
Maintainer: Phersa Creative Studio <maintainers@panelku.local>
Description: PanelKu command-line administration client
 Lightweight CLI for interacting with PanelKu server APIs and automation workflows.
EOF

  dpkg-deb --build --root-owner-group "$pkg_root" "${OUT_DIR_ABS}/panelku-cli_${VERSION}_${DEB_ARCH}.deb"
}

build_deb_agent() {
  local pkg_root="${WORKDIR}/deb-agent"
  mkdir -p "${pkg_root}/DEBIAN" \
           "${pkg_root}/usr/local/bin" \
           "${pkg_root}/etc/panelku" \
           "${pkg_root}/etc/systemd/system"
  cp "${TARGET_DIR}/panelku-agent" "${pkg_root}/usr/local/bin/panelku-agent"
  chmod 755 "${pkg_root}/usr/local/bin/panelku-agent"
  chmod 700 "${pkg_root}/etc/panelku"
  cp "${REPO_ROOT}/packaging/panelku-agent.service" "${pkg_root}/etc/systemd/system/panelku-agent.service"
  chmod 644 "${pkg_root}/etc/systemd/system/panelku-agent.service"

  cat > "${pkg_root}/DEBIAN/control" <<EOF
Package: panelku-agent
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: ${DEB_ARCH}
Maintainer: Phersa Creative Studio <maintainers@panelku.local>
Description: PanelKu fleet telemetry and mTLS agent daemon
 Lightweight Rust agent daemon for multi-node heartbeat and telemetry reporting.
EOF

  cat > "${pkg_root}/DEBIAN/postinst" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
mkdir -p /etc/panelku
chmod 700 /etc/panelku
if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  systemctl daemon-reload || true
fi
EOF
  chmod 755 "${pkg_root}/DEBIAN/postinst"

  cat > "${pkg_root}/DEBIAN/prerm" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  if [[ "${1:-}" = "remove" ]]; then
    systemctl stop panelku-agent.service || true
    systemctl disable panelku-agent.service || true
  fi
fi
EOF
  chmod 755 "${pkg_root}/DEBIAN/prerm"

  dpkg-deb --build --root-owner-group "$pkg_root" "${OUT_DIR_ABS}/panelku-agent_${VERSION}_${DEB_ARCH}.deb"
}

build_rpm_packages() {
  local rpmtop="${WORKDIR}/rpmbuild"
  mkdir -p "${rpmtop}/BUILD" "${rpmtop}/RPMS" "${rpmtop}/SOURCES" "${rpmtop}/SPECS" "${rpmtop}/SRPMS"

  local srv_src="${WORKDIR}/rpm-src-server"
  mkdir -p "${srv_src}/opt/panelku-rust/bin" "${srv_src}/opt/panelku-rust/storage" "${srv_src}/etc/systemd/system"
  cp "${TARGET_DIR}/panelku-server" "${srv_src}/opt/panelku-rust/bin/panelku-server"
  cp -a "${REPO_ROOT}/templates" "${srv_src}/opt/panelku-rust/templates"
  cp -a "${REPO_ROOT}/public" "${srv_src}/opt/panelku-rust/public"
  cp -a "${REPO_ROOT}/migrations" "${srv_src}/opt/panelku-rust/migrations"
  cp "${REPO_ROOT}/panelku-rust.service" "${srv_src}/etc/systemd/system/panelku-rust.service"
  tar -C "$srv_src" -czf "${rpmtop}/SOURCES/panelku-server.tar.gz" opt etc

  cat > "${rpmtop}/SPECS/panelku-server.spec" <<EOF
%global _build_id_links none
%global debug_package %{nil}

Name:           panelku-server
Version:        ${RPM_VERSION}
Release:        ${RPM_RELEASE}
Summary:        PanelKu Linux server control plane and security gateway
License:        MIT
Source0:        panelku-server.tar.gz
BuildArch:      ${RPM_ARCH}

%description
High-performance Rust control plane (Axum + Tokio + SQLx) for web servers,
databases, containers, backups, and cyber defense operations.

%prep
%setup -q -c

%install
mkdir -p %{buildroot}
cp -a opt etc %{buildroot}/
chmod 755 %{buildroot}/opt/panelku-rust/bin/panelku-server
chmod 700 %{buildroot}/opt/panelku-rust/storage
chmod 644 %{buildroot}/etc/systemd/system/panelku-rust.service

%files
/opt/panelku-rust
/etc/systemd/system/panelku-rust.service

%post
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
fi

%preun
if [ "\$1" -eq 0 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl stop panelku-rust.service || true
  systemctl disable panelku-rust.service || true
fi
EOF

  rpmbuild --define "_topdir ${rpmtop}" -bb "${rpmtop}/SPECS/panelku-server.spec"
  cp "${rpmtop}/RPMS/${RPM_ARCH}"/panelku-server-*.rpm "${OUT_DIR_ABS}/"

  local cli_src="${WORKDIR}/rpm-src-cli"
  mkdir -p "${cli_src}/usr/local/bin"
  cp "${TARGET_DIR}/panelku-cli" "${cli_src}/usr/local/bin/panelku-cli"
  tar -C "$cli_src" -czf "${rpmtop}/SOURCES/panelku-cli.tar.gz" usr

  cat > "${rpmtop}/SPECS/panelku-cli.spec" <<EOF
%global _build_id_links none
%global debug_package %{nil}

Name:           panelku-cli
Version:        ${RPM_VERSION}
Release:        ${RPM_RELEASE}
Summary:        PanelKu command-line administration client
License:        MIT
Source0:        panelku-cli.tar.gz
BuildArch:      ${RPM_ARCH}

%description
Lightweight CLI for interacting with PanelKu server APIs and automation workflows.

%prep
%setup -q -c

%install
mkdir -p %{buildroot}
cp -a usr %{buildroot}/
chmod 755 %{buildroot}/usr/local/bin/panelku-cli

%files
/usr/local/bin/panelku-cli
EOF

  rpmbuild --define "_topdir ${rpmtop}" -bb "${rpmtop}/SPECS/panelku-cli.spec"
  cp "${rpmtop}/RPMS/${RPM_ARCH}"/panelku-cli-*.rpm "${OUT_DIR_ABS}/"

  local agt_src="${WORKDIR}/rpm-src-agent"
  mkdir -p "${agt_src}/usr/local/bin" "${agt_src}/etc/panelku" "${agt_src}/etc/systemd/system"
  cp "${TARGET_DIR}/panelku-agent" "${agt_src}/usr/local/bin/panelku-agent"
  cp "${REPO_ROOT}/packaging/panelku-agent.service" "${agt_src}/etc/systemd/system/panelku-agent.service"
  tar -C "$agt_src" -czf "${rpmtop}/SOURCES/panelku-agent.tar.gz" usr etc

  cat > "${rpmtop}/SPECS/panelku-agent.spec" <<EOF
%global _build_id_links none
%global debug_package %{nil}

Name:           panelku-agent
Version:        ${RPM_VERSION}
Release:        ${RPM_RELEASE}
Summary:        PanelKu fleet telemetry and mTLS agent daemon
License:        MIT
Source0:        panelku-agent.tar.gz
BuildArch:      ${RPM_ARCH}

%description
Lightweight Rust agent daemon for multi-node heartbeat and telemetry reporting.

%prep
%setup -q -c

%install
mkdir -p %{buildroot}
cp -a usr etc %{buildroot}/
chmod 755 %{buildroot}/usr/local/bin/panelku-agent
chmod 700 %{buildroot}/etc/panelku
chmod 644 %{buildroot}/etc/systemd/system/panelku-agent.service

%files
/usr/local/bin/panelku-agent
%dir /etc/panelku
/etc/systemd/system/panelku-agent.service

%post
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
fi

%preun
if [ "\$1" -eq 0 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl stop panelku-agent.service || true
  systemctl disable panelku-agent.service || true
fi
EOF

  rpmbuild --define "_topdir ${rpmtop}" -bb "${rpmtop}/SPECS/panelku-agent.spec"
  cp "${rpmtop}/RPMS/${RPM_ARCH}"/panelku-agent-*.rpm "${OUT_DIR_ABS}/"
}

build_tarballs

if command -v dpkg-deb >/dev/null 2>&1; then
  echo "==> Building .deb packages via dpkg-deb"
  build_deb_server
  build_deb_cli
  build_deb_agent
else
  echo "==> Skipping .deb packages (dpkg-deb not found)"
fi

if command -v rpmbuild >/dev/null 2>&1; then
  echo "==> Building .rpm packages via rpmbuild"
  build_rpm_packages
else
  echo "==> Skipping .rpm packages (rpmbuild not found)"
fi

echo "==> Generating SHA256SUMS.txt"
(
  cd "$OUT_DIR_ABS"
  rm -f SHA256SUMS.txt
  shopt -s nullglob
  files=(*.tar.gz *.deb *.rpm)
  if [[ ${#files[@]} -eq 0 ]]; then
    echo "ERROR: No release artifacts were produced" >&2
    exit 1
  fi
  sha256sum "${files[@]}" > SHA256SUMS.txt
)

echo "==> Done. Artifacts in ${OUT_DIR_ABS}:"
ls -lh "$OUT_DIR_ABS"
