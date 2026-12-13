#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# Runtime dependencies for the ubuntu-24.04 vault fixture; no desktop session.
set -euo pipefail

# apt's downloader runs as _apt, independently of the runner agent. Diagnose
# that exact resolver path and recover a stale local resolver once, boundedly.
if ! sudo timeout 10s runuser -u _apt -- getent ahostsv4 archive.ubuntu.com; then
  echo 'apt DNS preflight failed; inspecting and restarting the local resolver'
  ls -l /etc/resolv.conf
  sudo timeout 10s getent ahostsv4 archive.ubuntu.com || true
  sudo timeout 10s resolvectl status || true
  sudo timeout 20s systemctl restart systemd-resolved
  if ! sudo timeout 10s runuser -u _apt -- getent ahostsv4 archive.ubuntu.com; then
    echo 'Runner upstream DNS is unavailable; using public DNS for this disposable job'
    default_link=$(ip -o -4 route show default | awk '{for (i=1; i<NF; i++) if ($i == "dev") {print $(i+1); exit}}')
    test -n "$default_link"
    sudo timeout 10s resolvectl dns "$default_link" 1.1.1.1 8.8.8.8
    sudo timeout 10s resolvectl flush-caches
    sudo timeout 10s runuser -u _apt -- getent ahostsv4 archive.ubuntu.com
  fi
fi

sources_dir=$(mktemp -d)
trap 'rm -rf "$sources_dir"' EXIT
# Hosted runners route their default mirrorlist through Azure. Use the signed
# Ubuntu archives directly so an Azure mirror DNS outage cannot stall this job.
cat > "$sources_dir/ubuntu.sources" <<'SOURCES'
Types: deb
URIs: https://archive.ubuntu.com/ubuntu
Suites: noble noble-updates
Components: main universe
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

Types: deb
URIs: https://security.ubuntu.com/ubuntu
Suites: noble-security
Components: main universe
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
SOURCES

apt_options=(
  -o "Dir::Etc::sourcelist=$sources_dir/ubuntu.sources"
  -o Dir::Etc::sourceparts=-
  -o Acquire::Retries=5
  -o Acquire::http::Timeout=30
  -o Acquire::https::Timeout=30
  -o Dpkg::Use-Pty=0
)
# Fail if any index is unavailable instead of proceeding with stale metadata.
# The archive fetch can drop the runner connection ("Could not wait for server fd").
# Apt retries inside one update; this loop bounds a second and third attempt.
update_ok=0
for attempt in 1 2 3; do
  if sudo env DEBIAN_FRONTEND=noninteractive apt-get "${apt_options[@]}" -o APT::Update::Error-Mode=any update; then
    update_ok=1
    break
  fi
  echo "apt-get update failed (attempt ${attempt}/3)"
  if [ "$attempt" -lt 3 ]; then
    sleep 15
  fi
done
if [ "$update_ok" -ne 1 ]; then
  echo 'apt-get update failed after 3 attempts'
  exit 1
fi
# dbus supplies dbus-run-session; gnome-keyring supplies the headless secrets
# daemon. X11 launchers, libsecret development files and GUI recommends are unused.
sudo env DEBIAN_FRONTEND=noninteractive apt-get "${apt_options[@]}" install -y --no-install-recommends \
  systemd dbus gnome-keyring zstd acl strace
