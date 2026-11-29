#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Span Brain
"""Prepare protected coturn config and matching issuer secret; never deploy or print secrets."""
import argparse
import ipaddress
import os
from pathlib import Path
import re
import secrets


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--public-host", required=True)
    parser.add_argument("--realm", required=True)
    parser.add_argument("--external-ip", required=True)
    args = parser.parse_args()
    for value in (args.public_host, args.realm):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", value):
            parser.error("public-host and realm must be DNS names")
    public_ip = ipaddress.ip_address(args.external_ip)
    if not public_ip.is_global:
        parser.error("external-ip must be a public address")
    # No overwrite or implicit rotation: a rerun requires an explicitly new directory.
    os.umask(0o077)
    args.output_dir.mkdir(mode=0o750, parents=True, exist_ok=False)
    secret = secrets.token_hex(32)
    (args.output_dir / "secret").write_text(secret + "\n")
    (args.output_dir / "turnserver.conf").write_text(f"""# Generated protected configuration; contains the TURN REST shared secret.
listening-port=3478
tls-listening-port=5349
external-ip={public_ip}
realm={args.realm}
server-name={args.public_host}
fingerprint
use-auth-secret
static-auth-secret={secret}
rest-api-separator=:
cert=/run/ramflux-turn-tls/fullchain.pem
pkey=/run/ramflux-turn-tls/privkey.pem
no-tlsv1
no-tlsv1_1
no-dtls
no-tcp-relay
min-port=49160
max-port=49259
max-allocate-lifetime=3600
user-quota=4
total-quota=500
max-bps=4000000
bps-capacity=100000000
no-multicast-peers
denied-peer-ip=0.0.0.0-0.255.255.255
denied-peer-ip=10.0.0.0-10.255.255.255
denied-peer-ip=100.64.0.0-100.127.255.255
denied-peer-ip=127.0.0.0-127.255.255.255
denied-peer-ip=169.254.0.0-169.254.255.255
denied-peer-ip=172.16.0.0-172.31.255.255
denied-peer-ip=192.168.0.0-192.168.255.255
denied-peer-ip=::
denied-peer-ip=::1
denied-peer-ip=fc00::-fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
denied-peer-ip=fe80::-febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff
no-cli
no-software-attribute
no-stdout-log
log-file=/dev/null
simple-log
pidfile=/tmp/turnserver.pid
""")
    # This file is public configuration, but remains private alongside the shared secret.
    (args.output_dir / "public.env").write_text(
        f"RAMFLUX_TURN_URLS=turn:{args.public_host}:3478?transport=udp,"
        f"turn:{args.public_host}:3478?transport=tcp,turns:{args.public_host}:5349?transport=tcp\n"
        f"RAMFLUX_TURN_CONFIG_DIR={args.output_dir.resolve()}\n"
        f"RAMFLUX_TURN_GID={os.getgid()}\n"
    )
    args.output_dir.chmod(0o750)
    for name in ("secret", "turnserver.conf"):
        (args.output_dir / name).chmod(0o440)
    print("TURN configuration prepared; secret omitted")


if __name__ == "__main__":
    main()
