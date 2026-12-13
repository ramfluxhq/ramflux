#!/usr/bin/env python3
"""Exercise demo lifecycle and ownership safety with a fake Docker executable."""
import json
import os
import re
from pathlib import Path
import shlex
import socket
import subprocess
import tempfile
import tomllib
import tarfile
import sys
import unittest

SCRIPT_DEADLINE_SECONDS = 120
SCRIPT = Path(__file__).resolve().parents[1] / "demo-node.sh"


class DemoNodeTests(unittest.TestCase):
    PROVIDER = "docker"

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="ramflux-demo-shell-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.home = self.root / "home"
        self.home.mkdir()
        self.state = self.root / "data"
        self.control = self.root / "control.json"
        self.control.write_text("{}")
        self.journal = self.root / "commands.jsonl"
        (self.root / "provider.txt").write_text(self.PROVIDER)
        (self.root / "clock").write_text("0")
        fixture = SCRIPT.parent / "tests/fake_demo_runtime.py"
        for name in ("docker", "podman", "podman-compose", "date", "sleep"):
            wrapper = "#!/bin/sh\nexec " + " ".join(shlex.quote(str(part)) for part in (
                sys.executable, fixture, "--fixture-root", self.root, "--name", name,
            )) + ' "$@"\n'
            self.executable(name, wrapper)
        self.cargo_journal = self.root / "cargo.jsonl"
        self.executable(
            "cargo",
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> "
            + shlex.quote(str(self.cargo_journal))
            + "\nexit 0\n",
        )
        self.executable("rustup", "#!/bin/sh\nexit 1\n")
        discovery_curl = SCRIPT.parent / "tests/fake_discovery_curl.py"
        self.executable(
            "curl",
            "#!/bin/sh\nexec "
            + " ".join(shlex.quote(str(part)) for part in (
                sys.executable, discovery_curl, "--fixture-root", self.root,
            ))
            + ' "$@"\n',
        )
        self.env_file = self.root / "demo.env"
        values = dict(DEMO_HOST="demo.example.org", DEMO_PROJECT="demo-test",
                      DEMO_DATA_DIR=str(self.state),
                      DEMO_HEALTH_TIMEOUT_SECONDS="3", DEMO_HEALTH_POLL_SECONDS="1")
        self.env_file.write_text("".join(f"{key}={shlex.quote(value)}\n" for key, value in values.items()))
        self.environment = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}", HOME=str(self.home))

    def executable(self, name, contents):
        path = self.bin / name
        path.write_text(contents)
        path.chmod(0o755)
        return path

    def run_script(self, command, *flags, success=True, env_file=None):
        result = subprocess.run(["sh", str(SCRIPT), command, str(env_file or self.env_file), *flags],
                                env=self.environment, text=True, capture_output=True, check=False,
                                timeout=SCRIPT_DEADLINE_SECONDS)
        if success:
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def commands(self):
        if not self.journal.exists():
            return []
        return [json.loads(line) for line in self.journal.read_text().splitlines()]

    def compose_commands(self):
        return [args for args in self.commands() if args[0] == "compose" and args != ["compose", "version"]]

    def enable_prebuilt_images(self):
        with self.env_file.open("a") as output:
            output.write("DEMO_PREBUILT_IMAGES=1\n")

    def enable_turn(self):
        prepared = self.root / "turn"
        result = subprocess.run([
            sys.executable, str(SCRIPT.parent.parent / "turn/prepare.py"),
            "--output-dir", str(prepared), "--public-host", "turn.example.org",
            "--realm", "turn.example.org", "--external-ip", "8.8.4.4",
        ], capture_output=True, text=True, check=False, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        config = (prepared / "turnserver.conf").read_text()
        self.assertNotIn("denied-peer-ip=::\n", config)
        self.assertIn("\nuser-quota=20\n", config)
        self.assertIn("\ntotal-quota=500\n", config)
        for denied in ("::1", "192.168.0.0-192.168.255.255", "100.64.0.0-100.127.255.255",
                       "fc00::-fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                       "fe80::-febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff"):
            self.assertIn("denied-peer-ip=" + denied + "\n", config)
        tls = self.root / "turn-tls"
        tls.mkdir()
        for name in ("fullchain.pem", "privkey.pem"):
            (tls / name).write_text("test-only certificate fixture\n")
        with self.env_file.open("a") as output:
            output.write("RAMFLUX_DEMO_TURN_ENABLED=1\n" + (prepared / "public.env").read_text()
                         + f"RAMFLUX_TURN_CERT_DIR={shlex.quote(str(tls))}\n")
        return prepared, tls

    def pairing_override(self, enabled, with_record=True, static_ip="10.89.1.110",
                         origin="https://demo.example.org", success=None):
        with self.env_file.open("a") as output:
            if with_record:
                record = self.root / "node-record.json"
                record.write_bytes(b'{"signed-record":"version-one"}\n')
                output.write(f"RAMFLUX_CUSTODY_NODE_RECORD_FILE={record}\n"
                             "RAMFLUX_CUSTODY_NODE_PUBLIC_KEY=test-custody-public\n"
                             "RAMFLUX_CUSTODY_PROXY_SIGNING_SEED=test-proxy-seed\n")
            if enabled:
                output.write("RAMFLUX_DEVICE_PAIRING_ENABLED=1\n")
                if static_ip is not None:
                    output.write(f'DEMO_FEDERATION_STATIC_IP="{static_ip}"\n')
                if origin is not None:
                    output.write(f"DEMO_PUBLIC_ORIGIN={origin}\n")
        if success is None:
            success = with_record or not enabled
        return self.run_script("up", success=success)

    def enable_external_username(self):
        import base64
        # Use the already provisioned node's public CA as the rehearsal centre root.
        ca = self.root / "directory-ca.pem"
        ca.write_bytes((self.state / "certs/ca.pem").read_bytes())
        record = self.root / "username-node-record.json"
        record.write_text('{"signed-record":"fixture"}\n')
        with self.env_file.open("a") as output:
            output.write(f"RAMFLUX_CUSTODY_NODE_RECORD_FILE={record}\n"
                         "RAMFLUX_CUSTODY_NODE_PUBLIC_KEY=test-custody-public\n"
                         "RAMFLUX_CUSTODY_PROXY_SIGNING_SEED=test-proxy-seed\n"
                         "DEMO_USERNAME_EXTERNAL_CENTER=1\n"
                         "DEMO_USERNAME_CENTER_URL=https://directory.example.org:59484\n"
                         "DEMO_USERNAME_CENTER_ID=directory.example.org\n"
                         "DEMO_USERNAME_CENTER_PUBLIC_KEY=" + base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("=") + "\n"
                         "DEMO_USERNAME_CENTER_TLS_SERVER_NAME=directory.example.org\n"
                         "DEMO_USERNAME_TRUST_GENERATION=1\n"
                         f"DEMO_USERNAME_CENTER_CA_FILE={ca}\n")
        return ca

    def test_external_username_enable_upgrade_rollback_recover_and_down(self):
        self.enable_prebuilt_images()
        self.run_script("up")
        ca = self.enable_external_username()
        self.run_script("up")
        external = json.loads((self.state / "demo-override.json").read_text())
        self.assertFalse(any(name.startswith("ramflux-username-") for name in external["services"]))
        self.assertIn("username-home", external["volumes"])
        self.assertEqual(external["services"]["ramflux-federation"]["environment"]["RAMFLUX_USERNAME_ROLE"], "home")
        original_ca = (self.state / "username-center-ca.pem").read_bytes()
        self.assertEqual(original_ca, ca.read_bytes())
        self.run_script("status")
        with self.env_file.open("a") as output:
            output.write("DEMO_VERSION=demo-v2\n")
        self.run_script("upgrade")
        self.assertEqual((self.state / "username-center-ca.pem").read_bytes(), original_ca)
        ca.unlink()
        self.run_script("rollback")
        self.assertEqual((self.state / "username-center-ca.pem").read_bytes(), original_ca)
        ca.write_bytes(original_ca)
        self.control.write_text(json.dumps({"fail_up_versions": ["demo-v2"]}))
        self.run_script("upgrade", success=False)
        ca.unlink()
        self.control.write_text("{}")
        self.run_script("recover")
        with self.env_file.open("a") as output:
            output.write("DEMO_VERSION=demo-test\n")
        self.run_script("status")
        self.run_script("down")
        self.assertEqual((self.state / "username-center-ca.pem").read_bytes(), original_ca)

    def enable_centre_edge(self):
        import base64
        key = base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("=")
        bundle = {"kind": "rfc-centre-pin-1", "centre_id": "centre.example.org",
                  "edge": {"host": "127.0.0.1", "port": 59999, "transport": "quic",
                           "alpn": ["rfc-node-1", "rfc-push-1", "rfc-dir-1"],
                           "ca_pem": (self.state / "certs/ca.pem").read_text()},
                  "push_keyset_verify": [{"key_id": "push-1", "public_key": key}],
                  "directory_verify": [{"key_id": "dir-1", "public_key": key}]}
        path = self.root / "centre-pin.json"
        path.write_text(json.dumps(bundle))
        with self.env_file.open("a") as output:
            output.write(f"DEMO_CENTRE_EDGE=1\nDEMO_CENTRE_PIN_BUNDLE={path}\n"
                         "DEMO_CENTRE_REGION=US\nDEMO_CENTRE_SUBDIVISION=US-CA\n")
        return path, bundle

    def assert_centre_sections(self):
        values = {}
        for service in ("gateway", "router", "notify", "federation", "relay", "signaling", "retention"):
            config = tomllib.loads((self.state / "config" / (service + ".toml")).read_text())
            values[service] = {key: config[key] for key in ("node_report", "push_central", "node_directory")
                               if key in config}
            expected = {"node_report", "push_central", "node_directory"} if service == "federation" else (
                {"push_central"} if service in ("gateway", "notify", "router") else set())
            self.assertEqual(set(values[service]), expected, service)
        report = values["federation"]["node_report"]
        self.assertEqual(report["centre"]["addr"], "127.0.0.1:59999")
        self.assertEqual(report["key_gen"], 1)
        self.assertEqual(report["region"], {"country": "US", "subdivision": "US-CA"})
        for service in ("gateway", "router", "notify"):
            self.assertEqual(values[service]["push_central"], values["federation"]["push_central"])
        return values

    def test_centre_edge_combines_with_external_username_turn_and_survives_maintenance(self):
        self.enable_prebuilt_images()
        self.enable_turn()
        self.run_script("up")
        self.enable_external_username()
        pin, _ = self.enable_centre_edge()
        self.run_script("up")
        expected = self.assert_centre_sections()
        override = json.loads((self.state / "demo-override.json").read_text())
        self.assertIn("ramflux-turn", override["services"])
        self.assertIn("username-home", override["volumes"])
        self.assertIn("./centre-edge-ca.pem:/etc/ramflux/centre-edge-ca.pem:ro",
                      override["services"]["ramflux-federation"]["volumes"])
        revisions = {name: value["labels"].get("org.ramflux.demo.centre-edge")
                     for name, value in override["services"].items()}
        for name in ("federation", "gateway", "notify", "router"):
            self.assertRegex(revisions["ramflux-" + name], r"^[0-9a-f]{64}$")
        self.assertEqual(len({revisions["ramflux-" + name]
                              for name in ("federation", "gateway", "notify", "router")}), 1)
        for name in ("relay", "signaling", "retention", "turn"):
            self.assertIsNone(revisions["ramflux-" + name])
        snapshot = self.current_snapshot()
        for name in ("centre-pin.json", "centre-edge.json", "centre-edge-ca.pem"):
            self.assertIn(name, json.loads((snapshot / "manifest.json").read_text())["files"])
        self.run_script("status")
        with self.env_file.open("a") as output:
            output.write("DEMO_VERSION=demo-v2\n")
        self.run_script("upgrade")
        pin_bytes = pin.read_bytes()
        pin.unlink()
        self.run_script("rollback")
        self.assertEqual(self.assert_centre_sections(), expected)
        pin.write_bytes(pin_bytes)
        self.control.write_text(json.dumps({"fail_up_versions": ["demo-v2"]}))
        self.run_script("upgrade", success=False)
        pin.unlink()
        self.control.write_text("{}")
        self.run_script("recover")
        with self.env_file.open("a") as output:
            output.write("DEMO_VERSION=demo-test\n")
        self.assertEqual(self.assert_centre_sections(), expected)
        self.run_script("status")
        self.run_script("down")

    def test_centre_edge_invalid_bundles_refuse_before_start_and_never_echo_input(self):
        self.enable_prebuilt_images()
        self.run_script("up")
        pin, valid = self.enable_centre_edge()
        for label, change in (
            ("kind", lambda value: value.update(kind="planted-private-value")),
            ("three keys", lambda value: value.update(directory_verify=value["directory_verify"] * 3)),
            ("CA", lambda value: value["edge"].update(ca_pem="planted-private-value")),
            ("port", lambda value: value["edge"].update(port=True)),
            ("key", lambda value: value["directory_verify"][0].update(public_key="a" * 42 + "B")),
            ("unknown", lambda value: value.update(unknown="planted-private-value")),
        ):
            with self.subTest(label=label):
                value = json.loads(json.dumps(valid))
                change(value)
                pin.write_text(json.dumps(value))
                before = self.commands()
                result = self.run_script("up", success=False)
                self.assertIn("DEMO_CENTRE_EDGE:", result.stderr)
                self.assertNotIn("planted-private-value", result.stdout + result.stderr)
                self.assertEqual(self.commands(), before)
                self.assertFalse((self.state / "transaction.pending").exists())
        pin.write_text(json.dumps(valid))
        self.run_script("up")
        valid["centre_id"] = "other.example.org"
        pin.write_text(json.dumps(valid))
        self.assertIn("pins changed", self.run_script("up", success=False).stderr)
        with self.env_file.open("a") as output:
            output.write("DEMO_CENTRE_EDGE=0\nDEMO_CENTRE_PIN_BUNDLE=\n"
                         "DEMO_CENTRE_REGION=\nDEMO_CENTRE_SUBDIVISION=\n")
        self.assertIn("demo settings changed", self.run_script("up", success=False).stderr)

    def test_external_username_refuses_missing_ca_and_self_hosted_switch_before_changes(self):
        self.enable_prebuilt_images()
        self.run_script("up")
        ca = self.enable_external_username()
        original = (self.state / "owner.json").read_bytes()
        ca.unlink()
        self.assertIn("DEMO_USERNAME_CENTER_CA_FILE", self.run_script("up", success=False).stderr)
        self.assertEqual((self.state / "owner.json").read_bytes(), original)
        ca.write_bytes((self.state / "certs/ca.pem").read_bytes())
        with self.env_file.open("a") as output:
            output.write("DEMO_USERNAME_DIRECTORY=1\n")
        self.assertIn("mutually exclusive", self.run_script("up", success=False).stderr)
        self.assertEqual((self.state / "owner.json").read_bytes(), original)
        # Frozen self-hosted ownership refuses a form switch, leaving all state untouched.
        owner = json.loads(original)
        owner["settings"].update(DEMO_USERNAME_DIRECTORY="1", DEMO_USERNAME_CENTER_PORT="59484",
                                 DEMO_USERNAME_HOME_PORT="59485")
        (self.state / "owner.json").write_text(json.dumps(owner))
        with self.env_file.open("a") as output:
            output.write("DEMO_USERNAME_DIRECTORY=0\n")
        self.assertIn("demo settings changed", self.run_script("up", success=False).stderr)
        self.assertEqual(json.loads((self.state / "owner.json").read_text()), owner)
        self.assertFalse((self.state / "transaction.pending").exists())

    def test_pairing_is_off_by_default_in_generated_override(self):
        self.pairing_override(False)
        text = (self.state / "demo-override.json").read_text()
        self.assertNotIn("DEVICE_PAIRING", text)
        router = json.loads(text)["services"]["ramflux-router"]
        self.assertNotIn("RAMFLUX_NODE_SERVICE_SIGNING_SEED_B64URL", router["environment"])

    def test_pairing_opt_in_wires_router_and_federation_without_inline_secret(self):
        self.pairing_override(True)
        text = (self.state / "demo-override.json").read_text()
        services = json.loads(text)["services"]
        for name in ("ramflux-router", "ramflux-federation"):
            self.assertEqual(services[name]["environment"]["RAMFLUX_DEVICE_PAIRING_ENABLED"], "1")
        self.assertNotIn("RAMFLUX_DEVICE_PAIRING_ENABLED", json.dumps(services["ramflux-gateway"]))
        router = services["ramflux-router"]
        self.assertNotIn("RAMFLUX_NODE_SERVICE_SIGNING_SEED_B64URL", router["environment"])
        self.assertEqual(router["environment"]["RAMFLUX_ROUTER_PAIRING_NODE_SIGNING_SEED_FILE"],
                         "/etc/ramflux/pairing/node-signing.key")
        self.assertEqual(router["environment"]["RAMFLUX_CUSTODY_NODE_RECORD_FILE"],
                         "${RF_COMPOSE_CUSTODY_NODE_RECORD_FILE}")
        self.assertIn("./secrets/custody:/etc/ramflux/custody:ro", router["volumes"])
        self.assertIn(
            "./certs/node-identity/node-signing.key:/etc/ramflux/pairing/node-signing.key:ro",
            router["volumes"])
        self.assertEqual(router["group_add"], ["${RAMFLUX_SECRET_GID:-0}"])
        for other in ("ramflux-gateway", "ramflux-federation", "ramflux-retention"):
            self.assertNotIn("pairing/node-signing.key", json.dumps(services.get(other, {})))
        self.assertNotIn("BEGIN", text)

    def test_pairing_pins_the_federation_ip_and_trusts_exactly_it(self):
        self.pairing_override(True, static_ip="10.89.1.110")
        override = json.loads((self.state / "demo-override.json").read_text())
        services = override["services"]
        federation = services["ramflux-federation"]
        # Rootful docker (the base fixture) publishes through the bridge, so the trusted peer is the
        # gateway, which Docker takes from the start of the dynamic range; rootless podman
        # (PodmanComposeDemoNodeTests) keeps the container's own address.
        trusted = "10.89.1.128" if self.PROVIDER == "docker" else "10.89.1.110"
        self.assertEqual(federation["environment"]["RAMFLUX_FEDERATION_TRUSTED_PROXIES"], trusted)
        self.assertEqual(federation["networks"], {"default": {"ipv4_address": "10.89.1.110"}})
        self.assertEqual(override["networks"]["default"]["ipam"], {"config": [{"subnet": "10.89.1.0/24", "ip_range": "10.89.1.128/25"}]})
        self.assertEqual(federation["environment"]["RAMFLUX_FEDERATION_PUBLIC_ORIGIN"],
                         "https://demo.example.org")
        self.assertEqual(
            services["ramflux-router"]["environment"]["RAMFLUX_FEDERATION_PUBLIC_ORIGIN"],
            "https://demo.example.org")
        for other in ("ramflux-router", "ramflux-gateway", "ramflux-relay"):
            self.assertNotIn("TRUSTED_PROXIES", json.dumps(services[other]))
            self.assertNotIn("ipv4_address", json.dumps(services[other]))

    def test_pairing_refuses_missing_or_unsafe_federation_ip(self):
        for value in (None, "", "0.0.0.0", "::1", "fe80::1%eth0", "10.89.1.0/24", "10.89.1.0",
                      "10.89.1.1", "10.89.1.255", "10.89.1.128", "10.89.1.200", "8.8.8.8", "127.0.0.1", "169.254.1.5",
                      "proxy.example", "10.89.1.110,10.89.1.111", " 10.89.1.110", "010.89.1.110x"):
            with self.subTest(static_ip=value):
                self.setUp()
                result = self.pairing_override(True, static_ip=value, success=False)
                self.assertRegex(result.stdout + result.stderr, "DEMO_FEDERATION_STATIC_IP")

    def test_pairing_refuses_the_obsolete_trusted_proxies_input(self):
        with self.env_file.open("a") as output:
            output.write("RAMFLUX_FEDERATION_TRUSTED_PROXIES=10.89.1.103\n")
        result = self.pairing_override(True, success=False)
        self.assertIn("DEMO_PAIRING_TRUSTED_PROXIES_OBSOLETE", result.stdout + result.stderr)

    def test_pairing_off_also_refuses_the_obsolete_trusted_proxies_input(self):
        with self.env_file.open("a") as output:
            output.write("RAMFLUX_FEDERATION_TRUSTED_PROXIES=10.89.1.103\n")
        result = self.pairing_override(False, success=False)
        self.assertIn("DEMO_PAIRING_TRUSTED_PROXIES_OBSOLETE", result.stdout + result.stderr)

    def test_dynamic_range_excludes_the_static_address(self):
        import ipaddress
        for value in ("10.89.1.2", "10.89.1.110", "10.89.1.127", "192.168.7.50"):
            with self.subTest(static_ip=value):
                self.setUp()
                self.pairing_override(True, static_ip=value)
                config = json.loads((self.state / "demo-override.json").read_text())["networks"]["default"]["ipam"]["config"][0]
                subnet = ipaddress.ip_network(config["subnet"])
                dynamic = ipaddress.ip_network(config["ip_range"])
                address = ipaddress.ip_address(value)
                self.assertIn(address, subnet)
                self.assertTrue(dynamic.subnet_of(subnet))
                self.assertNotIn(address, dynamic)

    def resource_ipam(self):
        resources = json.loads((self.root / "resources.json").read_text())
        return resources["id-demo-network"]["ipam"]

    def test_absent_network_is_created_with_the_reserving_ipam(self):
        self.pairing_override(True)
        self.assertEqual(self.resource_ipam(), {"subnet": "10.89.1.0/24", "ip_range": "10.89.1.128/25"})

    def test_existing_network_with_matching_ipam_is_accepted(self):
        self.pairing_override(True)
        result = self.pairing_override(True)
        self.assertNotIn("DEMO_NETWORK_IPAM_MISMATCH", result.stdout + result.stderr)

    def test_existing_network_with_other_ipam_is_refused_and_untouched(self):
        self.pairing_override(True)
        for bad in ({"subnet": "10.89.1.0/24"},
                    {"subnet": "10.89.1.0/24", "ip_range": "10.89.1.0/25"},
                    {"subnet": "10.89.1.0/24", "ip_range": "10.89.1.192/26"},
                    {"subnet": "10.89.2.0/24", "ip_range": "10.89.2.128/25"},
                    {"subnet": "10.89.0.0/16", "ip_range": "10.89.1.128/25"}):
            with self.subTest(ipam=bad):
                self.control.write_text(json.dumps({"network_ipam": bad}))
                before = (self.root / "resources.json").read_text()
                result = self.pairing_override(True, success=False)
                self.assertIn("DEMO_NETWORK_IPAM_MISMATCH", result.stdout + result.stderr)
                self.assertEqual((self.root / "resources.json").read_text(), before)
        self.control.write_text("{}")

    def test_failed_network_listing_is_refused_not_treated_as_absent(self):
        self.pairing_override(True)
        self.control.write_text(json.dumps({"network_ipam": {"subnet": "10.89.1.0/24"},
                                            "network_ls_fails_after": 1}))
        before = (self.root / "resources.json").read_text()
        compose_before = len(self.compose_commands())
        owner_before = (self.state / "owner.json").read_text()
        result = self.pairing_override(True, success=False)
        self.assertIn("DEMO_NETWORK_LIST_FAILED", result.stdout + result.stderr)
        self.assertEqual((self.root / "resources.json").read_text(), before)
        self.assertEqual(len(self.compose_commands()), compose_before)
        self.assertEqual((self.state / "owner.json").read_text(), owner_before)
        self.assertFalse((self.state / "transaction.pending").exists())
        self.assertFalse((self.state / "owner.json.pending").exists())

    def test_existing_network_without_ipam_is_not_checked_when_pairing_is_off(self):
        self.pairing_override(False)
        self.control.write_text(json.dumps({"network_ipam": {"subnet": "10.5.0.0/16"}}))
        self.run_script("up")

    def test_public_origin_publishes_federation_port_on_loopback_only(self):
        with self.env_file.open("a") as output:
            output.write("DEMO_PUBLIC_ORIGIN=https://demo.example.org\n")
        self.run_script("up")
        runtime = (self.state / "runtime.env").read_text()
        self.assertIn("RAMFLUX_FEDERATION_PUBLIC_PORT=127.0.0.1:59482", runtime)
        self.assertNotIn("RAMFLUX_FEDERATION_PUBLIC_PORT=0.0.0.0", runtime)
        # Only the federation HTTP port moves; the other public ports keep DEMO_BIND_ADDR.
        self.assertIn("RAMFLUX_GATEWAY_TCP_PORT=0.0.0.0:59443", runtime)

    def test_public_origin_refuses_a_non_loopback_federation_bind(self):
        with self.env_file.open("a") as output:
            output.write("DEMO_PUBLIC_ORIGIN=https://demo.example.org\n"
                         "DEMO_FEDERATION_BIND_ADDR=0.0.0.0\n")
        result = self.run_script("up", success=False)
        self.assertIn("DEMO_FEDERATION_BIND_REFUSED", result.stdout + result.stderr)
        self.assertFalse((self.state / "runtime.env").exists())

    def test_trusted_proxies_without_loopback_binding_are_refused(self):
        with self.env_file.open("a") as output:
            output.write("DEMO_FEDERATION_BIND_ADDR=0.0.0.0\n")
        result = self.pairing_override(True, success=False)
        self.assertRegex(result.stdout + result.stderr,
                         "DEMO_FEDERATION_BIND_REFUSED|DEMO_PAIRING_TRUSTED_PROXIES_NEED_LOOPBACK")

    def test_pairing_requires_https_public_origin(self):
        result = self.pairing_override(True, origin=None, success=False)
        self.assertIn("DEMO_PAIRING_REQUIRES_HTTPS_ORIGIN", result.stdout + result.stderr)

    def test_pairing_off_ignores_the_static_ip_setting(self):
        with self.env_file.open("a") as output:
            output.write("DEMO_FEDERATION_STATIC_IP=10.89.1.110\n")
        self.pairing_override(False)
        text = (self.state / "demo-override.json").read_text()
        self.assertNotIn("TRUSTED_PROXIES", text)
        self.assertNotIn("ipv4_address", text)
        self.assertNotIn("ipam", text)

    def test_pairing_off_adds_no_key_mount(self):
        self.pairing_override(False)
        router = json.loads((self.state / "demo-override.json").read_text())["services"]["ramflux-router"]
        self.assertNotIn("RAMFLUX_ROUTER_PAIRING_NODE_SIGNING_SEED_FILE", router["environment"])
        self.assertNotIn("pairing/node-signing.key", json.dumps(router))
        self.assertNotIn("group_add", router)

    def test_pairing_opt_in_with_permissive_node_key_is_refused(self):
        self.run_script("up")
        key = self.state / "certs/node-identity/node-signing.key"
        self.assertTrue(key.is_file(), "test: first up must issue the node identity key")
        key.chmod(0o644)
        record = self.root / "node-record.json"
        record.write_bytes(b'{"signed-record":"version-one"}\n')
        with self.env_file.open("a") as output:
            output.write(f"RAMFLUX_CUSTODY_NODE_RECORD_FILE={record}\n"
                         "RAMFLUX_CUSTODY_NODE_PUBLIC_KEY=test-custody-public\n"
                         "RAMFLUX_CUSTODY_PROXY_SIGNING_SEED=test-proxy-seed\n"
                         "RAMFLUX_DEVICE_PAIRING_ENABLED=1\n")
        result = self.run_script("up", success=False)
        self.assertIn("DEMO_PAIRING_NODE_KEY_MODE", result.stdout + result.stderr)

    def test_pairing_opt_in_without_custody_record_is_refused(self):
        result = self.pairing_override(True, with_record=False)
        self.assertIn("DEMO_PAIRING_REQUIRES_CUSTODY", result.stdout + result.stderr)

    def test_invalid_pairing_value_is_refused(self):
        with self.env_file.open("a") as output:
            output.write("RAMFLUX_DEVICE_PAIRING_ENABLED=yes\n")
        result = self.run_script("up", success=False)
        self.assertIn("must be 0 or 1", result.stdout + result.stderr)

    def test_custody_inputs_survive_upgrade_and_snapshot_rollback(self):
        record = self.root / "node-record.json"
        record.write_bytes(b'{"signed-record":"version-one"}\n')
        with self.env_file.open("a") as output:
            output.write(f"RAMFLUX_CUSTODY_NODE_RECORD_FILE={record}\n"
                         "RAMFLUX_CUSTODY_NODE_PUBLIC_KEY=test-custody-public\n"
                         "RAMFLUX_CUSTODY_PROXY_SIGNING_SEED=test-proxy-seed\n"
                         "RAMFLUX_CUSTODY_HANDSHAKE_POOL=128\n"
                         "RAMFLUX_CUSTODY_AUTHENTICATED_POOL=512\n"
                         "RAMFLUX_CUSTODY_AUTH_TIMEOUT_MS=5000\n"
                         "RAMFLUX_CUSTODY_PREAUTH_HANDSHAKES_PER_SOURCE=4\n"
                         "RAMFLUX_CUSTODY_CHALLENGES_PER_IP_PER_MINUTE=16\n"
                         "RAMFLUX_CUSTODY_CHALLENGES_PER_PREFIX_PER_MINUTE=32\n"
                         "RAMFLUX_CUSTODY_CHALLENGES_PER_NODE_PER_MINUTE=1024\n"
                         "RAMFLUX_CUSTODY_NEW_PRINCIPALS_PER_DAY=1024\n"
                         "RAMFLUX_CUSTODY_NEW_PRINCIPALS_PER_PREFIX_PER_DAY=128\n")
        self.run_script("up")
        original = self.managed_state()
        runtime = (self.state / "runtime.env").read_text()
        for suffix, value in (("NODE_PUBLIC_KEY", "test-custody-public"),
                              ("PROXY_SIGNING_SEED", "test-proxy-seed"),
                              ("NODE_RECORD_FILE", "/etc/ramflux/custody/node-record.json"),
                              ("HANDSHAKE_POOL", "128"), ("AUTHENTICATED_POOL", "512"),
                              ("AUTH_TIMEOUT_MS", "5000"),
                              ("PREAUTH_HANDSHAKES_PER_SOURCE", "4"),
                              ("CHALLENGES_PER_IP_PER_MINUTE", "16"),
                              ("CHALLENGES_PER_PREFIX_PER_MINUTE", "32"),
                              ("CHALLENGES_PER_NODE_PER_MINUTE", "1024"),
                              ("NEW_PRINCIPALS_PER_DAY", "1024"),
                              ("NEW_PRINCIPALS_PER_PREFIX_PER_DAY", "128")):
            self.assertIn(f"RAMFLUX_CUSTODY_{suffix}={value}\n", runtime)
            self.assertIn(f"RF_COMPOSE_CUSTODY_{suffix}={value}\n", runtime)
        override = json.loads((self.state / "demo-override.json").read_text())
        router = override["services"]["ramflux-router"]
        self.assertIn("./secrets/custody:/etc/ramflux/custody:ro", router["volumes"])
        self.assertEqual(router["environment"]["RAMFLUX_CUSTODY_NODE_RECORD_FILE"],
                         "${RF_COMPOSE_CUSTODY_NODE_RECORD_FILE}")
        self.assertIn("RAMFLUX_CUSTODY_PROXY_SIGNING_SEED",
                      override["services"]["ramflux-gateway"]["environment"])
        self.assertNotIn("RAMFLUX_CUSTODY_PROXY_SIGNING_SEED", router["environment"])
        self.assertEqual(router["environment"]["RAMFLUX_CUSTODY_NEW_PRINCIPALS_PER_PREFIX_PER_DAY"],
                         "${RF_COMPOSE_CUSTODY_NEW_PRINCIPALS_PER_PREFIX_PER_DAY}")
        configured_env = self.env_file.read_text()
        for key in ("RAMFLUX_CUSTODY_NODE_PUBLIC_KEY", "RAMFLUX_CUSTODY_PROXY_SIGNING_SEED"):
            with self.subTest(changed=key):
                self.env_file.write_text(configured_env + f"DEMO_VERSION=demo-v2\n{key}=replacement\n")
                before = self.state_tree()
                self.journal.write_text("")
                refused = self.run_script("upgrade", success=False)
                self.assertEqual(refused.stderr, f"DEMO_CUSTODY_INPUT_CHANGED: {key}\n")
                self.assertEqual(self.state_tree(), before)
                self.assertEqual(self.commands(), [])
        self.env_file.write_text(configured_env)
        # Inputs need not be repeated in a version-only upgrade; use private retained copies.
        self.env_file.write_text("\n".join(line for line in self.env_file.read_text().splitlines()
                                          if not line.startswith("RAMFLUX_CUSTODY_")) +
                                 "\nDEMO_VERSION=demo-v2\n")
        record.unlink()
        with (self.state / "runtime.env").open("a") as output:
            output.write("RAMFLUX_CUSTODY_AUTHENTICATED_SESSIONS_PER_PRINCIPAL=4\n")
        upgraded = self.run_script("upgrade")
        self.assertIn("WARN: retained finite RAMFLUX_CUSTODY_AUTHENTICATED_POOL=512;", upgraded.stderr)
        self.assertEqual((self.state / "runtime.env").read_text(),
                         runtime.replace("RAMFLUX_VERSION=demo-test", "RAMFLUX_VERSION=demo-v2"))
        (self.state / "secrets/custody/node-record.json").write_bytes(b"interrupted rewrite")
        self.run_script("rollback")
        self.assertEqual(self.managed_state(), original)
        self.assertEqual((self.state / "secrets/custody/node-record.json").read_bytes(),
                         b'{"signed-record":"version-one"}\n')

    def test_upgrade_explicit_empty_authenticated_pool_clears_retained_finite_value(self):
        with self.env_file.open("a") as output:
            output.write("RAMFLUX_CUSTODY_AUTHENTICATED_POOL=512\n")
        self.run_script("up")
        self.env_file.write_text(self.env_file.read_text().replace(
            "RAMFLUX_CUSTODY_AUTHENTICATED_POOL=512", "RAMFLUX_CUSTODY_AUTHENTICATED_POOL=") +
            "DEMO_VERSION=demo-v2\n")
        upgraded = self.run_script("upgrade")
        self.assertNotIn("WARN: retained finite", upgraded.stderr)
        runtime = dict(line.split("=", 1) for line in
                       (self.state / "runtime.env").read_text().splitlines() if "=" in line)
        self.assertEqual(runtime.get("RAMFLUX_CUSTODY_AUTHENTICATED_POOL", ""), "")
        self.assertEqual(runtime.get("RF_COMPOSE_CUSTODY_AUTHENTICATED_POOL", ""), "")

    def test_incomplete_custody_inputs_refuse_initial_and_legacy_upgrade_before_writes(self):
        record = self.root / "node-record.json"
        record.write_text("{}")
        baseline = self.env_file.read_text()
        complete = {
            "RAMFLUX_CUSTODY_NODE_PUBLIC_KEY": "test-public",
            "RAMFLUX_CUSTODY_NODE_RECORD_FILE": str(record),
            "RAMFLUX_CUSTODY_PROXY_SIGNING_SEED": "test-proxy-seed",
        }
        for existing in (False, True):
            if existing:
                self.env_file.write_text(baseline)
                self.run_script("up")
                baseline += "DEMO_VERSION=demo-v2\n"
            for missing in complete:
                with self.subTest(existing=existing, missing=missing):
                    inputs = "".join(f"{key}={value}\n" for key, value in complete.items()
                                     if key != missing)
                    self.env_file.write_text(baseline + inputs)
                    before = self.state_tree() if existing else None
                    self.journal.write_text("")
                    refused = self.run_script("upgrade" if existing else "up", success=False)
                    self.assertEqual(refused.stderr, f"DEMO_CUSTODY_INPUT_MISSING: {missing}\n")
                    if existing:
                        self.assertEqual(self.state_tree(), before)
                    else:
                        self.assertFalse(self.state.exists())
                    self.assertFalse(self.state.with_suffix(".lock").exists())
                    self.assertEqual(self.commands(), [])
                    self.assertFalse((self.state / "transaction.pending").exists())

    def test_absent_custody_warns_once_on_up_and_keeps_public_probes_available(self):
        for _ in range(2):
            result = self.run_script("up")
            warnings = [line for line in result.stderr.splitlines() if line.startswith("WARNING:")]
            self.assertEqual(warnings,
                             ["WARNING: custody is not configured; accounts remain networking_pending"])
            self.assertIn(
                "discovery signature, freshness and operator pin: healthy", result.stdout)
        result = self.run_script("status")
        expected_warning = "" if self.PROVIDER == "docker" else (
            "warning: per-source federation limits disabled because rootless-bridge "
            "port publishing may collapse client source addresses\n"
        )
        self.assertEqual(result.stderr, expected_warning)

    def test_same_version_record_renewal_restarts_only_the_router(self):
        record = self.root / "node-record.json"
        record.write_bytes(b"record-v1")
        with self.env_file.open("a") as output:
            output.write(f"RAMFLUX_CUSTODY_NODE_RECORD_FILE={record}\n"
                         "RAMFLUX_CUSTODY_NODE_PUBLIC_KEY=test-public\n"
                         "RAMFLUX_CUSTODY_PROXY_SIGNING_SEED=test-proxy-seed\n")
        first = self.run_script("up")
        self.assertNotIn("WARNING:", first.stderr)
        loaded = self.root / "router-loaded-record"
        self.assertEqual(loaded.read_bytes(), b"record-v1")
        owner = json.loads((self.state / "owner.json").read_text())
        record.write_bytes(b"record-v2")
        self.journal.write_text("")
        changed = self.run_script("up")
        self.assertIn("custody record changed; restarting ramflux-router", changed.stdout)
        self.assertEqual(loaded.read_bytes(), b"record-v2")
        restarts = [args[args.index("restart"):] for args in self.compose_commands()
                    if "restart" in args]
        self.assertEqual(restarts, [["restart", "ramflux-router"]])
        renewed = json.loads((self.state / "owner.json").read_text())
        self.assertEqual(renewed["settings"], owner["settings"])
        self.assertEqual(renewed["token"], owner["token"])
        self.journal.write_text("")
        self.run_script("up")
        self.assertFalse(any("restart" in args for args in self.compose_commands()))
        record.write_bytes(b"record-v3")
        self.control.write_text('{"restart_exit": 1}')
        self.run_script("up", success=False)
        self.assertTrue((self.state / "transaction.pending").exists())
        self.assertEqual(loaded.read_bytes(), b"record-v2")

    def test_default_up_builds_locally_and_uses_compose_build(self):
        self.environment["RAMFLUX_GIT_SHA"] = "bbbbbbbbbbbb"
        self.run_script("up")
        self.assertTrue(self.cargo_journal.is_file())
        compose_up = next(args for args in self.compose_commands() if "up" in args)
        self.assertIn("--build", compose_up)
        self.assertNotIn("--no-build", compose_up)
        expected = {
            f"ghcr.io/ramfluxhq/ramflux-{service}:demo-test"
            for service in ("gateway", "router", "notify", "federation", "relay", "signaling", "retention")
        }
        inspected = {args[2] for args in self.commands() if args[:2] == ["image", "inspect"]}
        self.assertEqual(inspected, expected)
        runtime = (self.state / "runtime.env").read_text()
        self.assertIn("RAMFLUX_EXPECTED_PRODUCT_VERSION=0.2.0\n", runtime)
        self.assertIn("RAMFLUX_EXPECTED_PRODUCT_SHA=abcdef012345\n", runtime)
        self.assertNotIn("bbbbbbbbbbbb", runtime)

    def test_prebuilt_up_skips_local_build_after_all_images_are_verified(self):
        self.enable_prebuilt_images()
        self.run_script("up")
        self.assertFalse(self.cargo_journal.exists())
        expected = {
            f"ghcr.io/ramfluxhq/ramflux-{service}:demo-test"
            for service in ("gateway", "router", "notify", "federation", "relay", "signaling", "retention")
        }
        inspected = {args[2] for args in self.commands() if args[:2] == ["image", "inspect"]}
        self.assertEqual(inspected, expected)
        compose_up = next(args for args in self.compose_commands() if "up" in args)
        self.assertIn("--no-build", compose_up)
        self.assertNotIn("--build", compose_up)

    def test_prebuilt_up_fails_closed_with_every_missing_image(self):
        self.enable_prebuilt_images()
        missing = [
            "ghcr.io/ramfluxhq/ramflux-gateway:demo-test",
            "ghcr.io/ramfluxhq/ramflux-retention:demo-test",
        ]
        self.control.write_text(json.dumps({"missing_images": missing}))
        result = self.run_script("up", success=False)
        for image in missing:
            self.assertIn(image, result.stderr)
        self.assertIn("missing demo images for version demo-test", result.stderr)
        self.assertFalse(self.cargo_journal.exists())
        self.assertFalse(any("up" in args for args in self.compose_commands()))

    def current_snapshot(self):
        owner = json.loads((self.state / "owner.json").read_text())
        return self.state / "version-snapshots" / owner["current_snapshot"]

    def managed_state(self):
        names = ("compose.yml", "compose.voice.yml", "compose.admin.yml", "compose.router-admin.yml", "compose.turn.yml", "runtime.env",
                 "owner.json", "owner.token", "demo-override.json", "deploy-tree.version",
                 "identity.env", ".env")
        names += tuple(f"config/{service}.toml" for service in (
            "gateway", "router", "notify", "federation", "relay", "signaling", "retention"
        ))
        return {name: (self.state / name).read_bytes() if (self.state / name).exists() else None
                for name in names}

    def state_tree(self):
        return {str(path.relative_to(self.state)): (
            path.lstat().st_mode & 0o777,
            path.read_bytes() if path.is_file() else None,
        ) for path in [self.state, *self.state.rglob("*")]}

    def test_failed_initial_up_can_be_undone_without_touching_other_projects(self):
        self.state.mkdir(mode=0o750)
        before = self.state_tree()
        other_resources = {
            "other-container": {"kind": "container", "project": "other", "owner": "other-owner"},
            "other-network": {"kind": "network", "project": "other", "owner": "other-owner"},
            "other-volume": {"kind": "volume", "project": "other", "owner": "other-owner"},
        }
        resources = self.root / "resources.json"
        for recovery in ("recover", "rollback"):
            with self.subTest(recovery=recovery):
                resources.write_text(json.dumps(other_resources))
                self.control.write_text('{"health": "unhealthy"}')
                self.run_script("up", success=False)
                failed_tree = self.state_tree()
                marker = self.state / "transaction.pending"
                pending = marker.read_bytes()
                identifier = json.loads(pending)["target_snapshot"]
                for command, flags in (("status", ()), ("status", ("--remote",)),
                                       ("down", ()), ("down", ("--purge",)),
                                       ("logs", ()), ("up", ()), ("upgrade", ())):
                    self.journal.write_text("")
                    result = self.run_script(command, *flags, success=False)
                    self.assertEqual(result.returncode, 3)
                    self.assertEqual(result.stdout, "")
                    self.assertEqual(result.stderr, f"pending upgrade transaction {identifier}: "
                                     "initial setup failed: run `demo-node.sh recover` to undo it\n")
                    self.assertEqual(marker.read_bytes(), pending)
                    self.assertEqual(self.state_tree(), failed_tree)
                    self.assertEqual(self.commands(), [])
                # Cleanup needs neither the target images nor complete Compose inputs.
                (self.state / "compose.yml").unlink()
                self.control.write_text('{"image_bins": {"gateway": "wrong-binary"}}')
                self.journal.write_text("")
                result = self.run_script(recovery)
                self.assertEqual(result.stdout, "initial setup rolled back; run `up` again\n")
                self.assertEqual(result.stderr, "")
                self.assertEqual(json.loads(resources.read_text()), other_resources)
                self.assertEqual(self.state_tree(), before)
                self.assertEqual(self.compose_commands(), [])
                self.assertFalse((self.root / "deployed").exists())
                removed = [args[-1] for args in self.commands()
                           if args[:2] in (["rm", "-f"], ["network", "rm"], ["volume", "rm"])]
                self.assertEqual(set(removed), {"id-demo-network", "demo-test_node-privacy", *(f"id-ramflux-{service}" for service
                    in ("gateway", "router", "notify", "federation", "relay", "signaling", "retention")),
                    *(f"demo-test_{service}-redb" for service
                    in ("gateway", "router", "notify", "federation", "relay", "signaling", "retention"))})
                for args in self.commands():
                    if args[:2] == ["ps", "-aq"] or args[:3] == ["network", "ls", "-q"]:
                        self.assertIn("label=com.docker.compose.project=demo-test", args)
                self.control.write_text("{}")
                self.run_script("up")
                self.run_script("down", "--purge")
                self.state.mkdir(mode=0o750)

    def test_initial_recovery_removes_dependents_before_dependencies(self):
        self.state.mkdir(mode=0o750)
        before = self.state_tree()
        self.control.write_text('{"health": "unhealthy"}')
        self.run_script("up", success=False)
        resources_path = self.root / "resources.json"
        resources = json.loads(resources_path.read_text())
        gateway = resources.pop("id-ramflux-gateway")
        resources["id-ramflux-gateway"] = gateway
        resources_path.write_text(json.dumps(resources))
        self.control.write_text(json.dumps({"remove_dependencies": {
            "id-ramflux-router": ["id-ramflux-gateway"],
            "id-ramflux-retention": ["id-ramflux-gateway"],
        }}))
        recovered = self.run_script("recover")
        self.assertEqual(recovered.stdout, "initial setup rolled back; run `up` again\n")
        self.assertEqual(recovered.stderr, "")
        self.assertEqual(self.state_tree(), before)
        self.assertEqual(json.loads((self.root / "resources.json").read_text()), {})
        removals = [args[-1] for args in self.commands() if args[:2] == ["rm", "-f"]]
        self.assertGreater(removals.count("id-ramflux-router"), 1)

    def test_initial_recovery_retries_removal_and_refuses_changed_project(self):
        self.state.mkdir()
        before = self.state_tree()
        self.control.write_text('{"health": "unhealthy"}')
        self.run_script("up", success=False)
        marker = self.state / "transaction.pending"
        pending = marker.read_bytes()
        original_env = self.env_file.read_text()
        with self.env_file.open("a") as output:
            output.write("DEMO_PROJECT=other\n")
        self.journal.write_text("")
        self.run_script("recover", success=False)
        self.assertEqual(self.commands(), [])
        self.assertEqual(marker.read_bytes(), pending)
        self.env_file.write_text(original_env)
        self.control.write_text('{"foreign": "network"}')
        self.journal.write_text("")
        refused = self.run_script("recover", success=False)
        self.assertIn("refusing foreign network", refused.stderr)
        self.assertEqual(marker.read_bytes(), pending)
        self.assertFalse(any(args[:2] == ["rm", "-f"] for args in self.commands()))
        self.control.write_text('{"remove_exit": 1}')
        self.run_script("recover", success=False)
        self.assertEqual(marker.read_bytes(), pending)
        # A crash can leave neither owner.token nor complete frozen inputs.
        (self.state / "owner.token").unlink()
        self.control.write_text("{}")
        self.run_script("recover")
        self.assertEqual(self.state_tree(), before)

    def test_resource_conflicts_refuse_before_initial_or_adopted_transaction_writes(self):
        self.state.mkdir()
        for adopted in (False, True):
            if adopted:
                self.run_script("up")
            before = self.state_tree()
            for kind in ("container", "volume", "network"):
                with self.subTest(adopted=adopted, kind=kind):
                    self.control.write_text(json.dumps({"foreign": kind}))
                    self.journal.write_text("")
                    result = self.run_script("up", success=False)
                    self.assertIn(f"refusing foreign {kind}", result.stderr)
                    self.assertEqual(self.state_tree(), before)
                    self.assertFalse(self.compose_commands())
                    self.assertFalse((self.state / "transaction.pending").exists())
            self.control.write_text("{}")

    def test_requires_env_and_refuses_unowned_data(self):
        self.run_script("up", env_file=self.root / "missing.env", success=False)
        self.state.mkdir()
        (self.state / "unrelated.txt").write_text("preserve")
        self.run_script("up", success=False)
        self.assertEqual((self.state / "unrelated.txt").read_text(), "preserve")
        self.assertEqual(self.commands(), [])

    def test_invalid_public_connection_limit_refuses_before_state_or_runtime_changes(self):
        for value in ("", "0", "4097", "invalid", "${UNRESOLVED}", "999999999999999999999999999"):
            with self.subTest(value=value):
                with self.env_file.open("a") as output:
                    output.write(f"RAMFLUX_FEDERATION_PUBLIC_MAX_CONNECTIONS={shlex.quote(value)}\n")
                result = self.run_script("up", success=False)
                self.assertIn("public max connections", result.stderr)
                self.assertFalse(self.state.exists())
                self.assertEqual(self.commands(), [])

    def test_invalid_federation_budgets_refuse_before_state_or_runtime_changes(self):
        for listener in ("PUBLIC", "ADMIN"):
            for suffix, maximum in (("MAX_HEADER_BYTES", 65536), ("MAX_BODY_BYTES", 67108864),
                                    ("REQUEST_TIMEOUT_SECONDS", 3600)):
                key = f"RAMFLUX_FEDERATION_{listener}_{suffix}"
                for value in ("", "0", "01", "-1", "abc", "${UNRESOLVED}", str(maximum + 1), "9" * 40):
                    with self.subTest(key=key, value=value):
                        original = self.env_file.read_text()
                        try:
                            with self.env_file.open("a") as output:
                                output.write(f"{key}={shlex.quote(value)}\n")
                            result = self.run_script("up", success=False)
                            self.assertIn(key, result.stderr)
                            self.assertFalse(self.state.exists())
                            self.assertEqual(self.commands(), [])
                        finally:
                            self.env_file.write_text(original)

    def test_invalid_source_budgets_refuse_before_state_or_runtime_changes(self):
        settings = (("MAX_CONNECTIONS_PER_SOURCE", 4096), ("MAX_CONNECTIONS_PER_PREFIX", 4096),
                    ("CONNECTION_RATE_PER_SECOND", 1000000), ("CONNECTION_BURST", 1000000),
                    ("REQUEST_RATE_PER_SECOND", 1000000), ("REQUEST_BURST", 1000000),
                    ("SOURCE_TABLE_CAPACITY", 65536), ("SOURCE_IDLE_SECONDS", 86400))
        original = self.env_file.read_text()
        for suffix, maximum in settings:
            key = "RAMFLUX_FEDERATION_PUBLIC_" + suffix
            for value in ("", "0", "01", "-1", "abc", "${UNRESOLVED}", str(maximum + 1), "9" * 40):
                with self.subTest(key=key, value=value):
                    self.env_file.write_text(original + f"{key}={shlex.quote(value)}\n")
                    result = self.run_script("up", success=False)
                    self.assertIn(key, result.stderr)
                    self.assertFalse(self.state.exists())
                    self.assertEqual(self.commands(), [])
        self.env_file.write_text(original)

    def test_enabled_source_table_must_exceed_global_capacity_before_state_changes(self):
        with self.env_file.open("a") as output:
            output.write("RAMFLUX_FEDERATION_PER_SOURCE_LIMITS=on\n")
            output.write("RAMFLUX_FEDERATION_PUBLIC_SOURCE_TABLE_CAPACITY=64\n")
        result = self.run_script("up", success=False)
        self.assertIn("RAMFLUX_FEDERATION_PUBLIC_SOURCE_TABLE_CAPACITY", result.stderr)
        self.assertFalse(self.state.exists())
        self.assertEqual(self.commands(), [])

    def test_federation_budget_boundaries_are_forwarded_without_changes(self):
        with self.env_file.open("a") as output:
            for listener in ("PUBLIC", "ADMIN"):
                for suffix, value in (("MAX_HEADER_BYTES", 1), ("MAX_BODY_BYTES", 67108864),
                                      ("REQUEST_TIMEOUT_SECONDS", 3600), ("MAX_CONNECTIONS", 1)):
                    output.write(f"RAMFLUX_FEDERATION_{listener}_{suffix}={value}\n")
        self.run_script("up")
        runtime = dict(line.split("=", 1) for line in (self.state / "runtime.env").read_text().splitlines() if "=" in line)
        for listener in ("PUBLIC", "ADMIN"):
            for suffix, value in (("MAX_HEADER_BYTES", "1"), ("MAX_BODY_BYTES", "67108864"),
                                  ("REQUEST_TIMEOUT_SECONDS", "3600"), ("MAX_CONNECTIONS", "1")):
                self.assertEqual(runtime[f"RF_COMPOSE_FEDERATION_{listener}_{suffix}"], value)

    def test_invalid_admin_connection_limit_refuses_before_state_or_runtime_changes(self):
        for value in ("", "0", "4097", "invalid", "${UNRESOLVED}", "9" * 40):
            with self.subTest(value=value):
                with self.env_file.open("a") as output:
                    output.write(f"RAMFLUX_FEDERATION_ADMIN_MAX_CONNECTIONS={shlex.quote(value)}\n")
                result = self.run_script("up", success=False)
                self.assertIn("RAMFLUX_FEDERATION_ADMIN_MAX_CONNECTIONS", result.stderr)
                self.assertFalse(self.state.exists())
                self.assertEqual(self.commands(), [])

    def seed_pre_split_state(self):
        self.run_script("up")
        # Existing ownership, identity and volumes use the same pre-split schemas.
        old = SCRIPT.parent / "tests/fixtures/demo-pre-split-compose.yml"
        (self.state / "compose.yml").write_bytes(old.read_bytes())
        (self.state / "compose.voice.yml").write_text("# previous shipped voice overlay\nservices: {}\n")
        runtime = self.state / "runtime.env"
        runtime.write_text(runtime.read_text().replace("RAMFLUX_FEDERATION_PUBLIC_PORT=", "RAMFLUX_FEDERATION_ADMIN_PORT="))

    def test_up_refreshes_pre_split_frozen_compose_without_changing_identity_or_ownership(self):
        self.seed_pre_split_state()
        original_owner = json.loads((self.state / "owner.json").read_text())
        preserved = {name: (self.state / name).read_bytes() for name in
                     ("identity.env", "owner.token", "certs/ca.pem")}
        result = self.run_script("up")
        self.assertIn("demo configuration refreshed: compose.yml, compose.voice.yml", result.stdout)
        for name, value in preserved.items():
            self.assertEqual((self.state / name).read_bytes(), value)
        owner = json.loads((self.state / "owner.json").read_text())
        self.assertEqual(owner["settings"], original_owner["settings"])
        self.assertEqual(owner["token"], original_owner["token"])
        deploy = SCRIPT.parent.parent
        self.assertEqual((self.state / "compose.yml").read_bytes(), (deploy / "docker-compose.yml").read_bytes())
        self.assertEqual((self.state / "compose.voice.yml").read_bytes(), (deploy / "docker-compose.voice.yml").read_bytes())
        runtime = (self.state / "runtime.env").read_text()
        self.assertIn("RAMFLUX_FEDERATION_PUBLIC_PORT=0.0.0.0:59482", runtime)
        self.assertNotIn("RAMFLUX_FEDERATION_ADMIN_PORT=", runtime)
        self.assertFalse(any("down" in command or "rm" in command for command in self.commands()))

    def seed_service_state(self):
        self.run_script("up")
        volumes = self.root / "volume-data"
        for service in ("gateway", "router", "notify", "federation", "relay", "signaling", "retention"):
            directory = volumes / f"demo-test_{service}-redb"
            (directory / "stored.bin").write_bytes(service.encode() + b"\x00\xff-old-state")
        relay = volumes / "demo-test_relay-redb"
        (relay / "stored.bin").rename(relay / "relay.redb")
        (relay / "attachment-authority.seed").write_bytes(b"private-relay-authority-key" * 2)
        (relay / "attachment-objects").mkdir()
        (relay / "attachment-objects/object.bin").write_bytes(b"protected-object")
        (relay / "empty").mkdir()
        (relay / "relay.redb").chmod(0o640)
        return relay

    def select_new_version(self, version="demo-v2"):
        with self.env_file.open("a") as output:
            output.write(f"DEMO_VERSION={version}\n")

    def assert_call_authority(self):
        for service in ("gateway", "router"):
            config = tomllib.loads((self.state / "config" / f"{service}.toml").read_text())
            self.assertEqual(config["mesh"]["endpoints"]["notify-authority"],
                             "ramflux-notify:18085", f"{service} lost call authority")
        notify = tomllib.loads((self.state / "config/notify.toml").read_text())
        self.assertEqual(notify["send_authority"]["origins"], {
            "spiffe://demo.invalid/ramflux-router": "ramflux-router:17444",
            "spiffe://demo.invalid/ramflux-gateway/ramflux-gateway": "ramflux-gateway:7443",
        }, "call origins must match the provisioned node and service identities")
        self.assertEqual(notify["mesh"]["endpoints"]["router-async"], "ramflux-router:17444")
        runtime = (self.state / "runtime.env").read_text()
        self.assertIn("RAMFLUX_RELAY_VOICE_CONTROL_ENDPOINT=ramflux-relay:17450\n", runtime)
        self.assertIn("RAMFLUX_RELAY_VOICE_UDP_PORT=0.0.0.0:59449\n", runtime)

    def test_reset_relay_restores_bytes_and_composes_with_applied_voice(self):
        with self.env_file.open("a") as output:
            output.write("RAMFLUX_DEMO_VOICE_UDP_PORT=59449\n")
        relay = self.seed_service_state()
        self.assert_call_authority()
        expected = (relay / "relay.redb").read_bytes()
        other = {path: path.read_bytes() for path in (self.root / "volume-data").glob("*/stored.bin")
                 if path.parent != relay}
        key = (relay / "attachment-authority.seed").read_bytes()
        identity = (self.state / "identity.env").read_bytes()
        self.select_new_version()
        result = self.run_script("upgrade", "--reset-service", "relay", "--voice-udp-port", "59449")
        self.assert_call_authority()
        self.assertIn("service-state targets: demo-test_relay-redb:/relay.redb, demo-test_relay-redb:/trust-snapshot.json; action: reset", result.stdout)
        self.assertIn("all seven demo services are healthy", result.stdout)
        self.assertFalse((relay / "relay.redb").exists(), "reset must remove only the relay database/cache")
        self.assertEqual((relay / "attachment-authority.seed").read_bytes(), key)
        self.assertEqual((relay / "attachment-objects/object.bin").read_bytes(), b"protected-object")
        owner = json.loads((self.state / "owner.json").read_text())
        backup = self.state / "version-snapshots" / owner["state_reset"]["backup_snapshot"]
        self.assertTrue((backup / "service-state/relay.tar").is_file())
        with tarfile.open(backup / "service-state/relay.tar") as archive:
            self.assertEqual(archive.getnames(), ["relay.redb"],
                             "backup must exclude the mixed volume's signing key and objects")
        (relay / "trust-snapshot.json").write_bytes(b"new-format")
        self.run_script("up")
        self.assertEqual(json.loads((self.state / "owner.json").read_text())["state_reset"],
                         owner["state_reset"], "repeated up must keep reset rollback authority")
        self.run_script("rollback")
        self.assert_call_authority()
        self.assertEqual((relay / "relay.redb").read_bytes(), expected)
        self.assertEqual((relay / "relay.redb").stat().st_mode & 0o777, 0o640)
        self.assertTrue((relay / "empty").is_dir())
        self.assertFalse((relay / "trust-snapshot.json").exists())
        self.assertEqual((self.state / "identity.env").read_bytes(), identity)
        for path, content in other.items():
            self.assertEqual(path.read_bytes(), content, f"reset touched protected state: {path}")
        removals = [args for args in self.commands() if args[:2] == ["volume", "rm"]]
        self.assertEqual(removals, [], "mixed relay volume must never be removed")
        self.assertEqual((relay / "attachment-authority.seed").read_bytes(), key)
        owner = json.loads((self.state / "owner.json").read_text())
        self.assertTrue((self.state / "version-snapshots" / owner["current_snapshot"]).is_dir())

    def test_reset_refuses_nonrelay_repeated_and_nonupgrade_selections_before_tools(self):
        for target in ("router", "node-privacy", "gateway", "notify", "federation", "signaling",
                       "retention", "relay-redb", "attachment-authority.seed", "attachment-objects", "*", "../relay", "relay,router"):
            self.run_script("upgrade", "--reset-service", target, success=False)
        for command in ("up", "rollback", "recover", "down", "status", "logs"):
            self.run_script(command, "--reset-service", "relay", success=False)
        self.run_script("upgrade", "--reset-service", "relay", "--reset-service", "relay", success=False)
        self.assertFalse(self.state.exists(), "invalid reset must not create managed state")
        self.assertEqual(self.commands(), [], "invalid reset must not call the runtime")

    def test_reset_refuses_symlinked_database_without_touching_signing_key(self):
        relay = self.seed_service_state()
        key = (relay / "attachment-authority.seed").read_bytes()
        (relay / "relay.redb").unlink()
        (relay / "relay.redb").symlink_to("attachment-authority.seed")
        self.select_new_version()
        result = self.run_script("upgrade", "--reset-service", "relay", success=False)
        self.assertIn("refusing protected or non-regular relay state target", result.stderr)
        self.assertTrue((relay / "relay.redb").is_symlink())
        self.assertEqual((relay / "attachment-authority.seed").read_bytes(), key)
        self.assertFalse(any(args[:2] == ["volume", "rm"] for args in self.commands()))

    def test_reset_backup_failure_keeps_volume_and_can_recover(self):
        relay = self.seed_service_state()
        expected = (relay / "relay.redb").read_bytes()
        self.select_new_version()
        self.control.write_text('{"backup_exit": 9}')
        self.run_script("upgrade", "--reset-service", "relay", success=False)
        self.assertEqual((relay / "relay.redb").read_bytes(), expected)
        self.assertFalse(any(args[:2] == ["volume", "rm"] for args in self.commands()))
        self.assertTrue((self.state / "transaction.pending").is_file())
        self.control.write_text("{}")
        self.run_script("recover")
        self.assertEqual((relay / "relay.redb").read_bytes(), expected)
        self.assertFalse((self.state / "transaction.pending").exists())

    def test_reset_failed_start_recovery_restores_absent_files_and_retries_restore(self):
        relay = self.seed_service_state()
        expected = (relay / "relay.redb").read_bytes()
        self.select_new_version()
        self.control.write_text('{"fail_up_versions": ["demo-v2"]}')
        self.run_script("upgrade", "--reset-service", "relay", success=False)
        self.assertTrue(relay.exists(), "reset must preserve the mixed-state volume")
        self.assertFalse((relay / "relay.redb").exists(), "failed start leaves only reset files absent")
        self.control.write_text('{"restore_exit": 9}')
        self.run_script("recover", success=False)
        self.assertTrue((self.state / "transaction.pending").exists())
        self.control.write_text("{}")
        self.run_script("rollback")
        self.assertEqual((relay / "relay.redb").read_bytes(), expected)
        self.assertFalse((self.state / "transaction.pending").exists())

    def test_reset_failed_rollback_recovery_restores_newer_state(self):
        relay = self.seed_service_state()
        self.select_new_version()
        self.run_script("upgrade", "--reset-service", "relay")
        (relay / "relay.redb").write_bytes(b"newer-state\x00\xff")
        self.control.write_text('{"public_unhealthy_versions": ["demo-test"]}')
        self.run_script("rollback", success=False)
        self.assertTrue((relay / "relay.redb").exists(), "rollback must have restored the old state")
        self.assertNotEqual((relay / "relay.redb").read_bytes(), b"newer-state\x00\xff")
        self.control.write_text("{}")
        self.run_script("recover")
        self.assertEqual((relay / "relay.redb").read_bytes(), b"newer-state\x00\xff")
        self.assertEqual((relay / "attachment-objects/object.bin").read_bytes(), b"protected-object")
        self.assertEqual(json.loads((self.state / "owner.json").read_text())["settings"]["DEMO_VERSION"],
                         "demo-v2")
        self.run_script("rollback")
        self.assertTrue((relay / "relay.redb").exists(), "recovered upgrade must remain rollbackable")

    def test_reset_corrupt_backup_refuses_rollback_before_writes_or_stop(self):
        self.seed_service_state()
        self.select_new_version()
        self.run_script("upgrade", "--reset-service", "relay")
        owner = json.loads((self.state / "owner.json").read_text())
        archive = self.state / "version-snapshots" / owner["state_reset"]["backup_snapshot"] / "service-state/relay.tar"
        archive.chmod(0o600)
        archive.write_bytes(b"damaged")
        managed = self.managed_state()
        before = len(self.compose_commands())
        result = self.run_script("rollback", success=False)
        self.assertIn("checksum mismatch", result.stderr)
        self.assertEqual(self.managed_state(), managed)
        self.assertFalse((self.state / "transaction.pending").exists())
        self.assertEqual(len(self.compose_commands()), before)

    def test_plain_upgrade_never_resets_even_with_inherited_reset_variable(self):
        relay = self.seed_service_state()
        expected = (relay / "relay.redb").read_bytes()
        self.environment["DEMO_RESET_SERVICE"] = "relay"
        with self.env_file.open("a") as output:
            output.write("DEMO_RESET_SERVICE=relay\n")
        self.select_new_version()
        self.run_script("upgrade")
        self.assertEqual((relay / "relay.redb").read_bytes(), expected)
        self.assertFalse(any("down" in args for args in self.compose_commands()))
        self.assertFalse(any(args[:2] == ["volume", "rm"] for args in self.commands()))

    def test_explicit_upgrade_and_rollback_preserve_identity_and_frozen_settings(self):
        self.run_script("up")
        identity = {name: (self.state / name).read_bytes() for name in (
            "identity.env", "owner.token", "certs/ca.pem",
        )}
        original_owner = json.loads((self.state / "owner.json").read_text())
        with self.env_file.open("a") as output:
            output.write("DEMO_VERSION=demo-v2\n")

        refused = self.run_script("up", success=False)
        self.assertIn("use upgrade for DEMO_VERSION only", refused.stderr)
        self.assertEqual(json.loads((self.state / "owner.json").read_text()), original_owner)

        upgraded = self.run_script("upgrade")
        self.assertIn("rollback command:", upgraded.stdout)
        self.assertIn(f"{SCRIPT} rollback {self.env_file}", upgraded.stdout)
        owner = json.loads((self.state / "owner.json").read_text())
        self.assertEqual(owner["settings"]["DEMO_VERSION"], "demo-v2")
        self.assertEqual(owner["version_history"], ["demo-test", "demo-v2"])
        self.assertIn("RAMFLUX_VERSION=demo-v2", (self.state / "runtime.env").read_text())
        for name, value in identity.items():
            self.assertEqual((self.state / name).read_bytes(), value)

        with self.env_file.open("a") as output:
            output.write("DEMO_HOST=changed.example.org\n")
        refused = self.run_script("upgrade", success=False)
        self.assertIn("changed beyond DEMO_VERSION", refused.stderr)
        self.env_file.write_text(self.env_file.read_text().replace(
            "DEMO_HOST=changed.example.org\n", ""))

        rolled_back = self.run_script("rollback")
        self.assertIn("rolled back demo images to version demo-test", rolled_back.stdout)
        owner = json.loads((self.state / "owner.json").read_text())
        self.assertEqual(owner["settings"]["DEMO_VERSION"], "demo-test")
        self.assertEqual(owner["version_history"], ["demo-test"])
        self.assertIn("RAMFLUX_VERSION=demo-test", (self.state / "runtime.env").read_text())
        self.assertEqual(self.compose_commands()[-1][-3:], ["up", "-d", "--no-build"])
        for name, value in identity.items():
            self.assertEqual((self.state / name).read_bytes(), value)
        self.assertIn("use upgrade for DEMO_VERSION only",
                      self.run_script("status", success=False).stderr)
        self.env_file.write_text(self.env_file.read_text().replace(
            "DEMO_VERSION=demo-v2\n", "DEMO_VERSION=demo-test\n"))
        self.run_script("status")

    def test_successful_up_creates_an_immutable_complete_snapshot(self):
        self.run_script("up")
        owner = json.loads((self.state / "owner.json").read_text())
        self.assertEqual(owner["version_history"], ["demo-test"])
        self.assertEqual(owner["snapshot_history"], [owner["current_snapshot"]])
        snapshot = self.current_snapshot()
        manifest = json.loads((snapshot / "manifest.json").read_text())
        self.assertTrue({
            "compose.yml", "runtime.env", "owner.json", "demo-override.json",
            "deploy-tree.version", "identity.env", "owner.token", ".env",
            *(f"config/{service}.toml" for service in (
                "gateway", "router", "notify", "federation", "relay", "signaling", "retention"
            )),
        }.issubset(manifest["files"]))
        for name in manifest["files"]:
            self.assertEqual((snapshot / name).read_bytes(), (self.state / name).read_bytes())
            self.assertEqual((snapshot / name).stat().st_mode & 0o222, 0)

    def test_rollback_restores_configs_and_target_overlay_selection(self):
        self.run_script("up")
        original_snapshot = self.current_snapshot()
        original_snapshot.chmod(0o700)
        snapshot_config = original_snapshot / "config/gateway.toml"
        snapshot_config.chmod(0o600)
        expected_config = snapshot_config.read_bytes() + b"# version-one-template\n"
        snapshot_config.write_bytes(expected_config)
        snapshot_config.chmod(0o400)
        original_snapshot.chmod(0o500)
        (self.state / "config/gateway.toml").write_bytes(expected_config)

        with self.env_file.open("a") as output:
            output.write("DEMO_VERSION=demo-v2\n")
        self.run_script("upgrade")
        self.assertNotEqual((self.state / "config/gateway.toml").read_bytes(), expected_config)
        self.run_script("up", "--voice-udp-port", "59449")
        self.assertTrue((self.state / "compose.voice.yml").is_file())

        self.run_script("rollback")
        self.assertEqual((self.state / "config/gateway.toml").read_bytes(), expected_config)
        self.assertFalse((self.state / "compose.voice.yml").exists())
        self.assertNotIn(str(self.state / "compose.voice.yml"), self.compose_commands()[-1])

    def test_rollback_restores_pre_split_snapshot_bytes_and_public_probe(self):
        self.run_script("up")
        snapshot = self.current_snapshot()
        snapshot.chmod(0o700)
        old_compose = (SCRIPT.parent / "tests/fixtures/demo-pre-split-compose.yml").read_bytes()
        old_runtime = (self.state / "runtime.env").read_bytes().replace(
            b"RAMFLUX_FEDERATION_PUBLIC_PORT=", b"RAMFLUX_FEDERATION_ADMIN_PORT=")
        replacements = {
            "compose.yml": old_compose,
            "runtime.env": old_runtime,
            "deploy-tree.version": b"pre-split-tree\n",
        }
        for name, content in replacements.items():
            path = snapshot / name
            path.chmod(0o600)
            path.write_bytes(content)
            path.chmod(0o400)
            (self.state / name).write_bytes(content)
        snapshot.chmod(0o500)
        expected = {name: (snapshot / name).read_bytes()
                    for name in json.loads((snapshot / "manifest.json").read_text())["files"]}

        with self.env_file.open("a") as output:
            output.write("DEMO_VERSION=demo-v2\n")
        self.run_script("upgrade")
        self.assertNotEqual((self.state / "compose.yml").read_bytes(), old_compose)
        self.run_script("rollback")
        for name, content in expected.items():
            self.assertEqual((self.state / name).read_bytes(), content, name)
        probes = [json.loads(line) for line in (self.root / "public-probes.jsonl").read_text().splitlines()]
        self.assertEqual(probes[-1]["origin"], "http://demo.example.org:59482")
        self.assertEqual(probes[-1]["version"], "demo-test")
        self.assertEqual(probes[-1]["compose"].encode(), old_compose)

    def test_upgrade_refuses_missing_recorded_overlays_before_writes(self):
        with self.env_file.open("a") as output:
            output.write("DEMO_ADMIN_LOOPBACK_PORT=59487\n")
        self.run_script("up", "--voice-udp-port", "59449")
        before = self.managed_state()
        with self.env_file.open("a") as output:
            output.write("DEMO_VERSION=demo-v2\n")

        missing_voice = self.run_script("upgrade", success=False)
        self.assertIn("RAMFLUX_DEMO_VOICE_UDP_PORT", missing_voice.stderr)
        self.assertNotIn("59449", missing_voice.stderr)
        self.assertEqual(self.managed_state(), before)
        self.assertFalse((self.state / "transaction.pending").exists())

        with self.env_file.open("a") as output:
            output.write("RAMFLUX_DEMO_VOICE_UDP_PORT=59449\n")
        self.env_file.write_text(self.env_file.read_text().replace(
            "DEMO_ADMIN_LOOPBACK_PORT=59487\n", ""))
        missing_admin = self.run_script("upgrade", success=False)
        self.assertIn("DEMO_ADMIN_LOOPBACK_PORT", missing_admin.stderr)
        self.assertNotIn("59487", missing_admin.stderr)
        self.assertEqual(self.managed_state(), before)
        self.assertFalse((self.state / "transaction.pending").exists())

    def test_pending_transaction_refuses_maintenance_until_explicit_recovery(self):
        self.run_script("up")
        initial = self.managed_state()
        with self.env_file.open("a") as output:
            output.write("DEMO_VERSION=demo-v2\n")
        self.control.write_text(json.dumps({"fail_up_versions": ["demo-v2"]}))
        self.run_script("upgrade", success=False)
        marker = self.state / "transaction.pending"
        pending = marker.read_bytes()
        identifier = json.loads(pending)["target_snapshot"]
        failed_state = self.managed_state()
        probes = self.root / "public-probes.jsonl"
        old_probes = probes.read_bytes()
        # No file, engine or public-probe mutation is permitted on any refused command.
        for command, flags in (("status", ()), ("status", ("--remote",)),
                               ("down", ()), ("down", ("--purge",)), ("logs", ()),
                               ("up", ()), ("upgrade", ())):
            with self.subTest(command=command, flags=flags):
                self.journal.write_text("")
                refused = self.run_script(command, *flags, success=False)
                self.assertEqual(refused.returncode, 3)
                self.assertEqual(refused.stdout, "")
                self.assertEqual(refused.stderr, f"pending upgrade transaction {identifier}: "
                                 "run `demo-node.sh recover` (or `rollback`)\n")
                self.assertEqual(marker.read_bytes(), pending)
                self.assertEqual(self.managed_state(), failed_state)
                self.assertEqual(probes.read_bytes(), old_probes)
                self.assertEqual(self.commands(), [])
                self.assertFalse(Path(str(self.state) + ".lock").exists())

        self.control.write_text("{}")
        recovered = self.run_script("recover")
        self.assertIn("recovered demo version demo-test", recovered.stdout)
        self.assertFalse(marker.exists())
        self.assertEqual(self.managed_state(), initial)
        self.assertEqual(self.compose_commands()[-1][-3:], ["up", "-d", "--no-build"])
        self.assertEqual(len(probes.read_text().splitlines()), len(old_probes.splitlines()) + 1)
        self.assertEqual(json.loads(probes.read_text().splitlines()[-1])["version"], "demo-test")

    def test_recovery_retains_marker_until_public_probes_succeed(self):
        self.run_script("up")
        initial = self.managed_state()
        with self.env_file.open("a") as output:
            output.write("DEMO_VERSION=demo-v2\n")
        self.control.write_text(json.dumps({"public_unhealthy_versions": ["demo-v2"]}))
        failed = self.run_script("upgrade", success=False)
        self.assertIn("published discovery endpoint unhealthy", failed.stderr)
        marker = self.state / "transaction.pending"
        pending = marker.read_bytes()
        self.control.write_text(json.dumps({"public_unhealthy_versions": ["demo-test"]}))
        failed_recovery = self.run_script("recover", success=False)
        self.assertIn("published discovery endpoint unhealthy", failed_recovery.stderr)
        self.assertEqual(marker.read_bytes(), pending)
        self.assertEqual(self.managed_state(), initial)
        self.assertEqual(self.compose_commands()[-1][-3:], ["up", "-d", "--no-build"])
        # With a marker, rollback retries last-good recovery, rather than another version step.
        self.control.write_text("{}")
        self.run_script("rollback")
        self.assertFalse(marker.exists())
        self.assertEqual(self.managed_state(), initial)
        self.assertEqual(self.compose_commands()[-1][-3:], ["up", "-d", "--no-build"])

    def test_signed_capability_mismatch_keeps_the_pending_marker(self):
        self.run_script("up")
        initial = self.managed_state()
        key = (self.state / "certs/node-identity/node-signing.key").read_bytes()
        metadata = (self.state / "secrets/demo-identity.json").read_bytes()
        with self.env_file.open("a") as output:
            output.write("DEMO_VERSION=demo-v2\n")
            output.write(
                "DEMO_GATEWAY_CLIENT_CAPABILITIES=gateway.session_push.v1\n"
            )
        # A valid signature over the wrong capabilities must not commit, and
        # recovery must judge the restored snapshot rather than this env file.
        self.control.write_text(json.dumps({"public_client_capabilities": ["key_package"]}))
        failed = self.run_script("upgrade", success=False)
        self.assertIn(
            "discovery capabilities do not match the applied deployment",
            failed.stderr,
        )
        marker = self.state / "transaction.pending"
        pending = marker.read_bytes()
        self.assertEqual((self.state / "certs/node-identity/node-signing.key").read_bytes(), key)
        self.assertEqual((self.state / "secrets/demo-identity.json").read_bytes(), metadata)
        # The signed version is the operator's new value. The restored snapshot
        # is still demo-test, so a version error means that snapshot was compared.
        self.control.write_text(json.dumps({"public_version": "demo-v2"}))
        failed_recovery = self.run_script("recover", success=False)
        self.assertIn(
            "discovery version does not match the applied deployment",
            failed_recovery.stderr,
        )
        self.assertEqual(marker.read_bytes(), pending)
        self.assertEqual(self.managed_state(), initial)
        self.assertEqual((self.state / "certs/node-identity/node-signing.key").read_bytes(), key)
        runtime = dict(
            line.split("=", 1)
            for line in (self.state / "runtime.env").read_text().splitlines()
            if "=" in line
        )
        self.assertEqual(runtime["RAMFLUX_VERSION"], "demo-test")
        env_text = self.env_file.read_text()
        self.assertIn("DEMO_VERSION=demo-v2\n", env_text)
        self.assertIn("DEMO_GATEWAY_CLIENT_CAPABILITIES=gateway.session_push.v1\n", env_text)
        self.control.write_text("{}")
        recovered = self.run_script("recover")
        self.assertIn("recovered demo version demo-test", recovered.stdout)
        self.assertFalse(marker.exists())
        self.assertEqual(self.managed_state(), initial)

    def runtime_values(self):
        return dict(
            line.split("=", 1)
            for line in (self.state / "runtime.env").read_text().splitlines()
            if "=" in line
        )

    def test_product_version_stays_with_its_image_across_recovery(self):
        self.run_script("up")
        original = self.runtime_values()
        signed = (
            f"{original['RAMFLUX_EXPECTED_PRODUCT_VERSION']} "
            f"({original['RAMFLUX_EXPECTED_PRODUCT_SHA']})"
        )
        self.assertEqual(original["RAMFLUX_VERSION"], "demo-test")
        self.assertEqual(original["RAMFLUX_EXPECTED_PRODUCT_VERSION"], "0.2.0")
        self.assertRegex(original["RAMFLUX_EXPECTED_PRODUCT_SHA"], r"^(?:[0-9a-f]{12}|unknown)$")
        self.assertNotEqual(signed, original["RAMFLUX_VERSION"])
        initial = self.managed_state()
        new_sha = "0123456789ab"
        if original["RAMFLUX_EXPECTED_PRODUCT_SHA"] == new_sha:
            new_sha = "abcdef012345"
        with self.env_file.open("a") as output:
            output.write("DEMO_VERSION=demo-v2\n")
        self.environment["RAMFLUX_GIT_SHA"] = new_sha
        self.control.write_text(json.dumps({"public_version": "0.2.0 (ffffffffffff)"}))
        failed = self.run_script("upgrade", success=False)
        self.assertIn("discovery version does not match the applied deployment", failed.stderr)
        self.assertTrue((self.state / "transaction.pending").is_file())
        # The selected image's build must not satisfy the restored snapshot.
        self.control.write_text(json.dumps({"public_version": f"0.2.0 ({new_sha})"}))
        failed_recovery = self.run_script("recover", success=False)
        self.assertIn(
            "discovery version does not match the applied deployment",
            failed_recovery.stderr,
        )
        restored = self.runtime_values()
        self.assertEqual(restored["RAMFLUX_VERSION"], "demo-test")
        self.assertEqual(
            restored["RAMFLUX_EXPECTED_PRODUCT_SHA"],
            original["RAMFLUX_EXPECTED_PRODUCT_SHA"],
        )
        self.assertEqual(self.managed_state(), initial)
        self.assertIn("DEMO_VERSION=demo-v2\n", self.env_file.read_text())
        self.control.write_text("{}")
        recovered = self.run_script("recover")
        self.assertIn("recovered demo version demo-test", recovered.stdout)
        self.assertFalse((self.state / "transaction.pending").exists())
        self.assertEqual(
            self.runtime_values()["RAMFLUX_EXPECTED_PRODUCT_SHA"],
            original["RAMFLUX_EXPECTED_PRODUCT_SHA"],
        )
        self.assertEqual(self.managed_state(), initial)

    def test_upgrade_records_the_selected_build_and_rollback_restores_it(self):
        self.run_script("up")
        original_sha = self.runtime_values()["RAMFLUX_EXPECTED_PRODUCT_SHA"]
        new_sha = "abcdef012345" if original_sha != "abcdef012345" else "0123456789ab"
        with self.env_file.open("a") as output:
            output.write("DEMO_VERSION=demo-v2\n")
        self.environment["RAMFLUX_GIT_SHA"] = "bbbbbbbbbbbb"
        self.control.write_text(json.dumps({
            "image_product_by_tag": {
                "demo-v2": {"version": "0.2.0", "revision": new_sha},
            },
        }))
        upgraded = self.run_script("upgrade")
        self.assertIn("rollback command:", upgraded.stdout)
        upgraded_runtime = self.runtime_values()
        self.assertEqual(upgraded_runtime["RAMFLUX_VERSION"], "demo-v2")
        self.assertEqual(upgraded_runtime["RAMFLUX_EXPECTED_PRODUCT_VERSION"], "0.2.0")
        self.assertEqual(upgraded_runtime["RAMFLUX_EXPECTED_PRODUCT_SHA"], new_sha)
        self.assertNotEqual(upgraded_runtime["RAMFLUX_EXPECTED_PRODUCT_SHA"], "bbbbbbbbbbbb")
        snapshot_runtime = (self.current_snapshot() / "runtime.env").read_text()
        self.assertIn(f"RAMFLUX_EXPECTED_PRODUCT_SHA={new_sha}\n", snapshot_runtime)
        self.assertIn("RAMFLUX_VERSION=demo-v2\n", snapshot_runtime)
        rolled = self.run_script("rollback")
        self.assertIn("rolled back demo images to version demo-test", rolled.stdout)
        restored = self.runtime_values()
        self.assertEqual(restored["RAMFLUX_VERSION"], "demo-test")
        self.assertEqual(restored["RAMFLUX_EXPECTED_PRODUCT_SHA"], original_sha)
        self.assertNotIn(f"RAMFLUX_EXPECTED_PRODUCT_SHA={new_sha}\n", (self.state / "runtime.env").read_text())

    def test_missing_snapshot_recovery_refuses_manual_path_without_locking_commands(self):
        self.run_script("up")
        previous_snapshot = self.current_snapshot()
        with self.env_file.open("a") as output:
            output.write("DEMO_VERSION=demo-v2\n")
        old_image = "ghcr.io/ramfluxhq/ramflux-gateway:demo-test"
        self.control.write_text(json.dumps({
            "fail_up_versions": ["demo-v2"], "missing_images": [old_image],
        }))
        failed = self.run_script("upgrade", success=False)
        self.assertTrue((self.state / "transaction.pending").is_file())
        self.assertFalse(Path(str(self.state) + ".lock").exists())

        (previous_snapshot / "manifest.json").unlink()
        refused = self.run_script("recover", success=False)
        self.assertIn("manual recovery required: restore the complete demo data directory", refused.stderr)
        self.assertTrue((self.state / "transaction.pending").is_file())
        self.assertFalse(Path(str(self.state) + ".lock").exists())
        refused_down = self.run_script("down", success=False)
        self.assertIn("run `demo-node.sh recover`", refused_down.stderr)
        self.assertFalse(Path(str(self.state) + ".lock").exists())

    def test_recover_restores_config_after_interrupted_rewrite(self):
        self.run_script("up")
        config = self.state / "config/gateway.toml"
        expected = config.read_bytes()
        with self.env_file.open("a") as output:
            output.write("DEMO_VERSION=demo-v2\n")
        helper_environment = dict(self.environment, DEMO_PROJECT="demo-test",
                                  DEMO_HOST="demo.example.org", DEMO_NODE_ID="demo.invalid",
                                  DEMO_GATEWAY_PORT="59443", DEMO_RELAY_PORT="59447",
                                  DEMO_HTTP_PORT="59482", DEMO_TURN_PORT="59478",
                                  DEMO_MESH_PORT="59453", DEMO_BIND_ADDR="0.0.0.0",
                                  DEMO_VERSION="demo-v2")
        helper = SCRIPT.parent / "demo-node-config.py"
        prepared = subprocess.run([
            sys.executable, str(helper), str(SCRIPT.parents[2]), str(self.state),
            "prepare", "upgrade",
        ], env=helper_environment, text=True, capture_output=True, check=False)
        self.assertEqual(prepared.returncode, 0, prepared.stdout + prepared.stderr)
        self.assertTrue((self.state / "transaction.pending").is_file())

        config.write_bytes(b"node_id = \"")
        recovered = self.run_script("recover")
        self.assertIn("recovered demo version demo-test", recovered.stdout)
        self.assertEqual(config.read_bytes(), expected)
        self.assertFalse((self.state / "transaction.pending").exists())

    def test_prebuilt_upgrade_requires_all_seven_versioned_images(self):
        self.run_script("up")
        owner = (self.state / "owner.json").read_bytes()
        with self.env_file.open("a") as output:
            output.write("DEMO_VERSION=demo-v2\nDEMO_PREBUILT_IMAGES=1\n")
        missing = "ghcr.io/ramfluxhq/ramflux-retention:demo-v2"
        self.control.write_text(json.dumps({"missing_images": [missing]}))
        self.journal.write_text("")
        result = self.run_script("upgrade", success=False)
        self.assertIn(missing, result.stderr)
        self.assertEqual((self.state / "owner.json").read_bytes(), owner)
        self.assertFalse(any("up" in args for args in self.compose_commands()))

        self.assertFalse((self.state / "transaction.pending").exists())
        self.control.write_text("{}")
        self.journal.write_text("")
        result = self.run_script("upgrade")
        self.assertIn("rollback command:", result.stdout)
        inspect_images = [args[2] for args in self.commands() if args[:2] == ["image", "inspect"]]
        self.assertEqual(len(inspect_images), 14)
        self.assertEqual(self.compose_commands()[-1][-3:], ["up", "-d", "--no-build"])

    def test_prebuilt_images_require_distinct_ids_and_matching_binaries_before_writes(self):
        services = ("gateway", "router", "notify", "federation", "relay", "signaling", "retention")
        with self.env_file.open("a") as output:
            output.write("DEMO_PREBUILT_IMAGES=1\n")
        self.control.write_text(json.dumps({"image_ids": {service: "sha256:one" for service in services}}))
        refused = self.run_script("up", success=False)
        self.assertIn("demo images share an image ID", refused.stderr)
        for service in services:
            self.assertIn(service, refused.stderr)
        self.assertEqual(list(self.state.iterdir()), [])
        self.assertEqual(self.compose_commands(), [])

        self.control.write_text("{}")
        self.run_script("up")
        initial = self.managed_state()
        with self.env_file.open("a") as output:
            output.write("DEMO_VERSION=demo-v2\n")
        self.control.write_text(json.dumps({"image_bins": {"router": "ramflux-gateway"}}))
        self.journal.write_text("")
        refused = self.run_script("upgrade", success=False)
        self.assertIn("invalid demo image identity or RAMFLUX_BIN: router", refused.stderr)
        self.assertEqual(self.managed_state(), initial)
        self.assertFalse((self.state / "transaction.pending").exists())
        self.assertEqual(self.compose_commands(), [])
        self.control.write_text("{}")
        self.run_script("upgrade")
        self.assertEqual(self.compose_commands()[-1][-3:], ["up", "-d", "--no-build"])

    def test_prebuilt_image_from_another_checkout_uses_its_own_labels(self):
        self.environment["RAMFLUX_GIT_SHA"] = "bbbbbbbbbbbb"
        self.control.write_text(json.dumps({
            "image_product": {"version": "0.1.9", "revision": "aaaaaaaaaaaa"},
        }))
        self.enable_prebuilt_images()
        self.run_script("up")
        runtime = self.runtime_values()
        self.assertEqual(runtime["RAMFLUX_VERSION"], "demo-test")
        self.assertEqual(runtime["RAMFLUX_EXPECTED_PRODUCT_VERSION"], "0.1.9")
        self.assertEqual(runtime["RAMFLUX_EXPECTED_PRODUCT_SHA"], "aaaaaaaaaaaa")
        snapshot = (self.current_snapshot() / "runtime.env").read_text()
        self.assertIn("RAMFLUX_EXPECTED_PRODUCT_VERSION=0.1.9\n", snapshot)
        self.assertIn("RAMFLUX_EXPECTED_PRODUCT_SHA=aaaaaaaaaaaa\n", snapshot)
        self.assertNotIn("bbbbbbbbbbbb", snapshot)

    def test_prebuilt_image_refuses_a_different_published_build(self):
        self.environment["RAMFLUX_GIT_SHA"] = "bbbbbbbbbbbb"
        self.control.write_text(json.dumps({
            "image_product": {"version": "0.2.0", "revision": "aaaaaaaaaaaa"},
            "public_version": "0.2.0 (bbbbbbbbbbbb)",
        }))
        self.enable_prebuilt_images()
        failed = self.run_script("up", success=False)
        self.assertIn("discovery version does not match the applied deployment", failed.stderr)
        runtime = self.runtime_values()
        self.assertEqual(runtime["RAMFLUX_EXPECTED_PRODUCT_SHA"], "aaaaaaaaaaaa")
        self.assertNotIn("bbbbbbbbbbbb", (self.state / "runtime.env").read_text())
        self.assertTrue((self.state / "transaction.pending").is_file())

    def test_prebuilt_image_without_product_labels_is_refused(self):
        self.environment["RAMFLUX_GIT_SHA"] = "bbbbbbbbbbbb"
        self.control.write_text(json.dumps({"omit_image_product": True}))
        self.enable_prebuilt_images()
        failed = self.run_script("up", success=False)
        self.assertIn("DEMO_IMAGE_PRODUCT_UNLABELED", failed.stderr)
        self.assertNotIn("bbbbbbbbbbbb", failed.stdout + failed.stderr)
        self.assertEqual(self.compose_commands(), [])
        self.assertEqual(list(self.state.iterdir()), [])
        self.assertFalse((self.state / "transaction.pending").exists())

    def test_rollback_and_recover_verify_target_image_identity_before_restoring(self):
        self.run_script("up")
        with self.env_file.open("a") as output:
            output.write("DEMO_VERSION=demo-v2\nDEMO_PREBUILT_IMAGES=1\n")
        self.run_script("upgrade")
        initial = self.managed_state()
        self.control.write_text(json.dumps({"image_bins": {"retention": "ramflux-router"}}))
        self.journal.write_text("")
        self.run_script("rollback", success=False)
        self.assertEqual(self.managed_state(), initial)
        self.assertFalse((self.state / "transaction.pending").exists())
        self.assertEqual(self.compose_commands(), [])
        with self.env_file.open("a") as output:
            output.write("DEMO_VERSION=demo-v3\n")
        self.control.write_text(json.dumps({"fail_up_versions": ["demo-v3"]}))
        self.run_script("upgrade", success=False)
        failed_state = self.managed_state()
        pending = (self.state / "transaction.pending").read_bytes()
        self.control.write_text(json.dumps({"image_bins": {"retention": "ramflux-router"}}))
        self.journal.write_text("")
        self.run_script("recover", success=False)
        self.assertEqual(self.managed_state(), failed_state)
        self.assertEqual((self.state / "transaction.pending").read_bytes(), pending)
        self.assertEqual(self.compose_commands(), [])
        self.control.write_text("{}")
        self.run_script("recover")
        self.assertEqual(self.managed_state(), initial)
        self.assertFalse((self.state / "transaction.pending").exists())

    def test_admin_opt_in_uses_saved_overlay_and_refuses_conflicting_ports(self):
        with self.env_file.open("a") as output:
            output.write("DEMO_ADMIN_LOOPBACK_PORT=59487\n")
        self.run_script("up")
        calls = [json.loads(line) for line in (self.root / "cli.jsonl").read_text().splitlines()]
        up = next(call for call in calls if "up" in call["args"])
        self.assertIn(str(self.state / "compose.admin.yml"), up["args"])
        self.assertIn("RAMFLUX_FEDERATION_ADMIN_LOOPBACK_PORT=59487", (self.state / "runtime.env").read_text())
        self.assertNotIn("RAMFLUX_ROUTER_ADMIN_PORT=", (self.state / "runtime.env").read_text())
        with self.env_file.open("a") as output:
            output.write("DEMO_ADMIN_LOOPBACK_PORT=59482\n")
        self.assertIn("admin loopback port conflicts", self.run_script("up", success=False).stderr)

    # Mutation: omit rollback/recover from the read-only router port preflight.
    def router_admin_maintenance_refuses_occupied_snapshot_port(self, command):
        with socket.socket() as occupied:
            occupied.bind(("127.0.0.1", 0))
            port = occupied.getsockname()[1]
        with self.env_file.open("a") as output:
            output.write(f"RAMFLUX_ROUTER_ADMIN_ENABLED=1\nRAMFLUX_ROUTER_ADMIN_PORT={port}\n")
        self.run_script("up")
        with self.env_file.open("a") as output:
            output.write("DEMO_VERSION=router-v2\n")
        if command == "recover":
            self.control.write_text(json.dumps({"public_unhealthy_versions": ["router-v2"]}))
            self.run_script("upgrade", success=False)
            self.control.write_text("{}")
            # Recovery must use the target snapshot's owner even if this file was lost.
            (self.state / "owner.token").unlink()
        else:
            self.run_script("upgrade")
        before = self.managed_state()
        marker = self.state / "transaction.pending"
        pending = marker.read_bytes() if marker.exists() else None
        calls = len(self.compose_commands())
        with socket.socket() as occupied:
            occupied.bind(("127.0.0.1", port))
            occupied.listen()
            refused = self.run_script(command, success=False)
        self.assertIn(f"router admin loopback port {port} is already in use", refused.stderr)
        self.assertEqual(self.managed_state(), before)
        self.assertEqual(marker.read_bytes() if marker.exists() else None, pending)
        self.assertFalse(any("up" in args for args in self.compose_commands()[calls:]))

    def test_router_admin_rollback_checks_snapshot_port_before_restoring(self):
        self.router_admin_maintenance_refuses_occupied_snapshot_port("rollback")

    def test_router_admin_recover_checks_snapshot_port_before_restoring(self):
        self.router_admin_maintenance_refuses_occupied_snapshot_port("recover")

    def test_router_admin_canonical_port_only_and_obsolete_alias_refused(self):
        with socket.socket() as selected:
            selected.bind(("127.0.0.1", 0))
            canonical = selected.getsockname()[1]
        with self.env_file.open("a") as output:
            output.write(f"RAMFLUX_ROUTER_ADMIN_ENABLED=1\nRAMFLUX_ROUTER_ADMIN_PORT={canonical}\n")
        self.run_script("up")
        runtime = (self.state / "runtime.env").read_text()
        self.assertIn(f"RAMFLUX_ROUTER_ADMIN_PORT={canonical}", runtime)
        self.assertNotIn("LOOPBACK_PORT=", runtime.replace("RAMFLUX_FEDERATION_ADMIN_LOOPBACK_PORT=", ""))
        with self.env_file.open("a") as output:
            output.write("DEMO_ROUTER_ADMIN_LOOPBACK_PORT=59999\n")
        refused = self.run_script("up", success=False)
        self.assertIn("DEMO_ROUTER_ADMIN_LOOPBACK_PORT is obsolete", refused.stdout + refused.stderr)

    def test_obsolete_federation_signing_seed_layout_is_refused_not_migrated(self):
        self.run_script("up")
        legacy = self.state / "certs/federation/node-signing.key"
        legacy.write_text("obsolete\n")
        refused = self.run_script("up", success=False)
        self.assertIn("obsolete layout", refused.stdout + refused.stderr)
        self.assertTrue(legacy.exists(), "test: the obsolete file must not be moved or deleted")

    def test_router_admin_port_is_distinct_and_saved(self):
        with self.env_file.open("a") as output:
            output.write("RAMFLUX_ROUTER_ADMIN_ENABLED=1\nDEMO_ADMIN_LOOPBACK_PORT=59487\nRAMFLUX_ROUTER_ADMIN_PORT=59487\n")
        self.assertIn("router admin loopback port conflicts", self.run_script("up", success=False).stderr)
        port = self.available_tcp_port()
        with self.env_file.open("a") as output:
            output.write(f"RAMFLUX_ROUTER_ADMIN_PORT={port}\n")
        self.run_script("up")
        self.assertIn(f"RAMFLUX_ROUTER_ADMIN_PORT={port}", (self.state / "runtime.env").read_text())

    # Mutation: write RAMFLUX_ROUTER_ADMIN_PORT even when the opt-in is off.
    def test_router_admin_disabled_does_not_save_port_or_inherit_federation_opt_in(self):
        with self.env_file.open("a") as output:
            output.write("DEMO_ADMIN_LOOPBACK_PORT=59487\nRAMFLUX_ROUTER_ADMIN_PORT=invalid-unused\n")
        self.run_script("up")
        self.assertNotIn("RAMFLUX_ROUTER_ADMIN_PORT=", (self.state / "runtime.env").read_text())
        self.assertNotIn("ramflux-router:", (self.state / "compose.admin.yml").read_text())
        self.assertFalse((self.state / "compose.router-admin.yml").exists())
        self.assertNotIn(str(self.state / "compose.router-admin.yml"), self.compose_commands()[-1])

    def test_router_admin_enabled_validates_range_and_opt_in(self):
        for value in ("0", "1023", "65536", "invalid", "59443"):
            with self.env_file.open("a") as output:
                output.write(f"RAMFLUX_ROUTER_ADMIN_ENABLED=1\nRAMFLUX_ROUTER_ADMIN_PORT={value}\n")
            self.run_script("up", success=False)
            self.assertFalse((self.state / "runtime.env").exists())
        with self.env_file.open("a") as output:
            output.write("RAMFLUX_ROUTER_ADMIN_ENABLED=invalid\n")
        self.assertIn("must be 0 or 1", self.run_script("up", success=False).stderr)

    def test_router_admin_occupied_port_refuses_before_managed_state_changes(self):
        with socket.socket() as occupied:
            occupied.bind(("127.0.0.1", 0))
            occupied.listen()
            port = occupied.getsockname()[1]
            with self.env_file.open("a") as output:
                output.write(f"RAMFLUX_ROUTER_ADMIN_ENABLED=1\nRAMFLUX_ROUTER_ADMIN_PORT={port}\n")
            refused = self.run_script("up", success=False)
            self.assertIn(f"router admin loopback port {port} is already in use", refused.stderr)
            self.assertFalse((self.state / "runtime.env").exists())
            self.assertFalse((self.state / "transaction.pending").exists())
            self.assertFalse(any("up" in args for args in self.compose_commands()))

    @staticmethod
    def available_tcp_port():
        with socket.socket() as candidate:
            candidate.bind(("127.0.0.1", 0))
            return candidate.getsockname()[1]

    def router_admin_snapshot_round_trip(self, enabled):
        port = self.available_tcp_port()
        with self.env_file.open("a") as output:
            output.write(f"RAMFLUX_ROUTER_ADMIN_ENABLED={int(enabled)}\nRAMFLUX_ROUTER_ADMIN_PORT={port}\n")
        if enabled:
            self.enable_turn()
        self.run_script("up")
        original = self.managed_state()
        runtime = (self.state / "runtime.env").read_text()
        self.assertEqual(f"RAMFLUX_ROUTER_ADMIN_PORT={port}" in runtime, enabled)
        self.assertEqual(str(self.state / "compose.router-admin.yml") in self.compose_commands()[-1], enabled)
        self.assertEqual(str(self.state / "compose.turn.yml") in self.compose_commands()[-1], enabled)
        self.assertEqual((self.current_snapshot() / "compose.turn.yml").is_file(), enabled)
        with self.env_file.open("a") as output:
            output.write("DEMO_VERSION=router-v2\n")
        self.run_script("upgrade")
        self.run_script("rollback")
        self.assertEqual(self.managed_state(), original)
        self.assertEqual(str(self.state / "compose.router-admin.yml") in self.compose_commands()[-1], enabled)
        self.assertEqual(str(self.state / "compose.turn.yml") in self.compose_commands()[-1], enabled)
        # Exercise last-good recovery independently of the successful rollback.
        with self.env_file.open("a") as output:
            output.write("DEMO_VERSION=router-v3\n")
        self.control.write_text(json.dumps({"public_unhealthy_versions": ["router-v3"]}))
        self.run_script("upgrade", success=False)
        self.assertTrue((self.state / "transaction.pending").exists())
        self.control.write_text("{}")
        self.run_script("recover")
        self.assertEqual(self.managed_state(), original)
        self.assertEqual(str(self.state / "compose.router-admin.yml") in self.compose_commands()[-1], enabled)
        self.assertFalse((self.state / "transaction.pending").exists())
        with self.env_file.open("a") as output:
            output.write("DEMO_VERSION=demo-test\n")
        status = self.run_script("status")
        self.assertEqual("ramflux-turn: running" in status.stdout, enabled)
        # Maintenance uses the applied TURN selection even if the env opt-in was cleared.
        with self.env_file.open("a") as output:
            output.write("RAMFLUX_DEMO_TURN_ENABLED=0\n")
        self.run_script("down")
        self.assertEqual(str(self.state / "compose.turn.yml") in self.compose_commands()[-1], enabled)

    def test_router_admin_enabled_snapshot_round_trip(self):
        self.router_admin_snapshot_round_trip(True)

    def test_router_admin_disabled_snapshot_round_trip(self):
        self.router_admin_snapshot_round_trip(False)

    def test_router_admin_port_conflicts_with_selected_voice_port(self):
        port = self.available_tcp_port()
        with self.env_file.open("a") as output:
            output.write(f"RAMFLUX_ROUTER_ADMIN_ENABLED=1\nRAMFLUX_ROUTER_ADMIN_PORT={port}\nRAMFLUX_DEMO_VOICE_UDP_PORT={port}\n")
        self.assertIn("router admin loopback port conflicts", self.run_script("up", success=False).stderr)
        self.assertFalse((self.state / "runtime.env").exists())

    def test_preflight_and_up_share_all_compose_arguments(self):
        prepared, tls = self.enable_turn()
        for directory, missing in ((prepared, "RAMFLUX_TURN_CONFIG_DIR"), (tls, "RAMFLUX_TURN_CERT_DIR")):
            hidden = directory.with_suffix(".hidden")
            directory.rename(hidden)
            refused = self.run_script("up", success=False)
            self.assertIn(missing, refused.stderr)
            self.assertFalse(self.state.exists())
            self.assertEqual(self.commands(), [])
            hidden.rename(directory)
        with self.env_file.open("a") as output:
            output.write("DEMO_ADMIN_LOOPBACK_PORT=59487\n")
        for prebuilt in (False, True):
            with self.subTest(prebuilt=prebuilt):
                if prebuilt:
                    self.enable_prebuilt_images()
                journal = self.root / "cli.jsonl"
                before = len(journal.read_text().splitlines()) if journal.exists() else 0
                self.run_script("up", "--voice-udp-port", "59449")
                calls = [json.loads(line) for line in journal.read_text().splitlines()[before:]]
                config = next(call for call in calls if "config" in call["args"])
                up = next(call for call in calls if "up" in call["args"])
                config_command = config["args"].index("config")
                up_command = up["args"].index("up")
                config_arguments = config["args"][:config_command]
                if config_arguments[-2:] == ["--profile", "*"]:
                    config_arguments = config_arguments[:-2]
                self.assertEqual(config_arguments, up["args"][:up_command])
                self.assertEqual(up["args"][up_command:], ["up", "-d", "--no-build" if prebuilt else "--build"])
                for overlay in ("compose.voice.yml", "compose.admin.yml", "compose.turn.yml", "demo-override.json"):
                    path = str(self.state / overlay)
                    self.assertIn(path, config["args"])
                    self.assertIn(path, up["args"])

    def test_repeat_up_preserves_ca_and_named_volumes_until_explicit_purge(self):
        self.state.mkdir(mode=0o755)
        result = self.run_script("up")
        self.assertIn("demo URL: http://demo.example.org:59482", result.stdout)
        self.assertIn("all seven demo services are healthy", result.stdout)
        self.assertEqual(self.state.stat().st_mode & 0o777, 0o700)
        environment = (self.state / "runtime.env").read_text()
        self.assertIn("RAMFLUX_FEDERATION_PUBLIC_PORT=0.0.0.0:59482", environment)
        expected_source_limits = "on" if self.PROVIDER == "docker" else "off"
        self.assertIn(
            f"RAMFLUX_FEDERATION_PER_SOURCE_LIMITS={expected_source_limits}", environment
        )
        self.assertNotIn("RAMFLUX_FEDERATION_ADMIN_PORT=", environment)
        for advertised in ("59443", "59447", "59482", "59478", "59453"):
            self.assertIn(advertised, environment)
        calls = [json.loads(line) for line in (self.root / "cli.jsonl").read_text().splitlines()]
        compose_up = next(call for call in calls if "up" in call["args"])
        expected = "docker" if self.PROVIDER == "docker" else "podman-compose"
        self.assertEqual(compose_up["name"], expected)
        self.assertEqual(compose_up["cwd"], str(self.state))
        self.assertEqual(compose_up["args"][-3:], ["up", "-d", "--build"])
        ca = (self.state / "certs/ca.pem").read_bytes()
        owner = (self.state / "owner.token").read_text()
        self.run_script("up")
        self.assertEqual((self.state / "certs/ca.pem").read_bytes(), ca)
        self.assertEqual((self.state / "owner.token").read_text(), owner)
        self.run_script("status")
        self.run_script("logs")
        self.run_script("down")
        self.assertTrue((self.state / "identity.env").exists())
        down = [args for args in self.commands() if "down" in args]
        self.assertNotIn("--volumes", down[-1])
        self.run_script("down", "--purge")
        self.assertFalse(self.state.exists())
        down = [args for args in self.commands() if "down" in args]
        self.assertIn("--volumes", down[-1])
        self.assertFalse(any("prune" in args or "--rmi" in args for args in self.commands()))

    def test_runtime_env_supplies_production_relay_required_keys_and_mounted_paths(self):
        self.run_script("up")
        runtime = dict(line.split("=", 1) for line in (self.state / "runtime.env").read_text().splitlines())
        relay_sources = SCRIPT.parents[2] / "apps/ramflux-relay/src"
        config = (relay_sources / "config.rs").read_text()
        trust = (relay_sources / "trust_keyring.rs").read_text()
        # Follow the production validation inputs, so a new required lookup adds a test obligation.
        function = re.search(r"fn relay_keyring_provider_config\(\)[^{]+\{(.*?)^\}", trust, re.S | re.M)
        self.assertIsNotNone(function, "production provider validation function must be discoverable")
        inputs = re.findall(r"non_empty_env\((\w+)\)", function.group(1))
        self.assertTrue(inputs, "must derive required environment inputs from production validation")
        constants = dict(re.findall(r'const\s+(\w+):\s*&str\s*=\s*"(RAMFLUX_[A-Z0-9_]+)"', config + trust))
        for constant in inputs:
            self.assertIn(constant, constants, f"unresolved relay validation input: {constant}")
            key = constants[constant]
            self.assertIn(key, runtime, f"runtime.env missing production-required {key}")
            self.assertTrue(runtime[key].strip(), f"empty required {key}")
            self.assertNotIn("${", runtime[key], f"unresolved required {key}")
        self.assertEqual(runtime["RAMFLUX_FEDERATION_PROVIDER_KEYRING_FILE"],
                         "/etc/ramflux/federation/provider-keyring.json")
        self.assertEqual(runtime["RAMFLUX_RELAY_TRUST_SNAPSHOT_CACHE_FILE"],
                         "/var/lib/ramflux/relay/trust-snapshot.json")
        compose = (self.state / "compose.yml").read_text()
        relay = re.search(r"^  ramflux-relay:\n(.*?)(?=^  [a-z]|\Z)", compose, re.S | re.M).group(1)
        self.assertIn("- ./secrets/federation:/etc/ramflux/federation:ro", relay)
        self.assertIn("- relay-redb:/var/lib/ramflux/relay", relay)
        self.assertTrue((self.state / "secrets/federation/provider-keyring.json").is_file())
        self.assertTrue((self.state / "secrets/federation/trust-snapshot.json").is_file())
        # A repeated up must not delete the relay-owned anti-rollback cache volume.
        self.run_script("up")
        self.assertFalse(any("down" in args or "--volumes" in args for args in self.compose_commands()))

    def test_gateway_attachment_endpoint_matches_the_relay_listener(self):
        self.run_script("up")
        runtime = dict(line.split("=", 1) for line in (self.state / "runtime.env").read_text().splitlines())
        self.assertEqual(runtime["RAMFLUX_RELAY_ATTACHMENT_ENDPOINT"], "ramflux-relay:7443")
        self.assertEqual(runtime["RAMFLUX_RELAY_ATTACHMENT_ADDR"], "0.0.0.0:7443")
        override = json.loads((self.state / "demo-override.json").read_text())
        gateway = override["services"]["ramflux-gateway"]["environment"]
        self.assertEqual(gateway["RAMFLUX_RELAY_ATTACHMENT_ENDPOINT"], "${RAMFLUX_RELAY_ATTACHMENT_ENDPOINT}")
        relay = override["services"]["ramflux-relay"]["environment"]
        self.assertEqual(relay["RAMFLUX_RELAY_ATTACHMENT_ADDR"], "${RAMFLUX_RELAY_ATTACHMENT_ADDR}")
        # The gateway's mesh endpoint for the relay is the same service name and port as the listener.
        self.assertIn('relay = "ramflux-relay:7443"', (self.state / "config/gateway.toml").read_text())
        self.assertEqual(runtime["RAMFLUX_RELAY_ATTACHMENT_ENDPOINT"].rsplit(":", 1)[1],
                         runtime["RAMFLUX_RELAY_ATTACHMENT_ADDR"].rsplit(":", 1)[1])

    def test_existing_node_up_renders_the_attachment_endpoint(self):
        self.run_script("up")
        runtime_path = self.state / "runtime.env"
        kept = [line for line in runtime_path.read_text().splitlines()
                if not line.startswith("RAMFLUX_RELAY_ATTACHMENT_")]
        runtime_path.write_text("\n".join(kept) + "\n")
        self.run_script("up")
        runtime = dict(line.split("=", 1) for line in runtime_path.read_text().splitlines())
        self.assertEqual(runtime["RAMFLUX_RELAY_ATTACHMENT_ENDPOINT"], "ramflux-relay:7443",
                         "an existing node must render the gateway endpoint on its next up")
        self.assertEqual(runtime["RAMFLUX_RELAY_ATTACHMENT_ADDR"], "0.0.0.0:7443")

    def test_status_reports_discovery_health_and_propagates_probe_failure(self):
        self.run_script("up")
        result = self.run_script("status")
        self.assertIn("discovery signature, freshness and operator pin: healthy", result.stdout)
        pin = dict(line.split("=", 1) for line in (self.state / "identity.env").read_text().splitlines())
        self.assertIn(f"node public key: {pin['DEMO_EXPECTED_NODE_PUBLIC_KEY']}", result.stdout)
        self.control.write_text(json.dumps({"public_unhealthy_versions": ["demo-test"]}))
        result = self.run_script("status", success=False)
        self.assertIn("published discovery endpoint unhealthy", result.stderr)

    def test_unknown_gateway_capability_refuses_before_state(self):
        with self.env_file.open("a") as output:
            output.write("DEMO_GATEWAY_CLIENT_CAPABILITIES=gateway.session_push.v1,not-a-capability\n")
        result = self.run_script("up", success=False)
        self.assertIn("refuses unknown name: not-a-capability", result.stderr)
        self.assertFalse(self.state.exists())
        self.assertEqual(self.commands(), [])

    def test_generated_router_and_federation_publish_default_gateway_capabilities(self):
        self.run_script("up")
        for name in ("router.toml", "federation.toml"):
            text = (self.state / "config" / name).read_text()
            self.assertIn("gateway_client_capabilities = [", text)
            self.assertLess(
                text.index('"gateway.session_push.v1"'),
                text.index('"gateway.ephemeral.v1"'),
            )
        self.assertNotIn("gateway_client_capabilities", (self.state / "config/gateway.toml").read_text())

    def test_refuses_foreign_containers_volumes_and_networks_even_on_purge(self):
        self.run_script("up")
        for kind in ("container", "volume", "network"):
            with self.subTest(kind=kind):
                self.control.write_text(json.dumps({"foreign": kind}))
                self.journal.write_text("")
                result = self.run_script("down", "--purge", success=False)
                self.assertIn("refusing foreign", result.stderr)
                self.assertTrue(self.state.exists())
                self.assertFalse(self.compose_commands())

    def test_refuses_unlabeled_volume_and_network_name_collisions(self):
        self.run_script("up")
        for kind in ("volume", "network"):
            with self.subTest(kind=kind):
                self.control.write_text(json.dumps({"unlabeled": kind}))
                self.journal.write_text("")
                refused = self.run_script("up", success=False)
                self.assertIn(f"refusing foreign {kind}", refused.stderr)
                self.assertFalse(self.compose_commands())
                self.assertFalse((self.state / "transaction.pending").exists())
                self.control.write_text("{}")

    def test_refuses_foreign_node_privacy_volume_before_any_compose_mutation(self):
        self.run_script("up")
        self.control.write_text(json.dumps({
            "unlabeled": "volume", "unlabeled_volume": "node-privacy",
        }))
        self.journal.write_text("")
        refused = self.run_script("up", success=False)
        self.assertIn("refusing foreign volume in project demo-test", refused.stderr)
        self.assertTrue(any(args[:2] == ["volume", "inspect"]
                            and args[-1] == "demo-test_node-privacy"
                            for args in self.commands()))
        self.assertFalse(self.compose_commands())
        self.assertFalse((self.state / "transaction.pending").exists())

    def test_status_fails_for_stopped_or_unhealthy_services(self):
        self.run_script("up")
        self.control.write_text('{"stopped": true}')
        self.run_script("status", success=False)
        self.control.write_text('{"health": "unhealthy"}')
        self.run_script("status", success=False)

    def test_refuses_settings_change_and_concurrent_operation(self):
        self.run_script("up")
        with self.env_file.open("a") as output:
            output.write("DEMO_HOST=changed.example.org\n")
        self.journal.write_text("")
        self.run_script("down", "--purge", success=False)
        self.assertTrue(self.state.exists())
        self.assertEqual(self.commands(), [])
        lock = Path(f"{self.state}.lock")
        lock.mkdir()
        self.run_script("up", success=False)
        self.assertTrue(lock.exists())

    def accept_remote_discovery(self):
        public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        signature = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        record = {
            "schema": "ramflux.well_known_client.v1",
            "node_id": "demo.example.org",
            "node_public_key": public_key,
            "node_ca_cert_pem": "test CA",
            "gateway_quic_addr": "demo.example.org:59443",
            "gateway_tcp_addr": "demo.example.org:59443",
            "gateway_server_name": "ramflux-gateway",
            "relay_quic_addr": "demo.example.org:59447",
            "relay_server_name": "ramflux-relay",
            "key_package_http_url": "http://demo.example.org:59482",
            "signaling_turn_addr": "demo.example.org:59478",
            "protocol_versions": ["v1"],
            "client_capabilities": ["key_package"],
            "version": "0.2.0 (abcdef123456)",
            "updated_at": 1,
            "expires_at": 9999999999,
            "signature": signature,
        }
        record_file = self.root / "remote-record.json"
        record_file.write_text(json.dumps(record))
        self.executable("curl", f'''#!/usr/bin/env python3
from pathlib import Path
import shutil
import sys
output = Path(sys.argv[sys.argv.index("--output") + 1])
shutil.copyfile({str(record_file)!r}, output)
''')
        self.executable(
            "openssl",
            "#!/bin/sh\n[ \"$1\" != version ] || printf '%s\\n' 'OpenSSL 3.0.0'\nexit 0\n",
        )
        values = dict(DEMO_HOST="demo.example.org", DEMO_PROJECT="demo-test",
                      DEMO_DATA_DIR=str(self.state), DEMO_EXPECTED_NODE_PUBLIC_KEY=public_key)
        self.env_file.write_text("".join(f"{key}={shlex.quote(value)}\n" for key, value in values.items()))
        return self.run_script("status", "--remote")

    def test_remote_verification_requires_public_pin_and_needs_no_docker_or_state(self):
        refused = self.run_script("status", "--remote", success=False)
        self.assertIn("DEMO_EXPECTED_NODE_PUBLIC_KEY", refused.stderr)
        self.accept_remote_discovery()
        self.assertFalse(self.state.exists())
        self.assertEqual(self.commands(), [])

    def test_remote_status_verifies_downloaded_record(self):
        result = self.accept_remote_discovery()
        self.assertIn("discovery signature, freshness and operator pin: healthy", result.stdout)
        self.assertNotIn("demo-node-tool", result.stdout + result.stderr)
        self.assertFalse(self.state.exists())
        self.assertEqual(self.commands(), [])

    def test_health_wait_retries_starting_services_until_healthy(self):
        self.control.write_text('{"healthy_after": 2}')
        result = self.run_script("up")
        self.assertIn("waiting for demo health", result.stdout)
        sleeps = [args for args in self.commands() if args[0] == "1"]
        self.assertEqual(len(sleeps), 2)
        self.assertIn("all seven demo services are healthy", result.stdout)
        inspected = [args[-1] for args in self.commands() if args[0] == "inspect" and "--format" not in args]
        for service in ("gateway", "router", "notify", "federation", "relay", "signaling", "retention"):
            self.assertIn(f"id-ramflux-{service}", inspected)

    def test_health_wait_timeout_keeps_project_and_prints_diagnostics(self):
        self.control.write_text('{"health": "starting"}')
        result = self.run_script("up", success=False)
        self.assertIn("health wait failed", result.stderr)
        self.assertIn("mock project logs", result.stderr)
        self.assertEqual((self.root / "clock").read_text(), "3")
        self.assertTrue((self.state / "identity.env").exists())
        self.assertFalse(any("down" in args for args in self.compose_commands()))
        self.assertNotIn("demo URL:", result.stdout)

    def test_health_diagnostics_do_not_run_compose_after_preflight_refusal(self):
        self.control.write_text('{"health": "starting", "corrupt_env_after_up": true}')
        result = self.run_script("up", success=False)
        self.assertIn("RF_COMPOSE_FEDERATION_ADMIN_TOKEN", result.stderr)
        self.assertNotIn("DO_NOT_LOG", result.stderr)
        diagnostics = [args for args in self.compose_commands()
                       if "ps" in args or "logs" in args]
        self.assertEqual(diagnostics, [])

    def test_health_wait_fails_immediately_on_stopped_unhealthy_or_unchecked_services(self):
        for scenario in ({"container_state": "exited"}, {"health": "unhealthy"}, {"missing_health": True}, {"duplicate": True}):
            with self.subTest(scenario=scenario):
                fixture = self.__class__("test_requires_env_and_refuses_unowned_data")
                self.addCleanup(fixture.doCleanups)
                fixture.setUp()
                fixture.control.write_text(json.dumps(scenario))
                result = fixture.run_script("up", success=False)
                self.assertIn("health wait failed", result.stderr)
                self.assertEqual((fixture.root / "clock").read_text(), "0")
                self.assertTrue((fixture.state / "transaction.pending").exists())
                self.assertNotIn("demo URL:", result.stdout)

    def test_existing_explicit_ports_override_new_defaults(self):
        with self.env_file.open("a") as output:
            output.write("DEMO_HTTP_PORT=58482\n")
        self.run_script("up")
        self.run_script("up")
        self.assertIn("http://demo.example.org:58482", (self.state / "runtime.env").read_text())

    def test_every_maintenance_compose_call_refuses_conflicting_legacy_inputs(self):
        self.run_script("up")
        with (self.state / "runtime.env").open("a") as output:
            output.write("RF_COMPOSE_FEDERATION_ADMIN_TOKEN=DO_NOT_LOG\n")
        for command, flags in (("status", ()), ("logs", ()), ("down", ()),
                               ("down", ("--purge",))):
            with self.subTest(command=command, flags=flags):
                self.journal.write_text("")
                result = self.run_script(command, *flags, success=False)
                self.assertIn("RF_COMPOSE_FEDERATION_ADMIN_TOKEN", result.stderr)
                self.assertNotIn("DO_NOT_LOG", result.stderr)
                self.assertEqual(self.compose_commands(), [])

    def test_voice_port_refuses_the_mesh_udp_port_before_runtime_access(self):
        result = self.run_script("up", "--voice-udp-port", "59453", success=False)
        self.assertIn("conflicts with another demo UDP port", result.stderr)
        self.assertEqual(self.commands(), [])
        self.assertFalse(self.state.exists())

    def test_general_port_validation_precedes_voice_comparisons(self):
        original = self.env_file.read_text()
        for key in ("DEMO_GATEWAY_PORT", "DEMO_RELAY_PORT", "DEMO_HTTP_PORT",
                    "DEMO_TURN_PORT", "DEMO_MESH_PORT"):
            with self.subTest(key=key):
                self.env_file.write_text(original + f"{key}=not-a-number\n")
                result = self.run_script("up", "--voice-udp-port", "59449", success=False)
                self.assertIn("ports must be integers", result.stderr)
                self.assertNotIn("integer expression", result.stderr)
                self.assertNotIn("conflicts", result.stderr)
                self.assertEqual(self.commands(), [])
        self.assertFalse(self.state.exists())

    def test_new_voice_selection_gives_clear_maintenance_error_before_compose(self):
        self.run_script("up")
        marker = (self.state / "owner.json").read_bytes()
        runtime = (self.state / "runtime.env").read_bytes()
        with self.env_file.open("a") as output:
            output.write("RAMFLUX_DEMO_VOICE_UDP_PORT=59449\n")
        for command, flags in (("status", ()), ("logs", ()), ("down", ()),
                               ("down", ("--purge",))):
            with self.subTest(command=command, flags=flags):
                self.journal.write_text("")
                result = self.run_script(command, *flags, success=False)
                self.assertIn("run up first", result.stderr)
                self.assertNotIn("public voice host:port is required", result.stderr)
                self.assertEqual(self.commands(), [])
                self.assertTrue(self.state.exists())
                self.assertFalse((self.state / "compose.voice.yml").exists())
                self.assertEqual((self.state / "owner.json").read_bytes(), marker)
                self.assertEqual((self.state / "runtime.env").read_bytes(), runtime)
        self.env_file.write_text(self.env_file.read_text().replace(
            "RAMFLUX_DEMO_VOICE_UDP_PORT=59449\n", ""))
        self.run_script("logs")
        self.run_script("down", "--purge")
        self.assertFalse(self.state.exists())

    def test_applied_voice_selection_allows_maintenance_and_refuses_unapplied_changes(self):
        voice = ("--voice-udp-port", "59449")
        self.run_script("up", *voice)
        marker = (self.state / "owner.json").read_bytes()
        self.journal.write_text("")
        result = self.run_script("logs", "--voice-udp-port", "59459", success=False)
        self.assertIn("run up first", result.stderr)
        self.assertEqual(self.commands(), [])
        result = self.run_script("status", *voice)
        self.assertIn("voice UDP mapping: demo.example.org:59449", result.stdout)
        self.run_script("logs", *voice)
        self.run_script("down", *voice)
        self.assertEqual((self.state / "owner.json").read_bytes(), marker)
        for args in self.compose_commands():
            self.assertIn(str(self.state / "compose.voice.yml"), args)
        self.run_script("down", "--purge", *voice)
        self.assertFalse(self.state.exists())


class PodmanComposeDemoNodeTests(DemoNodeTests):
    PROVIDER = "podman"

    def test_source_address_topology_controls_per_source_limits(self):
        result = self.run_script("up")
        runtime = (self.state / "runtime.env").read_text()
        self.assertIn("RAMFLUX_FEDERATION_PER_SOURCE_LIMITS=off", runtime)
        self.assertIn("rootless-bridge port publishing may collapse", result.stderr)

        self.run_script("down", "--purge")
        self.control.write_text('{"rootless": false, "service_is_remote": true}')
        result = self.run_script("up")
        runtime = (self.state / "runtime.env").read_text()
        self.assertIn("RAMFLUX_FEDERATION_PER_SOURCE_LIMITS=off", runtime)
        self.assertIn("machine port publishing may collapse", result.stderr)

        self.run_script("down", "--purge")
        self.control.write_text('{"rootless": null, "host_os": "unknown"}')
        result = self.run_script("up")
        runtime = (self.state / "runtime.env").read_text()
        self.assertIn("RAMFLUX_FEDERATION_PER_SOURCE_LIMITS=off", runtime)
        self.assertIn("unknown port publishing may collapse", result.stderr)

        self.run_script("down", "--purge")
        self.control.write_text('{"rootless": false, "host_os": "linux"}')
        self.run_script("up")
        runtime = (self.state / "runtime.env").read_text()
        self.assertIn("RAMFLUX_FEDERATION_PER_SOURCE_LIMITS=on", runtime)

    def test_operator_source_limit_choice_is_preserved_and_warned_when_unsafe(self):
        with self.env_file.open("a") as output:
            output.write("RAMFLUX_FEDERATION_PER_SOURCE_LIMITS=on\n")
        result = self.run_script("up")
        self.assertIn(
            "RAMFLUX_FEDERATION_PER_SOURCE_LIMITS=on", (self.state / "runtime.env").read_text()
        )
        self.assertIn("operator kept per-source federation limits on", result.stderr)

        self.run_script("down", "--purge")
        self.control.write_text('{"rootless": false, "host_os": "linux"}')
        self.env_file.write_text(
            self.env_file.read_text().replace(
                "RAMFLUX_FEDERATION_PER_SOURCE_LIMITS=on",
                "RAMFLUX_FEDERATION_PER_SOURCE_LIMITS=off",
            )
        )
        self.run_script("up")
        self.assertIn(
            "RAMFLUX_FEDERATION_PER_SOURCE_LIMITS=off", (self.state / "runtime.env").read_text()
        )



if __name__ == "__main__":
    unittest.main()
