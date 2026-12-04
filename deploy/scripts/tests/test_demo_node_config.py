#!/usr/bin/env python3
"""Crash-safety tests for the demo snapshot transaction helper."""

import base64
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


HELPER = Path(__file__).resolve().parents[1] / "demo-node-config.py"
SPEC = importlib.util.spec_from_file_location("demo_node_config", HELPER)
CONFIG = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = CONFIG
with mock.patch.object(sys, "path", [str(HELPER.parent), *sys.path]):
    SPEC.loader.exec_module(CONFIG)


class DemoNodeConfigTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="ramflux-demo-config-")
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name) / "data"
        self.state.mkdir()
        self.settings = {
            "DEMO_PROJECT": "demo-test",
            "DEMO_HOST": "demo.example.org",
            "DEMO_PUBLIC_ORIGIN": "",
            "DEMO_NODE_ID": "demo.invalid",
            "DEMO_GATEWAY_PORT": "59443",
            "DEMO_RELAY_PORT": "59447",
            "DEMO_HTTP_PORT": "59482",
            "DEMO_TURN_PORT": "59478",
            "DEMO_MESH_PORT": "59453",
            "DEMO_BIND_ADDR": "0.0.0.0",
            "DEMO_VERSION": "demo-v2",
        }
        owner = {
            "settings": {**self.settings, "DEMO_VERSION": "demo-v1"},
            "version_history": ["demo-v1"],
            "directory": str(self.state),
            "token": "owner-token",
        }
        (self.state / "owner.json").write_text(json.dumps(owner))
        for name in ("compose.yml", "runtime.env", "demo-override.json"):
            (self.state / name).write_text(f"legacy {name}\n")
        config = self.state / "config"
        config.mkdir()
        for service in CONFIG.SERVICES:
            (config / f"{service}.toml").write_text(f"service_id = 'ramflux-{service}'\n")

    def test_interrupted_initial_cleanup_retains_authority_without_pending_owner(self):
        pending = self.state / "owner.json.pending"
        owner = json.loads((self.state / "owner.json").read_text())
        pending.write_text(json.dumps(owner))
        marker = self.state / "transaction.pending"
        marker.write_text(json.dumps({"command": "up", "previous_snapshot": None,
                                      "target_snapshot": "demo-v1/initial"}))
        settings = owner["settings"]
        with mock.patch.dict(os.environ, settings, clear=False):
            with mock.patch.object(CONFIG.shutil, "rmtree", side_effect=OSError("disk failure")):
                with self.assertRaisesRegex(OSError, "disk failure"):
                    CONFIG.finish_initial_recovery(self.state)
            self.assertTrue(marker.exists())
            self.assertEqual(json.loads(marker.read_text())["initial_owner"], owner)
            pending.unlink(missing_ok=True)
            self.assertEqual(CONFIG.initial_recovery_owner(self.state), owner)
            CONFIG.finish_initial_recovery(self.state)
        self.assertEqual(list(self.state.iterdir()), [])

    def test_owner_without_snapshot_history_is_refused_not_adopted(self):
        with mock.patch.dict(os.environ, self.settings, clear=False):
            with self.assertRaisesRegex(SystemExit, "obsolete data directory layout"):
                CONFIG.prepare(HELPER.parents[2], self.state, "upgrade")
        self.assertFalse((self.state / "version-snapshots").exists())
        self.assertFalse((self.state / "transaction.pending").exists())
        self.assertFalse((self.state / "owner.json.pending").exists())

    def external_settings(self):
        ca = Path(self.temp.name) / "ca.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                        "ec_paramgen_curve:P-256", "-nodes", "-days", "1", "-subj", "/CN=test-ca",
                        "-keyout", str(Path(self.temp.name) / "ca.key"), "-out", str(ca)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        return {**self.settings, "DEMO_USERNAME_EXTERNAL_CENTER": "1",
                "DEMO_USERNAME_CENTER_URL": "https://directory.example.org:59484",
                "DEMO_USERNAME_CENTER_ID": "directory.example.org",
                "DEMO_USERNAME_CENTER_PUBLIC_KEY": base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("="),
                "DEMO_USERNAME_CENTER_TLS_SERVER_NAME": "directory.example.org",
                "DEMO_USERNAME_TRUST_GENERATION": "1", "DEMO_USERNAME_CENTER_CA_FILE": str(ca)}

    def test_external_username_renders_only_home_and_snapshots_the_ca(self):
        values = self.external_settings()
        with mock.patch.dict(os.environ, values, clear=True):
            selected = CONFIG.demo_node_username.settings()
            self.assertTrue(CONFIG.demo_node_username.enable_only(self.settings, {**self.settings, **selected}))
            self.assertFalse(CONFIG.demo_node_username.enable_only(
                {**self.settings, "DEMO_USERNAME_DIRECTORY": "1"}, {**self.settings, **selected}))
            override = {"services": {"ramflux-" + name: {"volumes": []}
                                     for name in ("router", "federation")}, "volumes": {}}
            CONFIG.demo_node_username.render(self.state, override, {"owner": "test"}, b"record")
            self.assertEqual(set(override["services"]), {"ramflux-router", "ramflux-federation"})
            self.assertEqual(set(override["volumes"]), {"username-home"})
            for service in override["services"].values():
                env = service["environment"]
                self.assertEqual(env["RAMFLUX_USERNAME_ROLE"], "home")
                self.assertEqual(env["RAMFLUX_USERNAME_CENTER_ID"], values["DEMO_USERNAME_CENTER_ID"])
                self.assertEqual(env["RAMFLUX_USERNAME_CENTER_CA_FILE"], "/etc/ramflux/username-center-ca.pem")
                self.assertNotIn("RAMFLUX_USERNAME_WITNESS_SOCKET", env)
            (self.state / "identity.env").write_text("DEMO_EXPECTED_NODE_PUBLIC_KEY=own-public-key\n")
            CONFIG.demo_node_username.material(self.state, CONFIG.atomic_bytes)
            expected = Path(values["DEMO_USERNAME_CENTER_CA_FILE"]).read_bytes()
            owner = json.loads((self.state / "owner.json").read_text())
            owner["settings"].update(selected)
            (self.state / "owner.json").write_text(json.dumps(owner))
            CONFIG.capture_snapshot(self.state, "demo-v1/external")
            snapshot = self.state / "version-snapshots/demo-v1/external"
            self.assertIn("username-center-ca.pem", json.loads((snapshot / "manifest.json").read_text())["files"])
            CONFIG.demo_node_username.validate_snapshot(snapshot)
            Path(values["DEMO_USERNAME_CENTER_CA_FILE"]).unlink()
            CONFIG.demo_node_username.validate_snapshot(snapshot)
            (self.state / "username-center-ca.pem").write_bytes(b"changed")
            CONFIG.restore_snapshot(self.state, "demo-v1/external")
            self.assertEqual((self.state / "username-center-ca.pem").read_bytes(), expected)
            self.assertNotIn("username-init.sh", json.loads((snapshot / "manifest.json").read_text())["files"])
            with mock.patch.dict(os.environ, {"DEMO_USERNAME_EXTERNAL_CENTER": "0"}):
                with self.assertRaisesRegex(SystemExit, "selection differs"):
                    CONFIG.demo_node_username.validate_snapshot(snapshot)

    def test_external_username_refuses_noncanonical_missing_and_conflicting_inputs(self):
        values = self.external_settings()
        invalid = {
            "DEMO_USERNAME_DIRECTORY": ("1",), "DEMO_USERNAME_EXTERNAL_CENTER": ("yes",),
            "DEMO_USERNAME_CENTER_URL": ("", "http://directory.example.org:59484",
                "https://directory.example.org", "https://directory.example.org:059484",
                "https://directory.example.org:59484/", "https://DIRECTORY.example.org:59484",
                "https://user@directory.example.org:59484", "https://directory.example.org:59484?x"),
            "DEMO_USERNAME_CENTER_ID": ("", "Directory.example.org", "127.0.0.1"),
            "DEMO_USERNAME_CENTER_TLS_SERVER_NAME": ("", "bad_name"),
            "DEMO_USERNAME_CENTER_PUBLIC_KEY": ("", "A" * 42, "A" * 43 + "=", "A" * 42 + "B"),
            "DEMO_USERNAME_TRUST_GENERATION": ("", "0", "01", "9007199254740992"),
            "DEMO_USERNAME_CENTER_CA_FILE": ("", "relative.pem", "/a/../b", "/a//b"),
            "DEMO_USERNAME_HOME_PORT": ("059485", "59443"),
        }
        for key, candidates in invalid.items():
            for value in candidates:
                with self.subTest(key=key, candidate=value), mock.patch.dict(
                        os.environ, {**values, key: value}, clear=True):
                    with self.assertRaises(SystemExit):
                        CONFIG.demo_node_username.settings()
        ca = Path(values["DEMO_USERNAME_CENTER_CA_FILE"])
        for content in (b"", b"not a certificate", b"x" * 16385):
            ca.write_bytes(content)
            with self.assertRaisesRegex(SystemExit, "readable non-empty CA PEM"):
                CONFIG.demo_node_username.ca_bytes(ca)
        ca.unlink()
        with self.assertRaisesRegex(SystemExit, "readable non-empty CA PEM"):
            CONFIG.demo_node_username.ca_bytes(ca)

    def test_symlinked_snapshot_root_is_refused_without_writing_outside_state(self):
        outside = Path(self.temp.name) / "outside"
        outside.mkdir()
        (self.state / "version-snapshots").symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(CONFIG.SnapshotError, "symlinked"):
            CONFIG.capture_snapshot(self.state, "demo-v1/current")
        self.assertEqual(list(outside.iterdir()), [])

    def test_snapshot_pruning_keeps_three_previous_snapshots_and_current(self):
        root = self.state / "version-snapshots"
        history = []
        for number in range(6):
            reference = f"v{number}/snapshot-{number}"
            history.append(reference)
            (root / reference).mkdir(parents=True)
        owner = {"snapshot_history": history, "current_snapshot": history[-1]}
        CONFIG.prune_snapshots(self.state, owner)
        retained = {
            f"{version.name}/{snapshot.name}"
            for version in root.iterdir()
            for snapshot in version.iterdir()
        }
        self.assertEqual(retained, set(history[-4:]))

    def test_centre_edge_resolves_once_and_snapshot_checks_saved_material_without_dns(self):
        values = self.external_settings()
        key = values["DEMO_USERNAME_CENTER_PUBLIC_KEY"]
        bundle = {"kind": "rfc-centre-pin-1", "centre_id": "centre.example.org",
                  "edge": {"host": "edge.example.org", "port": 443, "transport": "quic",
                           "alpn": ["rfc-node-1", "rfc-push-1", "rfc-dir-1"],
                           "ca_pem": Path(values["DEMO_USERNAME_CENTER_CA_FILE"]).read_text()},
                  "push_keyset_verify": [{"key_id": "push", "public_key": key}],
                  "directory_verify": [{"key_id": "dir", "public_key": key}]}
        pin = Path(self.temp.name) / "pin.json"
        pin.write_text(json.dumps(bundle))
        (self.state / "demo-override.json").write_text(json.dumps({
            "services": {"ramflux-" + service: {} for service in CONFIG.SERVICES}}))
        env = {**self.settings, "DEMO_CENTRE_EDGE": "1", "DEMO_CENTRE_PIN_BUNDLE": str(pin)}
        edge = CONFIG.demo_node_centre_edge
        resolved = subprocess.CompletedProcess([], 0, '["2001:db8::1", "192.0.2.2", "192.0.2.1"]', '')
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(
                edge.subprocess, "run", return_value=resolved) as lookup:
            edge.material(self.state, CONFIG.atomic_bytes)
            self.assertEqual(lookup.call_count, 1, "only the render may resolve the edge host")
            self.assertEqual(json.loads((self.state / "centre-edge.json").read_text())["addr"], "192.0.2.1:443")
            owner = json.loads((self.state / "owner.json").read_text())
            owner["settings"].update(edge.settings())
            (self.state / "owner.json").write_text(json.dumps(owner))
            CONFIG.capture_snapshot(self.state, "demo-v1/centre-edge")
            pin.unlink()
            lookup.reset_mock()
            source = self.state / "version-snapshots/demo-v1/centre-edge"
            edge.validate_snapshot(source)
            self.assertFalse(lookup.called, "snapshot validation must not resolve DNS")
            CONFIG.restore_snapshot(self.state, "demo-v1/centre-edge")
            config = self.state / "config/router.toml"
            config.write_text(config.read_text().replace("enabled = true", "enabled = false"))
            with self.assertRaisesRegex(SystemExit, "inconsistent"):
                edge.validate_material(self.state)

    def test_centre_edge_refuses_ambiguous_bundle_shapes(self):
        values = self.external_settings()
        key = values["DEMO_USERNAME_CENTER_PUBLIC_KEY"]
        ca = Path(values["DEMO_USERNAME_CENTER_CA_FILE"]).read_text()
        valid = {"kind": "rfc-centre-pin-1", "centre_id": "centre.example.org",
                 "edge": {"host": "::1", "port": 443, "transport": "quic",
                          "alpn": ["rfc-node-1", "rfc-push-1", "rfc-dir-1"], "ca_pem": ca},
                 "push_keyset_verify": [{"key_id": "push", "public_key": key}],
                 "directory_verify": [{"key_id": "dir", "public_key": key}]}
        edge = CONFIG.demo_node_centre_edge
        self.assertEqual(edge.resolve(valid["edge"]), "[::1]:443")
        for change in (lambda v: v["edge"].update(ca_pem=ca + ca),
                       lambda v: v["edge"].update(alpn=["rfc-node-1"] * 3),
                       lambda v: v.update(push_keyset_verify=[]),
                       lambda v: v.update(push_keyset_verify=v["push_keyset_verify"] * 3),
                       lambda v: v["edge"].update(port="443"),
                       lambda v: v.update(directory_verify=[{"key_id": "dir", "public_key": key + "="}])):
            value = json.loads(json.dumps(valid))
            change(value)
            with self.assertRaises(SystemExit):
                edge.validate_bundle(value)
        pin = Path(self.temp.name) / "duplicate.json"
        pin.write_text('{"kind":"one","kind":"two"}')
        with self.assertRaisesRegex(SystemExit, "duplicate"):
            edge.read_json(pin)

    def test_product_identity_comes_from_the_build_input(self):
        repo = Path(__file__).resolve().parents[3]
        self.assertEqual(CONFIG.workspace_product_version(repo / "Cargo.toml"), "0.2.9")
        with mock.patch.dict(os.environ, {"RAMFLUX_GIT_SHA": "ABCDEF012345"}):
            with self.assertRaisesRegex(SystemExit, "lowercase hexadecimal"):
                CONFIG.product_sha(repo)
        with mock.patch.dict(os.environ, {"RAMFLUX_GIT_SHA": "abcdef0123456789"}):
            self.assertEqual(CONFIG.product_sha(repo), "abcdef012345")
        with mock.patch.dict(os.environ, {"RAMFLUX_GIT_SHA": ""}):
            sha = CONFIG.product_sha(repo)
        self.assertRegex(sha, r"^(?:[0-9a-f]{12}|unknown)$")

    def test_selected_image_labels_supply_product_identity(self):
        def inspect(command, **_kwargs):
            self.assertEqual(command[:3], ["podman", "image", "inspect"])
            service = command[3].rsplit("/ramflux-", 1)[1].split(":", 1)[0]
            revision = "aaaaaaaaaaaa" if service != "relay" else "bbbbbbbbbbbb"
            payload = json.dumps([{
                "Config": {"Labels": {
                    "org.opencontainers.image.version": "0.1.9",
                    "org.opencontainers.image.revision": revision,
                }},
            }])
            return subprocess.CompletedProcess(command, 0, payload, "")

        with mock.patch.object(CONFIG.subprocess, "run", side_effect=inspect), \
                mock.patch.dict(os.environ, {"RAMFLUX_GIT_SHA": "cccccccccccccccc"}):
            with self.assertRaisesRegex(SystemExit, "DEMO_IMAGE_PRODUCT_MISMATCH"):
                CONFIG.image_product_identity("podman", "demo-v2")

        def uniform(command, **_kwargs):
            payload = json.dumps([{
                "Config": {"Labels": {
                    "org.opencontainers.image.version": "0.1.9",
                    "org.opencontainers.image.revision": "aaaaaaaaaaaa",
                }},
            }])
            return subprocess.CompletedProcess(command, 0, payload, "")

        with mock.patch.object(CONFIG.subprocess, "run", side_effect=uniform), \
                mock.patch.dict(os.environ, {"RAMFLUX_GIT_SHA": "bbbbbbbbbbbb"}), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            CONFIG.image_product_identity("podman", "demo-v2")
        self.assertEqual(
            output.getvalue(),
            "RAMFLUX_EXPECTED_PRODUCT_VERSION=0.1.9\n"
            "RAMFLUX_EXPECTED_PRODUCT_SHA=aaaaaaaaaaaa\n",
        )

        def unlabeled(command, **_kwargs):
            payload = json.dumps([{"Config": {"Labels": {}}}])
            return subprocess.CompletedProcess(command, 0, payload, "")

        with mock.patch.object(CONFIG.subprocess, "run", side_effect=unlabeled), \
                mock.patch.dict(os.environ, {"RAMFLUX_GIT_SHA": "bbbbbbbbbbbb"}):
            with self.assertRaisesRegex(SystemExit, "DEMO_IMAGE_PRODUCT_UNLABELED"):
                CONFIG.image_product_identity("podman", "demo-v2")

    def test_release_labels_satisfy_the_image_reader_when_metadata_uses_the_tag(self):
        full_sha = "ab" * 20
        metadata = "\n".join([
            "org.opencontainers.image.created=2026-11-16T00:00:00.000Z",
            "org.opencontainers.image.version=v0.2.0",
            "org.opencontainers.image.title=ramflux-gateway",
            f"org.opencontainers.image.revision={full_sha}",
            "org.opencontainers.image.source=https://github.com/ramfluxhq/ramflux",
        ])
        raw = CONFIG.label_assignments(metadata)
        version = "0.2.1"
        revision = "abcdef012345"
        produced = CONFIG.release_image_labels(metadata, version, revision)
        labels = CONFIG.label_assignments(produced)
        lines = produced.splitlines()
        self.assertEqual(lines[-2], f"org.opencontainers.image.version={version}")
        self.assertEqual(lines[-1], f"org.opencontainers.image.revision={revision}")
        self.assertEqual(
            [line for line in lines if line.startswith("org.opencontainers.image.version=")],
            [lines[-2]],
        )
        self.assertEqual(
            [line for line in lines if line.startswith("org.opencontainers.image.revision=")],
            [lines[-1]],
        )
        self.assertEqual(labels["org.opencontainers.image.title"], "ramflux-gateway")
        self.assertEqual(
            labels["org.opencontainers.image.source"],
            "https://github.com/ramfluxhq/ramflux",
        )
        self.assertNotIn("v0.2.0", produced)
        self.assertNotIn(full_sha, produced)
        self.assertNotIn(full_sha[:12], produced)

        def inspect(mapping):
            def run(command, **_kwargs):
                payload = json.dumps([{"Config": {"Labels": mapping}}])
                return subprocess.CompletedProcess(command, 0, payload, "")
            return run

        with mock.patch.object(CONFIG.subprocess, "run", side_effect=inspect(raw)), \
                mock.patch.dict(os.environ, {"RAMFLUX_GIT_SHA": "bbbbbbbbbbbb"}):
            with self.assertRaisesRegex(SystemExit, "DEMO_IMAGE_PRODUCT_INVALID"):
                CONFIG.image_product_identity("podman", "v0.2.0")

        with mock.patch.object(CONFIG.subprocess, "run", side_effect=inspect(labels)), \
                mock.patch.dict(os.environ, {"RAMFLUX_GIT_SHA": "bbbbbbbbbbbb"}), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            CONFIG.image_product_identity("podman", "v0.2.0")
        self.assertEqual(
            output.getvalue(),
            f"RAMFLUX_EXPECTED_PRODUCT_VERSION={version}\n"
            f"RAMFLUX_EXPECTED_PRODUCT_SHA={revision}\n",
        )

        sneaky = metadata.replace(
            "org.opencontainers.image.version=v0.2.0",
            "org.opencontainers.image.version=9.9.9",
        )
        replaced = CONFIG.label_assignments(
            CONFIG.release_image_labels(sneaky, version, revision)
        )
        self.assertEqual(replaced["org.opencontainers.image.version"], version)

        with self.assertRaisesRegex(SystemExit, "numeric X.Y.Z"):
            CONFIG.release_image_labels(metadata, "v0.2.0", revision)
        with self.assertRaisesRegex(SystemExit, "12 lowercase"):
            CONFIG.release_image_labels(metadata, version, full_sha)
        with self.assertRaisesRegex(SystemExit, "12 lowercase"):
            CONFIG.release_image_labels(metadata, version, "unknown")

        repo = Path(__file__).resolve().parents[3]
        cli = subprocess.run(
            [
                sys.executable, str(HELPER), str(repo), str(repo),
                "release-image-labels", version, revision,
            ],
            input=metadata + "\n",
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        self.assertEqual(cli.returncode, 0, cli.stderr)
        self.assertEqual(cli.stdout, produced + "\n")

        workflow = (repo / ".github/workflows/release.yml").read_text(encoding="utf-8")
        image = workflow.split("image-release:", 1)[1]
        self.assertLess(image.index("id: meta"), image.index("id: product"))
        self.assertLess(image.index("id: product"), image.index("id: build"))
        self.assertIn("release-image-labels", image)
        self.assertIn("RAMFLUX_PRODUCT_VERSION=${{ steps.product.outputs.version }}", image)
        self.assertIn("RAMFLUX_PRODUCT_REVISION=${{ steps.product.outputs.revision }}", image)
        self.assertIn("labels: ${{ steps.product.outputs.labels }}", image)
        self.assertNotIn("labels: ${{ steps.meta.outputs.labels }}", image)


if __name__ == "__main__":
    unittest.main()
