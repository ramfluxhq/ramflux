# SPDX-License-Identifier: BSD-3-Clause
"""Explicit centre-edge pins and service configuration for an owned demo node."""
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys

PREFIX = "DEMO_CENTRE_"
ENABLED = PREFIX + "EDGE"
PIN = PREFIX + "PIN_BUNDLE"
FILES = ("centre-pin.json", "centre-edge.json", "centre-edge-ca.pem")
PUSH_ROOT = "/etc/ramflux/config/node-identity/central-push"
PUSH_SERVICES = ("federation", "gateway", "notify", "router")
ALPNS = {"rfc-node-1", "rfc-push-1", "rfc-dir-1"}
MAX_BYTES = 65536
REVISION_LABEL = "org.ramflux.demo.centre-edge"


def refuse(reason):
    sys.exit("DEMO_CENTRE_EDGE: " + reason)


def toml_parser():
    # Keep the existing option-off forms usable with their original Python runtime.
    try:
        import tomllib
    except ImportError:
        refuse("the central-edge option requires Python 3.11 or newer")
    return tomllib


def closed(value, required, optional=()):
    if (not isinstance(value, dict) or set(value) - set(required) - set(optional)
            or set(required) - set(value)):
        refuse("invalid bundle object fields")


def public_key(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", value):
        refuse("public keys must be canonical base64url, 32 bytes")
    decoded = base64.urlsafe_b64decode(value + "=")
    if len(decoded) != 32 or base64.urlsafe_b64encode(decoded).decode().rstrip("=") != value:
        refuse("public keys must be canonical base64url, 32 bytes")


def certificate(value):
    if not isinstance(value, str) or len(value) > 16384 or not re.fullmatch(
            r"\s*-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\r\n]+"
            r"-----END CERTIFICATE-----\s*", value):
        refuse("edge CA must be exactly one PEM certificate")
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=value)
    except (ValueError, ssl.SSLError):
        refuse("edge CA must parse as one certificate")


def host_name(value):
    if not isinstance(value, str) or "%" in value:
        refuse("edge host must be an IP literal or canonical lowercase DNS name")
    try:
        address = ipaddress.ip_address(value)
        if str(address) != value:
            raise ValueError()
        return
    except ValueError:
        pass
    if (len(value) > 253 or re.fullmatch(r"[0-9.]+", value) or not value
            or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                       for label in value.split("."))):
        refuse("edge host must be an IP literal or canonical lowercase DNS name")


def validate_bundle(value):
    closed(value, ("kind", "centre_id", "edge", "push_keyset_verify", "directory_verify"),
           ("username",))
    if value["kind"] != "rfc-centre-pin-1":
        refuse("bundle kind must be rfc-centre-pin-1")
    centre = value["centre_id"]
    if not isinstance(centre, str) or not re.fullmatch(r"[!-~]{1,128}", centre):
        refuse("centre_id must be 1-128 printable ASCII bytes")
    edge = value["edge"]
    closed(edge, ("host", "port", "transport", "alpn", "ca_pem"))
    host_name(edge["host"])
    if type(edge["port"]) is not int or not 1 <= edge["port"] <= 65535:
        refuse("edge port must be an integer in 1..65535")
    if (edge["transport"] != "quic" or not isinstance(edge["alpn"], list)
            or any(not isinstance(item, str) for item in edge["alpn"])
            or len(edge["alpn"]) != 3 or set(edge["alpn"]) != ALPNS):
        refuse("edge requires QUIC and exactly the three node ALPNs")
    certificate(edge["ca_pem"])
    for name in ("push_keyset_verify", "directory_verify"):
        keys = value[name]
        if not isinstance(keys, list) or not 1 <= len(keys) <= 2:
            refuse(name + " must contain one or two keys")
        ids = set()
        for key in keys:
            closed(key, ("key_id", "public_key"))
            identifier = key["key_id"]
            if (not isinstance(identifier, str) or not re.fullmatch(r"[a-z0-9-]{1,32}", identifier)
                    or identifier in ids):
                refuse(name + " key ids must be distinct lowercase identifiers")
            ids.add(identifier)
            public_key(key["public_key"])
    if "username" in value:
        username = value["username"]
        closed(username, ("url", "id", "public_key", "tls_server_name", "generation", "ca_pem"))
        # This independent pin is saved, never used to alter the username form.
        if any(not isinstance(username[key], str) or not username[key]
               for key in ("url", "id", "tls_server_name")):
            refuse("invalid username pin strings")
        public_key(username["public_key"])
        certificate(username["ca_pem"])
        if type(username["generation"]) is not int or not 1 <= username["generation"] < 2**53:
            refuse("invalid username pin generation")
    return value


def read_json(path):
    try:
        with Path(path).open("rb") as stream:
            content = stream.read(MAX_BYTES + 1)
        if len(content) > MAX_BYTES:
            refuse("public pin file exceeds 65536 bytes")
        def pairs(items):
            result = {}
            for key, value in items:
                if key in result:
                    refuse("duplicate JSON object field")
                result[key] = value
            return result
        return json.loads(content, object_pairs_hook=pairs)
    except (OSError, ValueError, UnicodeError, RecursionError):
        refuse("cannot read public pin JSON")


def settings():
    enabled = os.environ.get(ENABLED, "0")
    if enabled not in ("0", "1"):
        refuse(ENABLED + " must be 0 or 1")
    allowed = {ENABLED, PIN, PREFIX + "KEY_GEN", PREFIX + "REGION", PREFIX + "SUBDIVISION"}
    if any(key.startswith(PREFIX) and key not in allowed for key in os.environ):
        refuse("unknown DEMO_CENTRE_ input")
    if enabled == "0":
        if any(os.environ.get(key) for key in allowed - {ENABLED}):
            refuse("centre inputs require DEMO_CENTRE_EDGE=1")
        return {}
    path = os.environ.get(PIN, "")
    if (not Path(path).is_absolute() or str(Path(path)) != path or ".." in Path(path).parts
            or any(char.isspace() or char in "$'\"\\#\x00" for char in path)):
        refuse(PIN + " must be a canonical absolute file path")
    generation = os.environ.get(PREFIX + "KEY_GEN", "1")
    if not re.fullmatch(r"[1-9][0-9]{0,15}", generation) or int(generation) >= 2**53:
        refuse("key_gen must be a positive canonical safe integer")
    selected = {ENABLED: "1", PIN: path, PREFIX + "KEY_GEN": generation}
    country = os.environ.get(PREFIX + "REGION", "")
    subdivision = os.environ.get(PREFIX + "SUBDIVISION", "")
    if country:
        if not re.fullmatch(r"[A-Z]{2}", country):
            refuse("region must be two uppercase country letters")
        selected[PREFIX + "REGION"] = country
    if subdivision:
        if country == "ZZ" or not country or not re.fullmatch(country + r"-[A-Z0-9]{1,3}", subdivision):
            refuse("subdivision must match the country, with 1-3 uppercase letters/digits")
        selected[PREFIX + "SUBDIVISION"] = subdivision
    return selected


def enable_only(previous, selected):
    ordinary = lambda values: {key: val for key, val in values.items() if not key.startswith(PREFIX)}
    return (not any(key.startswith(PREFIX) for key in previous)
            and selected.get(ENABLED) == "1" and ordinary(previous) == ordinary(selected))


def validate_input(state):
    selected = settings()
    if not selected:
        return
    toml_parser()
    bundle = validate_bundle(read_json(selected[PIN]))
    saved = state / FILES[0]
    if saved.exists() and bundle != validate_bundle(read_json(saved)):
        refuse("bundle pins changed on an owned node; restore the approved bundle")


def resolve(edge):
    try:
        addresses = [ipaddress.ip_address(edge["host"])]
    except ValueError:
        try:
            result = subprocess.run([sys.executable, "-c", "import json,socket,sys; "
                "print(json.dumps([x[4][0] for x in socket.getaddrinfo(sys.argv[1], "
                "sys.argv[2], type=socket.SOCK_DGRAM)]))", edge["host"], str(edge["port"])],
                capture_output=True, text=True, check=True, timeout=10)
            addresses = [ipaddress.ip_address(item) for item in json.loads(result.stdout)]
        except (subprocess.SubprocessError, ValueError, OSError):
            refuse("edge host resolution failed (10 second deadline)")
    if not addresses:
        refuse("edge host has no IP address")
    address = sorted(set(addresses), key=lambda item: (item.version, int(item)))[0]
    host = f"[{address}]" if address.version == 6 else str(address)
    return f"{host}:{edge['port']}"


def sections(bundle, manifest):
    push = {"enabled": True, "state_file": PUSH_ROOT + "/state.json",
            "handoff_socket": PUSH_ROOT + "/handoff.sock"}
    report = {"key_gen": manifest["key_gen"], "centre": {
        "id": bundle["centre_id"], "addr": manifest["addr"],
        "server_name": bundle["edge"]["host"], "ca_cert": "/etc/ramflux/centre-edge-ca.pem"}}
    if manifest["region"]:
        report["region"] = manifest["region"]
    return {"node_report": report, "push_central": push,
            "node_directory": {"sanction": "refuse", "verify": bundle["directory_verify"]}}


def toml_sections(values):
    lines = []
    def table(name, value):
        lines.append("[" + name + "]")
        for key, item in value.items():
            if not isinstance(item, (dict, list)):
                lines.append(key + " = " + json.dumps(item, ensure_ascii=True))
        for key, item in value.items():
            if isinstance(item, dict):
                table(name + "." + key, item)
            elif isinstance(item, list):
                for entry in item:
                    lines.append("[[" + name + "." + key + "]]")
                    lines.extend(k + " = " + json.dumps(v) for k, v in entry.items())
    for name, value in values.items():
        table(name, value)
    return "\n" + "\n".join(lines) + "\n"


def render_override(override):
    if settings():
        override["services"]["ramflux-federation"].setdefault("volumes", []).append(
            "./centre-edge-ca.pem:/etc/ramflux/centre-edge-ca.pem:ro")


def material(state, atomic_bytes):
    selected = settings()
    if not selected:
        return
    tomllib = toml_parser()
    validate_input(state)
    bundle = validate_bundle(read_json(selected[PIN]))
    region = {}
    if selected.get(PREFIX + "REGION"):
        region["country"] = selected[PREFIX + "REGION"]
    if selected.get(PREFIX + "SUBDIVISION"):
        region["subdivision"] = selected[PREFIX + "SUBDIVISION"]
    raw = (json.dumps(bundle, sort_keys=True) + "\n").encode()
    manifest = {"addr": resolve(bundle["edge"]), "key_gen": int(selected[PREFIX + "KEY_GEN"]),
                "region": region, "pin_sha256": hashlib.sha256(raw).hexdigest()}
    atomic_bytes(state / FILES[0], raw, mode=0o644)
    atomic_bytes(state / FILES[1], (json.dumps(manifest) + "\n").encode(), mode=0o644)
    atomic_bytes(state / FILES[2], bundle["edge"]["ca_pem"].encode(), mode=0o644)
    values = sections(bundle, manifest)
    for service in PUSH_SERVICES:
        path = state / "config" / (service + ".toml")
        current = path.read_text()
        if set(tomllib.loads(current)) & set(values):
            refuse("refusing duplicate central sections in service template")
        selected_sections = values if service == "federation" else {"push_central": values["push_central"]}
        atomic_bytes(path, (current + toml_sections(selected_sections)).encode(), mode=0o644)
    # Bind-mounted TOML contents do not change a Docker Compose service's configuration hash.
    # Stamp every consumer so enabling the option (or a changed DNS answer) recreates all four.
    override = json.loads((state / "demo-override.json").read_text())
    revision = hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()
    for service in PUSH_SERVICES:
        item = override["services"]["ramflux-" + service]
        item["labels"] = {**item.get("labels", {}), REVISION_LABEL: revision}
    atomic_bytes(state / "demo-override.json", (json.dumps(override, indent=2) + "\n").encode())


def validate_material(state):
    tomllib = toml_parser()
    bundle = validate_bundle(read_json(state / FILES[0]))
    manifest = read_json(state / FILES[1])
    closed(manifest, ("addr", "key_gen", "region", "pin_sha256"))
    try:
        host, port = manifest["addr"].rsplit(":", 1)
        ipaddress.ip_address(host.strip("[]"))
        if int(port) != bundle["edge"]["port"]:
            raise ValueError()
        if type(manifest["key_gen"]) is not int or not 1 <= manifest["key_gen"] < 2**53:
            raise ValueError()
        closed(manifest["region"], (), ("country", "subdivision"))
        raw = (json.dumps(bundle, sort_keys=True) + "\n").encode()
        if hashlib.sha256(raw).hexdigest() != manifest["pin_sha256"]:
            raise ValueError()
        if (state / FILES[2]).read_bytes() != bundle["edge"]["ca_pem"].encode():
            raise ValueError()
        values = sections(bundle, manifest)
        for service in ("federation", "gateway", "notify", "router", "relay", "signaling", "retention"):
            with (state / "config" / (service + ".toml")).open("rb") as source:
                config = tomllib.load(source)
            expected = values if service == "federation" else (
                {"push_central": values["push_central"]} if service in PUSH_SERVICES else {})
            if {key: config[key] for key in values if key in config} != expected:
                raise ValueError()
    except (OSError, ValueError, TypeError, AttributeError):
        refuse("saved central-edge material/configuration is inconsistent")


def validate_snapshot(source):
    owner = read_json(source / "owner.json")
    previous = {key: value for key, value in owner["settings"].items() if key.startswith(PREFIX)}
    if previous != settings():
        refuse("rollback/recovery central-edge selection differs from its snapshot")
    if previous:
        validate_material(source)
