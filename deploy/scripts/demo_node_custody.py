# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Sylvode LLC
"""Coordinated rotation of the node custody record and the gateway proxy seed.

The router persists every record epoch it starts with and refuses an older one, so a rotation
moves forward only once the router has accepted the new record. Until then it can be undone, and
only the router's own refusal of the new record causes that. A router that dies for another reason
may already have stored it.

Phases in transaction.pending: staged (nothing installed), applying (files may be installed, the
router may have accepted the record), accepted (it has), reverting (the router refused the record,
the previous pair is being put back), committed (only cleanup is left).
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import time

COMMAND = "rotate-custody"
PUBLIC = "RAMFLUX_CUSTODY_NODE_PUBLIC_KEY"
RECORD = "RAMFLUX_CUSTODY_NODE_RECORD_FILE"
SEED = "RAMFLUX_CUSTODY_PROXY_SIGNING_SEED"
COMPOSE_SEED = "RF_COMPOSE_CUSTODY_PROXY_SIGNING_SEED"
RECORD_DOMAIN = "ramflux.identity.node_record.v1"
PROXY_ID = "ramflux-gateway"
INSTALLED_RECORD = "secrets/custody/node-record.json"
STAGING = "custody-rotation"
FRAGMENT_LIMIT = 16 * 1024
RECORD_LIMIT = 512 * 1024
CLOCK_SKEW_SECONDS = 300
MIN_FREE_BYTES = 512 * 1024 * 1024
# How the router ends when it refuses its custody record, before it has stored it: its store refuses
# the epoch (or cannot be written), or the record itself does not verify or decode.
ROUTER_REFUSALS = re.compile(
    r"PersistenceUnavailable|(protocol error: )?(identity authority rejected|invalid identity record"
    r"|canonical serialization failed|I-JSON ingress rejected): .*|ed25519 verification failed")
ROUTER_SERVING = "router mesh mTLS surface listening"


def _trust():
    """The existing openssl Ed25519 helpers; the hyphenated file name needs an explicit load."""
    path = Path(__file__).with_name("demo-node-trust.py")
    spec = importlib.util.spec_from_file_location("demo_node_trust", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _read_owned(path, limit, forbidden_mode, label):
    """Read one operator file through a descriptor that cannot be a link or somebody else's file."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        sys.exit(f"{label}: missing, unreadable or a symbolic link")
    with os.fdopen(descriptor, "rb") as source:
        facts = os.fstat(source.fileno())
        if not stat.S_ISREG(facts.st_mode) or facts.st_uid != os.geteuid():
            sys.exit(f"{label}: must be a regular file owned by the invoking user")
        if stat.S_IMODE(facts.st_mode) & forbidden_mode:
            sys.exit(f"{label}: file mode is too permissive")
        content = source.read(limit + 1)
    if not content or len(content) > limit:
        sys.exit(f"{label}: empty or oversized")
    return content


def _read_fragment(path):
    label = "DEMO_CUSTODY_FRAGMENT_INVALID"
    if not path.is_absolute():
        sys.exit(f"{label}: an absolute path is required")
    content = _read_owned(path, FRAGMENT_LIMIT, 0o077, label)
    values = {}
    try:
        for line in content.decode("ascii").splitlines():
            key, separator, raw = line.partition("=")
            words = shlex.split(raw)
            if not separator or key in values or len(words) != 1:
                raise ValueError
            values[key] = words[0]
        if set(values) != {PUBLIC, RECORD, SEED}:
            raise ValueError
    except ValueError:
        sys.exit(f"{label}: expected exactly the three inputs written by custody-renew")
    return values


def _epoch(record):
    return record["body"]["epoch"]


def _check_successor(installed, following, record_path, now):
    """The router's own successor rules, checked while the node is still untouched."""
    label = "DEMO_CUSTODY_NOT_SUCCESSOR"
    old, new = installed["body"], following["body"]
    if new["epoch"] != old["epoch"] + 1:
        sys.exit(f"{label}: prepared epoch {new['epoch']} does not follow installed epoch {old['epoch']}")
    # custody-renew retains the exact signed predecessor beside its successor under the hash the
    # successor signs. The router repeats the hash check itself when it starts.
    link = new["previous_record_hash"]
    if not isinstance(link, str) or not link or "/" in link:
        sys.exit(f"{label}: the prepared record names no predecessor")
    retained = record_path.with_name(link + ".json")
    if not retained.exists():
        sys.exit(f"{label}: the retained predecessor is missing beside the prepared record; "
                 "keep the whole records directory together")
    predecessor = _read_owned(retained, RECORD_LIMIT, 0o022, label)
    if json.loads(predecessor) != installed:
        sys.exit(f"{label}: the prepared record was not built on the installed record")
    if not set(old["revoked_proxy_key_ids"]) <= set(new["revoked_proxy_key_ids"]):
        sys.exit(f"{label}: the prepared record drops a revocation")
    successors = {key["key_id"]: key for key in new["proxy_keys"]}
    for key in old["proxy_keys"]:
        if key["overlap_until"] < new["issued_at"] or key["key_id"] in new["revoked_proxy_key_ids"]:
            continue
        kept = successors.get(key["key_id"])
        if (kept is None or kept["overlap_until"] < key["overlap_until"]
                or any(kept[name] != key[name] for name in ("public_key", "not_before", "sign_until"))):
            sys.exit(f"{label}: the prepared record shortens the overlap of an installed proxy key")
    if new["issued_at"] > now + CLOCK_SKEW_SECONDS:
        sys.exit("DEMO_CUSTODY_RECORD_INVALID: the prepared record is from the future; check the clock")


def _key_of(trust, record, seed):
    """The record's proxy key that belongs to this seed, or None."""
    raw = trust.b64url_decode(seed, "custody proxy seed")
    if len(raw) != 32:
        sys.exit("DEMO_CUSTODY_SEED_MISMATCH: the proxy seed is not 32 bytes")
    # The private key goes through a pipe: never argv, never a temporary file.
    derived = subprocess.run(
        ["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
        input=trust.PRIVATE_KEY_PREFIX + raw, capture_output=True, check=False)
    if derived.returncode != 0 or not derived.stdout.startswith(trust.PUBLIC_KEY_PREFIX):
        sys.exit("DEMO_CUSTODY_SEED_MISMATCH: openssl cannot derive the proxy public key")
    public = trust.b64url(derived.stdout[len(trust.PUBLIC_KEY_PREFIX):])
    return next((item for item in record["body"]["proxy_keys"] if item["public_key"] == public), None)


def _check_seed(trust, record, seed, now):
    """The seed must be a key this record authorizes for this node's gateway right now."""
    body = record["body"]
    key = _key_of(trust, record, seed)
    if (key is None or key["proxy_id"] != PROXY_ID or body["node_id"] not in key["audiences"]
            or key["key_id"] in body["revoked_proxy_key_ids"]):
        sys.exit("DEMO_CUSTODY_SEED_MISMATCH: the prepared record does not authorize this proxy seed")
    # A retiring key is still authorized, but installing it would not move the signing deadline.
    if key["status"] != "active":
        sys.exit("DEMO_CUSTODY_SEED_MISMATCH: the seed belongs to a retiring key, not to the record's active key")
    if not key["not_before"] <= now + CLOCK_SKEW_SECONDS or now >= key["sign_until"]:
        sys.exit("DEMO_CUSTODY_KEY_EXPIRED: the prepared proxy key cannot sign now; prepare a new one")
    return key["sign_until"]


def _utc(seconds):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))


def _check_deadline(trust, installed, seed, following):
    """A rotation cannot be undone, so it must never bring the signing deadline nearer."""
    key = _key_of(trust, installed, seed)
    if key is None:
        sys.exit("DEMO_CUSTODY_SEED_MISMATCH: the installed record does not name the installed proxy seed")
    if following <= key["sign_until"]:
        sys.exit(f"DEMO_CUSTODY_DEADLINE_NOT_LATER: the prepared key signs until {_utc(following)}, the "
                 f"installed one until {_utc(key['sign_until'])}; prepare a successor with a longer validity")
    return key["sign_until"]


def _validate(state, owner, fragment, runtime, installed_bytes):
    """Return the prepared record bytes, its seed and both signing deadlines, or None when this pair
    is already installed."""
    values = _read_fragment(fragment)
    record_path = Path(values[RECORD])
    if not record_path.is_absolute():
        sys.exit("DEMO_CUSTODY_RECORD_INVALID: the record path must be absolute")
    record_bytes = _read_owned(record_path, RECORD_LIMIT, 0o022, "DEMO_CUSTODY_RECORD_INVALID")
    trust = _trust()
    now = int(time.time())
    try:
        installed, following = json.loads(installed_bytes), json.loads(record_bytes)
        body = following["body"]
        if (values[PUBLIC] != runtime[PUBLIC] or body["node_signing_public_key"] != runtime[PUBLIC]
                or body["node_id"] != owner["settings"]["DEMO_NODE_ID"]):
            sys.exit("DEMO_CUSTODY_PIN_MISMATCH: the prepared record belongs to another node identity")
        signed = trust.canonical_json({"domain": RECORD_DOMAIN, "body": body})
        if not trust.ed25519_verify(trust.b64url_decode(values[PUBLIC], "custody node key"), signed,
                                    trust.b64url_decode(following["signature"], "custody signature")):
            sys.exit("DEMO_CUSTODY_RECORD_INVALID: the node signature does not verify")
        if following != installed:
            _check_successor(installed, following, record_path, now)
        deadline = _check_seed(trust, following, values[SEED], now)
        previous = None if following == installed else _check_deadline(
            trust, installed, runtime[SEED], deadline)
    except (KeyError, TypeError, AttributeError, ValueError):
        sys.exit("DEMO_CUSTODY_RECORD_INVALID: malformed custody record")
    if following == installed:
        if values[SEED] != runtime[SEED]:
            sys.exit("DEMO_CUSTODY_SEED_MISMATCH: the installed record runs with another proxy seed")
        return None
    return record_bytes, values[SEED], previous, deadline


def _with_seed(runtime_text, seed):
    """Replace the proxy seed and its Compose alias; every other applied setting stays."""
    lines, replaced = [], set()
    for line in runtime_text.splitlines():
        key = line.split("=", 1)[0]
        if key in (SEED, COMPOSE_SEED):
            line = f"{key}={seed}"
            replaced.add(key)
        lines.append(line)
    if replaced != {SEED, COMPOSE_SEED}:
        sys.exit("DEMO_CUSTODY_NOT_INSTALLED: runtime.env carries no applied proxy seed; run up first")
    return ("\n".join(lines) + "\n").encode()


def pending(state):
    """The pending rotation transaction, or None."""
    marker = state / "transaction.pending"
    if not marker.exists():
        return None
    transaction = json.loads(marker.read_text())
    return transaction if transaction.get("command") == COMMAND else None


def _set_phase(config, state, transaction, phase):
    transaction["rotation"]["phase"] = phase
    config.atomic_json(state / "transaction.pending", transaction)


def _require(state):
    transaction = pending(state)
    if transaction is None:
        sys.exit("no custody rotation is pending")
    return transaction


def _publish(config, state, rotation, previous_snapshot):
    """Write the target owner and the marker. A resumed rotation gets a fresh snapshot reference,
    because the interrupted one may already have captured its own."""
    owner = json.loads((state / "owner.json").read_text())
    target = config.new_snapshot_reference(owner["settings"]["DEMO_VERSION"])
    config.atomic_json(state / "owner.json.pending", {
        **owner, "current_snapshot": target, "snapshot_history": [*owner["snapshot_history"][:-1], target]})
    config.atomic_json(state / "transaction.pending", {
        "command": COMMAND, "previous_snapshot": previous_snapshot, "target_snapshot": target,
        "rotation": rotation})


def _discard_staging(config, state):
    if not (state / STAGING).is_dir():
        return False
    shutil.rmtree(state / STAGING)
    config.fsync_directory(state)
    return True


def clean(config, state):
    """Remove the staged credentials of a run that died before it published its marker."""
    if (state / "transaction.pending").exists() or not (state / "owner.json").is_file():
        return
    if _discard_staging(config, state):
        print("removed leftover credential copies of a custody rotation that never started")


def check_space(state, listing):
    """Refuse while the node is untouched: the router writes at every start, so on a full volume
    neither record would start. The router volume is measured inside its container."""
    try:
        router = int(listing.splitlines()[-1].split()[3]) * 1024
    except (IndexError, ValueError):
        sys.exit("DEMO_CUSTODY_SPACE: cannot measure the free space of the router volume; "
                 "the router must be running before a rotation")
    disk = os.statvfs(state)
    for label, free in (("router volume", router), ("data directory", disk.f_bavail * disk.f_frsize)):
        if free < MIN_FREE_BYTES:
            sys.exit(f"DEMO_CUSTODY_SPACE: the {label} has {free >> 20} MiB free; "
                     f"a rotation needs {MIN_FREE_BYTES >> 20} MiB")


def router_refused(log):
    """Whether this router container ended only by refusing its custody record.

    Any other end says nothing about the record, which the router may already have stored.
    """
    ends = re.findall(r"^ramflux-router: (.*)$", log, re.MULTILINE)
    return bool(ends) and ROUTER_SERVING not in log and all(map(ROUTER_REFUSALS.fullmatch, ends))


def begin(config, state, fragment):
    """Start a rotation, or resume the pending one. Prints what the caller has to do:
    `forward` install and restart, `revert` put the previous pair back; otherwise nothing is left."""
    transaction = pending(state)
    if transaction is not None:
        rotation = transaction["rotation"]
        if fragment is not None:
            values = _read_fragment(fragment)
            record = _read_owned(Path(values[RECORD]), RECORD_LIMIT, 0o022, "DEMO_CUSTODY_RECORD_INVALID")
            if hashlib.sha256(record).hexdigest() != rotation["record_sha256"]:
                sys.exit("DEMO_CUSTODY_ROTATION_PENDING: another fragment is being installed; "
                         "rerun with that fragment, or run recover")
        if rotation["phase"] == "committed":
            # Only cleanup was left. Whether the pair was installed or put back is decided below.
            finish(config, state)
            return "cleaned" if fragment is None else begin(config, state, fragment)
        if fragment is None and rotation["phase"] == "staged":
            finish(config, state)
            return "cancelled"
        if fragment is None and rotation["phase"] == "reverting":
            return "revert"
        _publish(config, state, rotation, transaction["previous_snapshot"])
        return "forward"

    owner = json.loads((state / "owner.json").read_text())
    runtime = config.runtime_values(state)
    installed_path = state / INSTALLED_RECORD
    if not owner.get("current_snapshot") or not installed_path.is_file() or not all(
            runtime.get(key) for key in (PUBLIC, RECORD, SEED)):
        sys.exit("DEMO_CUSTODY_NOT_INSTALLED: rotation needs an applied custody record and seed; run up first")
    installed_bytes = installed_path.read_bytes()
    prepared = _validate(state, owner, fragment, runtime, installed_bytes)
    if prepared is None:
        return "installed"
    record_bytes, seed, old_deadline, new_deadline = prepared
    current = (state / "runtime.env").read_bytes()
    following = _with_seed(current.decode(), seed)
    # An earlier run may have died before it published its marker.
    _discard_staging(config, state)
    staging = state / STAGING
    for name, content in (("previous/node-record.json", installed_bytes), ("previous/runtime.env", current),
                          ("next/node-record.json", record_bytes), ("next/runtime.env", following)):
        config.atomic_bytes(staging / name, content)
    _publish(config, state, {
        "phase": "staged", "from_epoch": _epoch(json.loads(installed_bytes)),
        "to_epoch": _epoch(json.loads(record_bytes)),
        "from_deadline": _utc(old_deadline), "to_deadline": _utc(new_deadline),
        "record_sha256": hashlib.sha256(record_bytes).hexdigest(),
    }, owner["current_snapshot"])
    return "forward"


def _install(config, state, source):
    # Record first: the new record still authorizes the old proxy key, so a node that restarts
    # between the two writes keeps a matching pair. The reverse order would not.
    directory = state / STAGING / source
    names = [(INSTALLED_RECORD, "node-record.json", 0o644), ("runtime.env", "runtime.env", 0o600)]
    for target, name, mode in names if source == "next" else reversed(names):
        config.atomic_bytes(state / target, (directory / name).read_bytes(), mode=mode)


def apply(config, state):
    transaction = _require(state)
    if transaction["rotation"]["phase"] != "accepted":
        _set_phase(config, state, transaction, "applying")
    _install(config, state, "next")


def accepted(config, state):
    _set_phase(config, state, _require(state), "accepted")


def revert(config, state):
    transaction = _require(state)
    if transaction["rotation"]["phase"] not in ("applying", "reverting"):
        sys.exit("the router already accepted the new custody record; a rotation cannot be undone")
    _set_phase(config, state, transaction, "reverting")
    _install(config, state, "previous")


def finish(config, state):
    """Remove the staged seeds, then the marker. Every step may be repeated."""
    transaction = _require(state)
    if transaction["rotation"]["phase"] != "committed":
        _set_phase(config, state, transaction, "committed")
    _discard_staging(config, state)
    config.durable_unlink(state / "owner.json.pending")
    config.durable_unlink(state / "transaction.pending")


def check_gateway(state, inspection):
    """The recreated gateway must hold the applied seed. Values are compared, never printed."""
    containers = json.loads(inspection)
    expected = dict(line.split("=", 1) for line in (state / "runtime.env").read_text().splitlines()
                    if "=" in line)[SEED]
    environment = (containers[0].get("Config") or {}).get("Env") or [] if len(containers) == 1 else []
    if f"{SEED}={expected}" not in environment:
        sys.exit("the running gateway does not hold the applied custody proxy seed")


def facts(state):
    """Both epochs and signing deadlines of the pending rotation, for the operator messages."""
    rotation = _require(state)["rotation"]
    return " ".join(str(rotation[key]) for key in ("from_epoch", "to_epoch", "from_deadline", "to_deadline"))


def _record_facts(path):
    try:
        body = json.loads(path.read_bytes())["body"]
        return body["node_id"], body["node_signing_public_key"], int(body["epoch"])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def superseding(state, snapshot):
    """Installed (record, seed) when it is newer than a snapshot's, else None.

    The router refuses a record older than the newest epoch it accepted, so a version rollback
    across a rotation has to keep the installed pair.
    """
    installed, restored = (_record_facts(root / INSTALLED_RECORD) for root in (state, snapshot))
    if not installed or not restored or installed[:2] != restored[:2] or installed[2] <= restored[2]:
        return None
    values = dict(line.split("=", 1) for line in (state / "runtime.env").read_text().splitlines()
                  if "=" in line)
    return (state / INSTALLED_RECORD).read_bytes(), values[SEED]


def keep(config, state, pair):
    record, seed = pair
    runtime = state / "runtime.env"
    config.atomic_bytes(state / INSTALLED_RECORD, record, mode=0o644)
    config.atomic_bytes(runtime, _with_seed(runtime.read_text(), seed))
