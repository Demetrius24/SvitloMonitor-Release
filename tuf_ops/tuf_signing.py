"""Offline signing and narrowly scoped timestamp renewal for Svitlo Monitor."""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timedelta, timezone
from getpass import getpass
import json
import os
from pathlib import Path
import tempfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from securesystemslib.signer import CryptoSigner, SSlibKey
from tuf.api.exceptions import RepositoryError
from tuf.api.metadata import Metadata, MetaFile, Root, Snapshot, TargetFile, Targets, Timestamp

_ROLES = ("root", "targets", "snapshot", "timestamp")
_DAYS = {"root": 365, "targets": 90, "snapshot": 30, "timestamp": 7}
_REPOSITORY = Path(__file__).resolve().parents[1]


def _expiry(role):
    return datetime.now(timezone.utc) + timedelta(days=_DAYS[role])


def _exclusive(path, data, *, private=False):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags, 0o600 if private else 0o644), "wb") as output:
        output.write(data)
        output.flush()
        os.fsync(output.fileno())


def _private_path(path):
    resolved = path.resolve()
    if resolved.is_relative_to(_REPOSITORY):
        raise ValueError("Private keys require protected storage outside the source checkout")
    return resolved


def _encrypted_signer(pem, password):
    if not password or not pem.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"):
        raise ValueError("An encrypted PKCS#8 Ed25519 key and password are required")
    key = serialization.load_pem_private_key(pem, password)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Only Ed25519 keys are supported")
    return CryptoSigner(key)


def _signer(path):
    return _encrypted_signer(_private_path(path).read_bytes(), getpass("Key password: ").encode())


def generate_key(path, public_path):
    path = _private_path(path)
    if public_path.exists():
        raise FileExistsError(public_path)
    password = getpass("New key password: ")
    if len(password) < 12 or password != getpass("Repeat key password: "):
        raise ValueError("Use matching passwords of at least 12 characters")
    private = Ed25519PrivateKey.generate()
    pem = private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password.encode()),
    )
    public = CryptoSigner(private).public_key
    _exclusive(path, pem, private=True)
    _exclusive(public_path, json.dumps({public.keyid: public.to_dict()}, indent=2).encode() + b"\n")


def _public(path):
    keys = json.loads(path.read_bytes())
    if not isinstance(keys, dict) or len(keys) != 1:
        raise ValueError("Expected one public key")
    keyid, value = next(iter(keys.items()))
    key = SSlibKey.from_dict(keyid, value)
    if key.keytype != "ed25519" or key.scheme != "ed25519":
        raise ValueError("Only Ed25519 public keys are supported")
    material = Ed25519PublicKey.from_public_bytes(bytes.fromhex(key.keyval["public"]))
    if SSlibKey.from_crypto(material).keyid != keyid:
        raise ValueError("Public key identifier mismatch")
    return key


def _load(path, payload):
    metadata = Metadata.from_bytes(path.read_bytes())
    if not isinstance(metadata.signed, payload):
        raise ValueError(f"Unexpected metadata type: {path.name}")
    return metadata


def _verify_root_policy(root):
    ids = [key for role in _ROLES for key in root.roles[role].keyids]
    expected = {"root": (3, 2), "targets": (1, 1), "snapshot": (1, 1), "timestamp": (1, 1)}
    if (not root.consistent_snapshot or set(root.roles) != set(expected)
            or any((len(root.roles[role].keyids), root.roles[role].threshold) != policy
                   for role, policy in expected.items())
            or set(ids) != set(root.keys) or len(ids) != len(set(ids))
            or any((key.keytype, key.scheme) != ("ed25519", "ed25519") for key in root.keys.values())):
        raise ValueError("Invalid production root role policy")


def _verified_root(path, *, active=True):
    root = _load(path, Root)
    _verify_root_policy(root.signed)
    root.verify_delegate("root", root)
    if active and root.signed.is_expired():
        raise ValueError("Production root has expired")
    return root


def verify_root_chain(directory, initial, current):
    root = _verified_root(initial, active=False)
    if root.signed.version != 1:
        raise ValueError("Expected independently approved root version 1")
    if current.signed.version != _highest(directory, Root):
        raise ValueError("Selected root is not the latest published root")
    for version in range(2, current.signed.version + 1):
        updated = _verified_root(directory / f"{version}.root.json", active=False)
        if updated.signed.version != version:
            raise ValueError("Root chain is not sequential")
        root.verify_delegate("root", updated)
        root = updated
    if root.to_bytes() != current.to_bytes():
        raise ValueError("Current root differs from the verified sequential chain")


def draft_root(output, public_paths, previous=None):
    version = 1 if previous is None else _verified_root(previous, active=False).signed.version + 1
    root = Root(version=version, expires=_expiry("root"), consistent_snapshot=True)
    root.roles["root"].threshold = 2
    for role, paths in public_paths.items():
        for path in paths:
            root.add_key(_public(path), role)
    _verify_root_policy(root)
    _exclusive(output, Metadata(root).to_bytes())


def sign_root(draft, output, signer, previous=None):
    root = _load(draft, Root)
    _verify_root_policy(root.signed)
    allowed = set(root.signed.roles["root"].keyids)
    if previous is not None:
        allowed.update(_verified_root(previous, active=False).signed.roles["root"].keyids)
    if signer.public_key.keyid not in allowed:
        raise ValueError("Key is outside the old and new root roles")
    root.sign(signer, append=True)
    _exclusive(output, root.to_bytes())


def publish_root(draft, directory, previous=None):
    root = _verified_root(draft)
    if previous is None:
        if root.signed.version != 1:
            raise ValueError("Initial root must be version 1")
    else:
        old = _verified_root(previous, active=False)
        if root.signed.version != old.signed.version + 1:
            raise ValueError("Root rotation must advance by exactly one")
        old.verify_delegate("root", root)
    _exclusive(directory / f"{root.signed.version}.root.json", draft.read_bytes())


def _sign_role(root, signer, payload):
    if signer.public_key.keyid not in root.signed.roles[payload.type].keyids:
        raise ValueError(f"Key is not authorized for {payload.type}")
    result = Metadata(payload)
    result.sign(signer)
    root.verify_delegate(payload.type, result)
    return result.to_bytes()


def _version(path, payload):
    number = _load(path, payload).signed.version
    if path.name != f"{number}.{payload.type}.json":
        raise ValueError(f"Metadata filename disagrees with signed version: {path.name}")
    return number


def _highest(directory, payload):
    return max((_version(path, payload) for path in directory.glob(f"*.{payload.type}.json")), default=0)


def sign_targets(directory, root, signer, entries, withdrawals, previous=None, previous_root=None):
    from svitlo_monitor.update_checker import StableRelease
    from svitlo_monitor.update_tuf import UpdateAuthorizationError, _bind_target

    version = _highest(directory, Targets)
    targets = {}
    if version:
        if previous is None or _version(previous, Targets) != version:
            raise ValueError("Supply the latest signed targets as --previous")
        earlier = _load(previous, Targets)
        (previous_root or root).verify_delegate("targets", earlier)
        targets = dict(earlier.signed.targets)
    for entry in entries:
        raw = json.loads(entry.read_bytes())
        if len(raw) != 1:
            raise ValueError("Expected one release authorization per entry")
        (name, value), = raw.items()
        if not isinstance(value, dict):
            raise ValueError("Invalid release target")
        target = TargetFile.from_dict(value, name)
        custom = target.unrecognized_fields["custom"]
        version_string = custom["version"]
        release = StableRelease(version_string, custom["tag"], "", "", "", custom["url"], target.length)
        try:
            _bind_target(target, release, version_string, version_string, working=True)
        except UpdateAuthorizationError as exc:
            raise ValueError("Release target does not match the production client contract") from exc
        if name in targets and targets[name].to_dict() != target.to_dict():
            raise ValueError("A released version cannot be rebound to different bytes")
        for path in directory.glob("*.targets.json"):
            historical = _load(path, Targets).signed.targets.get(name)
            if historical is not None and historical.to_dict() != target.to_dict():
                raise ValueError("A historical release cannot be rebound to different bytes")
        targets[name] = target
    for name in withdrawals:
        del targets[name]
    data = _sign_role(root, signer, Targets(version=version + 1, expires=_expiry("targets"), targets=targets))
    _exclusive(directory / f"{version + 1}.targets.json", data)


def sign_snapshot(directory, root, signer, targets_path):
    version = _highest(directory, Snapshot) + 1
    targets = _load(targets_path, Targets)
    number = _version(targets_path, Targets)
    if number != _highest(directory, Targets) or targets.signed.is_expired():
        raise ValueError("Latest unexpired targets metadata is required")
    root.verify_delegate("targets", targets)
    payload = Snapshot(version=version, expires=_expiry("snapshot"), meta={
        "targets.json": MetaFile.from_data(number, targets_path.read_bytes(), ["sha256"]),
    })
    _exclusive(directory / f"{version}.snapshot.json", _sign_role(root, signer, payload))


def refresh_timestamp(directory, root, signer, snapshot_path, previous_root=None):
    snapshot_data = snapshot_path.read_bytes()
    snapshot = Metadata.from_bytes(snapshot_data)
    snapshot_version = _version(snapshot_path, Snapshot)
    if snapshot_version != _highest(directory, Snapshot) or snapshot.signed.is_expired():
        raise ValueError("Latest unexpired snapshot metadata is required")
    root.verify_delegate("snapshot", snapshot)
    descriptor = snapshot.signed.meta["targets.json"]
    if descriptor.version != _highest(directory, Targets):
        raise ValueError("Snapshot does not include the latest targets metadata")
    targets_data = (directory / f"{descriptor.version}.targets.json").read_bytes()
    descriptor.verify_length_and_hashes(targets_data)
    targets = Metadata.from_bytes(targets_data)
    root.verify_delegate("targets", targets)
    if targets.signed.version != descriptor.version or targets.signed.is_expired():
        raise ValueError("Snapshot targets version or expiry mismatch")
    filename = directory / "timestamp.json"
    version = 0
    if filename.exists():
        old = _load(filename, Timestamp)
        (previous_root or root).verify_delegate("timestamp", old)
        if snapshot_version < old.signed.snapshot_meta.version:
            raise ValueError("Refusing to repoint timestamp to an older snapshot")
        version = old.signed.version
    payload = Timestamp(version=version + 1, expires=_expiry("timestamp"),
                        snapshot_meta=MetaFile.from_data(snapshot_version, snapshot_data, ["sha256"]))
    data = _sign_role(root, signer, payload)
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as output:
        temporary = Path(output.name)
        output.write(data)
        output.flush()
        os.fsync(output.fileno())
    try:
        temporary.replace(filename)
    finally:
        temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    key = commands.add_parser("keygen")
    key.add_argument("private", type=Path)
    key.add_argument("public", type=Path)
    draft = commands.add_parser("draft-root")
    draft.add_argument("output", type=Path)
    draft.add_argument("--previous", type=Path)
    for role in _ROLES:
        draft.add_argument(f"--{role}", type=Path, action="append", required=True)
    sign = commands.add_parser("sign-root")
    sign.add_argument("draft", type=Path)
    sign.add_argument("output", type=Path)
    sign.add_argument("--key", type=Path, required=True)
    sign.add_argument("--previous", type=Path)
    publish = commands.add_parser("publish-root")
    publish.add_argument("draft", type=Path)
    publish.add_argument("directory", type=Path)
    publish.add_argument("--previous", type=Path)
    export = commands.add_parser("export-bootstrap")
    export.add_argument("root", type=Path)
    export.add_argument("output", type=Path)
    targets = commands.add_parser("sign-targets")
    snapshot = commands.add_parser("sign-snapshot")
    timestamp = commands.add_parser("refresh-timestamp")
    for command in (targets, snapshot, timestamp):
        command.add_argument("directory", type=Path)
        command.add_argument("--root", type=Path, required=True)
        command.add_argument("--key", type=Path, required=command is not timestamp)
    targets.add_argument("--entry", type=Path, action="append", default=[])
    targets.add_argument("--withdraw", action="append", default=[])
    targets.add_argument("--previous", type=Path)
    targets.add_argument("--previous-root", type=Path)
    snapshot.add_argument("--targets", type=Path, required=True)
    timestamp.add_argument("--snapshot", type=Path, required=True)
    timestamp.add_argument("--previous-root", type=Path)
    timestamp.add_argument("--initial-root", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "keygen":
            generate_key(args.private, args.public)
        elif args.command == "draft-root":
            draft_root(args.output, {role: getattr(args, role) for role in _ROLES}, args.previous)
        elif args.command == "sign-root":
            sign_root(args.draft, args.output, _signer(args.key), args.previous)
        elif args.command == "publish-root":
            publish_root(args.draft, args.directory, args.previous)
        elif args.command == "export-bootstrap":
            if _verified_root(args.root).signed.version != 1:
                raise ValueError("Initial build requires a threshold-signed version 1 root")
            _exclusive(args.output, f"ROOT: bytes | None = {args.root.read_bytes()!r}\n".encode("ascii"))
        else:
            root = _verified_root(args.root)
            if args.command == "sign-targets":
                old_root = _verified_root(args.previous_root, active=False) if args.previous_root else None
                sign_targets(args.directory, root, _signer(args.key), args.entry, args.withdraw,
                             args.previous, old_root)
            elif args.command == "sign-snapshot":
                sign_snapshot(args.directory, root, _signer(args.key), args.targets)
            else:
                old_root = _verified_root(args.previous_root, active=False) if args.previous_root else None
                if args.initial_root:
                    verify_root_chain(args.directory, args.initial_root, root)
                elif not args.key:
                    raise ValueError("Automation requires an independently approved initial root")
                signer = _signer(args.key) if args.key else _encrypted_signer(
                    base64.b64decode(os.environ["SVITLO_TIMESTAMP_KEY"], validate=True),
                    os.environ["SVITLO_TIMESTAMP_PASSWORD"].encode(),
                )
                refresh_timestamp(args.directory, root, signer, args.snapshot, old_root)
    except (OSError, ValueError, KeyError, TypeError, RepositoryError) as exc:
        parser.exit(1, f"TUF operation refused ({type(exc).__name__}).\n")


if __name__ == "__main__":
    main()
