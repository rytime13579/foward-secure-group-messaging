"""Encode and decode the membership artifacts carried by the chat service."""

from json import dumps, loads
from typing import cast

from .models.key_models.key_package import PublicKeyPackage
from .models.key_models.protocols.commit import SignedCommit
from .models.key_models.protocols.proposal import Proposal, UpdatePath, UpdatePathNode
from .models.key_models.protocols.welcome import Welcome


def _encode(document: object) -> bytes:
    return dumps(document, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _unique_object(entries: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(entries)
    if len(result) != len(entries):
        raise ValueError("Duplicate membership field.")
    return result


def _document(blob: bytes, versions: tuple[int, ...] = (1,)) -> dict[str, object]:
    try:
        data = _object(cast(object, loads(blob.decode("utf-8"), object_pairs_hook=_unique_object)))
        if _index(data.get("version")) in versions:
            return data
    except (ValueError, RecursionError):
        pass
    raise ValueError("Invalid or unsupported membership encoding.")


def _object(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ValueError("Invalid membership object.")
    return cast(dict[str, object], value)


def _array(value: object) -> list[object]:
    if not isinstance(value, list):
        raise ValueError("Invalid membership array.")
    return cast(list[object], value)


def _string(value: object) -> str:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError("Invalid membership text.")
    return value


def _index(value: object) -> int:
    if type(value) is not int or not 0 <= value <= 2**53 - 1:
        raise ValueError("Invalid membership index.")
    return value


def _binary(value: object, *, length: int | None = None, empty: bool = False) -> bytes:
    if isinstance(value, str):
        try:
            decoded = bytes.fromhex(value)
        except ValueError:
            pass
        else:
            if empty and value == "":
                return b""
            if decoded and decoded.hex() == value and (length is None or len(decoded) == length):
                return decoded
    raise ValueError("Invalid membership key or payload encoding.")


def _field(data: dict[str, object], key: str) -> object:
    if key not in data:
        raise ValueError("Missing membership field.")
    return data[key]


def _binary_fields(data: dict[str, object], names: tuple[str, ...]) -> tuple[bytes, ...]:
    return tuple(_binary(_field(data, name)) for name in names)


def encode_commit(commit: SignedCommit) -> bytes:
    proposal, = commit.proposals
    package = proposal.invitee
    return _encode({
        "version": 1, "group_id": commit.group_id, "epoch": commit.epoch,
        "sender": commit.sender_leaf_index, "action": proposal.action, "target": proposal.target_leaf_index,
        "package": None if package is None else {
            "id": package.package_id, "credential": package.credential.hex(),
            "init": package.init_public_key.hex(), "leaf": package.leaf_public_key.hex(),
            "signing": package.signing_public_key.hex(), "signature": package.signature.hex(),
        },
        "leaf": commit.update_path.leaf_public_key.hex(),
        "nodes": [
            {"index": node.node_index, "key": node.public_key.hex(),
             "encrypted": [[i, secret.hex()] for i, secret in node.encrypted_path_secrets.items()]}
            for node in commit.update_path.nodes
        ],
        "tag": commit.confirmation_tag.hex(), "signature": commit.signature.hex(),
    })


def decode_commit(blob: bytes) -> SignedCommit:
    data = _document(blob)
    group_id, epoch, sender = _string(data.get("group_id")), _index(data.get("epoch")), _index(data.get("sender"))
    action, stored = data.get("action"), data.get("package")
    package = None
    if stored is not None:
        public = _object(stored)
        credential, init, leaf, signing, signature = _binary_fields(public, ("credential", "init", "leaf", "signing", "signature"))
        package = PublicKeyPackage(_string(public.get("id")), credential, init, leaf, signing, signature)
    target = data.get("target")
    if action not in ("add", "remove", "rotate"):
        raise ValueError("Unsupported membership commit action.")
    targets = tuple(_index(item) for item in _array(data.get("target"))) if isinstance(target, list) else (
        None if target is None else _index(target)
    )
    proposal = Proposal(group_id, epoch, sender, action, package, targets)
    nodes: list[UpdatePathNode] = []
    for item in _array(data.get("nodes")):
        node = _object(item)
        encrypted: dict[int, bytes] = {}
        for entry in _array(node.get("encrypted")):
            pair = _array(entry)
            if len(pair) != 2 or _index(pair[0]) in encrypted:
                raise ValueError("Invalid encrypted path entries.")
            encrypted[_index(pair[0])] = _binary(pair[1])
        nodes.append(UpdatePathNode(_index(node.get("index")), _binary(node.get("key"), length=32), encrypted))
    return SignedCommit(
        group_id, epoch, sender, [proposal], UpdatePath(_binary(data.get("leaf"), length=32), nodes),
        _binary(data.get("tag"), length=32), _binary(data.get("signature"), length=64),
    )


def encode_welcome(welcome: Welcome) -> bytes:
    return _encode({
        "version": 1, "package_id": welcome.package_id, "secrets": welcome.encrypted_group_secrets.hex(),
        "info": welcome.encrypted_group_info.hex(),
    })


def decode_welcome(blob: bytes) -> Welcome:
    data = _document(blob)
    return Welcome(_string(data.get("package_id")), _binary(data.get("secrets")), _binary(data.get("info")))
