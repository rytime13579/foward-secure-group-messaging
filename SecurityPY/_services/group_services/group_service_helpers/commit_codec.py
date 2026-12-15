from hashlib import sha256
from json import dumps


from ...signatures import verify_ed25519
from ....models.group_models.group_policy import GroupPolicy, require_committer, require_policy
from ....models.group_models.managed_group_state import ManagedGroupState
from ....models.key_models.key_package import PublicKeyPackage
from ....models.key_models.protocols.commit import Commit, SignedCommit
from ....models.key_models.protocols.proposal import _require_payload

__all__ = ["_genesis_transcript_hash", "_encode_context", "_encode_body"]


def _genesis_transcript_hash(
    group_id: str, title: str, leaf_public_key: bytes, signing_public_key: bytes, policy: GroupPolicy = "legacy",
) -> bytes:
    """Hash the canonical founder state at the start of the transcript."""
    fields = [group_id, title, leaf_public_key.hex(), signing_public_key.hex()]
    if require_policy(policy) == "equal-member":
        genesis = _encode(["6200 genesis v2", *fields, policy])
    else:
        genesis = _encode(["6200 genesis v1", *fields])
    return sha256(genesis).digest()


def _encode_context(state: ManagedGroupState) -> bytes:
    """Return canonical context bytes for the managed state’s group ID, epoch and prior transcript hash."""
    return encode_commit_context(state.group_id, state.epoch, state.transcript_hash, state.policy)


def encode_commit_context(group_id: str, epoch: int, transcript_hash: bytes, policy: GroupPolicy) -> bytes:
    fields = [group_id, epoch, transcript_hash.hex()]
    if require_policy(policy) == "equal-member":
        return _encode(["6200 commit v2", *fields, policy])
    return _encode(["6200 commit v1", *fields])


def _encode_body(
    context: bytes,
    commit: Commit,
    invitee: PublicKeyPackage | None = None,
) -> bytes:
    """Return canonical bytes for the context and membership Commit, checking any supplied invitee package against the proposal."""
    if len(commit.proposals) != 1:
        raise ValueError("A membership Commit requires exactly one proposal.")

    proposal = commit.proposals[0]
    if (
        proposal.group_id != commit.group_id
        or proposal.epoch != commit.epoch
        or proposal.sender_leaf_index != commit.sender_leaf_index
    ):
        raise ValueError("Proposal group, epoch, or sender differs from the Commit.")

    payload = _require_payload(proposal)
    payload_fields: list[str | int | tuple[int, ...]]
    if isinstance(payload, PublicKeyPackage):
        if invitee is not None and invitee != payload:
            raise ValueError("The invitee argument differs from the Add proposal.")
        payload_fields = [
            payload.serialize_unsigned().hex(),
            payload.signature.hex(),
        ]
    else:
        if invitee is not None:
            raise ValueError("Only an Add Commit can carry an invitee argument.")
        # Rotate carries no membership payload; its action is signed below.
        payload_fields = [] if payload is None else [payload]

    path = commit.update_path
    nodes = [
        [
            node.node_index,
            node.public_key.hex(),
            {
                str(index): ciphertext.hex()
                for index, ciphertext in node.encrypted_path_secrets.items()
            },
        ]
        for node in path.nodes
    ]
    return _encode([
        context.hex(),
        commit.sender_leaf_index,
        proposal.action,
        *payload_fields,
        path.leaf_public_key.hex(),
        nodes,
    ])


def verify_commit_signature(context: bytes, commit: SignedCommit, signing_key: bytes, policy: GroupPolicy) -> bytes:
    """Verify the signed action and return the canonical body used by the epoch key schedule."""
    if (type(commit.sender_leaf_index) is not int or not 0 <= commit.sender_leaf_index <= 2**53 - 1
            or type(commit.epoch) is not int or not 0 <= commit.epoch <= 2**53 - 1
            or len(commit.confirmation_tag) != 32):
        raise ValueError("Invalid Commit sender, epoch, or confirmation tag.")
    body = _encode_body(context, commit)
    verify_ed25519(signing_key, commit.signature, body + commit.confirmation_tag)
    proposal = commit.proposals[0]
    require_committer(policy, commit.sender_leaf_index, proposal.action, proposal.target_leaf_index)
    return body


def _encode(value: object) -> bytes:
    """Return the supplied JSON-serializable value as compact UTF-8 JSON bytes with sorted object keys."""
    return dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
