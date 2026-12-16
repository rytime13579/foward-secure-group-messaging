# Python Security API

Import the supported API from the package root.

| Purpose | Exports |
| --- | --- |
| Client and server operations | `ClientSecurity`, `ServerSecurity` |
| [Signed WebRTC signaling](../docs/voice-frontend.md#signed-signaling) | `VoiceContext`, `VoiceSignal`, `voice_connection_id`, `voice_signing_bytes`, `ClientSecurity.sign_voice_signal`, `verify_voice_signal` |
| Identity and key packages | `TrustedIdentity`, `PublicKeyPackage`, `PrivateKeyPackage`, `GeneratedKeyPackage` |
| Protocol envelopes | `ApplicationMessage`, `SignedCommit`, `Proposal`, `UpdatePath`, `UpdatePathNode`, `Welcome` |
| Operation results | `AddMemberResult`, `RemoveMemberResult`, `EpochRotationResult`, `StagedCommit`, `EncryptedMessage`, `DecryptedMessage`, `MissingSenderGeneration` |
| State and persistence | `ManagedGroupState`, `GroupPolicy`, `EpochSecrets`, `SenderRatchet`, `RatchetTree`, `TreeNode`, `encode_epoch_zero`, `decode_epoch_zero` |
| Rotation limit shared with the server | `EPOCH_MESSAGE_LIMIT` |

## Python client example

The client backend constructs the fa?ade with the enrolled device identity.
The chat service uses the returned envelope and ratchet state together.

```python
from SecurityPY import ClientSecurity

security = ClientSecurity(profile.id, profile.display_name, signing_private_key)
group = security.create_group(group_id, title)
# After the membership flow establishes an epoch, send using its current state.
outgoing = security.encrypt_message(current_group, "Hello")
# Persist outgoing.state and outgoing.envelope together before delivery.
```

## FastAPI example

The directory adapter constructs a `PublicKeyPackage` from the request.
The directory and invitation services supply the expected user ID and
pinned raw Ed25519 public key. The API layer maps an invalid package to
its existing HTTP error.

```python
from SecurityPY import PublicKeyPackage, ServerSecurity

package = PublicKeyPackage(
    payload.package_id,
    payload.credential,
    payload.init_public_key,
    payload.leaf_public_key,
    payload.signing_public_key,
    payload.signature,
)
if not ServerSecurity.verify_key_package(
    package, expected_user_id=user_id, expected_signing_key=signing_key,
):
    raise InvalidPackage("Package failed identity or signature verification")
```

Registration challenge signature verification lives in
`Server/services/registration.py`.

## Client operations and state ownership

Construct `ClientSecurity` with the device's user ID, display name, and raw
Ed25519 private key. `generate_key_packages` returns public and private pairs
for the caller to persist separately. `create_group` binds the supplied
group ID and equal-member policy to the genesis transcript. `join_group`
opens a Welcome with the private package and the trusted identity of the
device that signed the Add. Existing snapshots and Welcomes retain the
legacy policy and transcript format.

An active device in an equal-member group can Add, Remove a different
device, or Rotate. Removing a device preserves the other leaf indices and
excludes the removed leaf from new epoch keys. `verify_removal` authenticates
a signed Remove addressed to the local leaf so it can retire its state.
Add, Remove, and Rotate return the signed Commit and the committer's next
state. Add also returns the Welcome. The application stages the
serialized publication and next state in SQLite before publishing over HTTP.
Continuing members drain the closed epoch before calling `process_commit`.
`merge_commit` consumes that transition once and returns the next state if
the current group ID, epoch, transcript, local leaf, and message progress
still match. The application persists the result using SQLite's previous-epoch
and delivery-ID checks, then acknowledges delivery. It can process the Commit
again from the persisted state if the database transaction fails.

`encrypt_message` and `decrypt_message` return the payload result with a new
ratchet snapshot. The caller persists that snapshot with the matching
ciphertext envelope or received message. An outgoing retry reads the stored
envelope and reuses its message ID. The façade has no HTTP or SQLite
dependencies and the application retains archive catch-up and notifications.

`verify_key_package` is also public on the client because invitation retries
check the saved package against the local identity, and membership validates
directory bindings before applying a Commit. The `signing_public_key`
property lets application storage checks validate the local leaf. The active
client generates packages on acceptance and has no standalone replenishment
caller.

The server's archive and group roster services use the same
`EPOCH_MESSAGE_LIMIT` as the client state. The limit is seven messages.

## Attachments

Use `AttachmentEncryptor` for individual chunks or `encrypt_attachment` for bounded binary streams. Recipients use `parse_attachment_descriptor` and `decrypt_attachment_chunk` or `decrypt_attachment`. The [attachment format](ATTACHMENT_FORMAT.md) defines the wire bytes, staging workflow, and interoperability tests.

For callers that already process multipart data, `encrypt_attachment_chunks` accepts an iterable of plaintext chunks and `decrypt_attachment_parts` accepts an iterable of ciphertext parts. Each sink receives a one-based part number. Keep decrypted output only after the operation returns successfully.
