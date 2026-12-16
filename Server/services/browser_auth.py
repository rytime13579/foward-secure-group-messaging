from datetime import UTC, datetime, timedelta
from hashlib import scrypt, sha256
from hmac import compare_digest, digest
from secrets import token_bytes, token_urlsafe
from typing import Literal
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1, EllipticCurvePublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import HTTPException, Request
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..models import BrowserAccount, BrowserDevice, BrowserLoginRequest, BrowserSession, HistoryBackup, User
from ..models.api_credential import digest_api_token
from ..schemas.browser_identity import (
    ApprovedLoginHistory, BrowserSessionView, Credentials, DeviceEnrollmentProof, DeviceProof, GroupApprovalProof,
    LoginDecision, LoginRequestView, PendingLoginView,
)
from ..schemas.history_pairing import PairingEnvelope
from ..schemas.public_key_package import encode_binary
from .voice_cleanup import revoke_participation
from .delivery_retention import lock_revocation, release_revoked_device
from .device_names import device_names, record_device_names
from .group_access import cancel_device_joins, is_approved
from .live_updates import account_topic, notify, notify_devices, notify_revocation

COOKIE = "__Host-chat-session"
_DEVICE_LABEL = b"6200 browser device v1\x00"
_APPROVAL_LABEL = b"6200 browser group approval v1\x00"
_ROOT_SETUP_LABEL = b"6200 browser root setup v1\x00"
_LOGIN_DECISION_LABEL = b"6200 browser login decision v1\x00"
_LOGIN_EXCHANGE_LABEL = b"6200 browser login exchange v1\x00"
PREFLIGHT_SECONDS = 600
_LOGIN_SECONDS = 300
_MAX_CODE_ATTEMPTS = 5


def now() -> datetime:
    return datetime.now(UTC)


def require_same_origin(request: Request) -> None:
    origin = get_settings().browser_origin
    if origin is None or request.headers.get("Origin") != origin or request.headers.get("X-Chat-CSRF") != "1":
        raise HTTPException(403, "Browser request origin is not allowed")


def _password_hash(password: str, salt: bytes) -> bytes:
    return scrypt(password.encode("utf-8"), salt=salt, n=2**15, r=8, p=3, maxmem=64 * 1024 * 1024)


def _rotate(session: BrowserSession, seconds: int | None = None) -> str:
    token = token_urlsafe(32)
    session.token_digest = digest_api_token(token)
    session.expires_at = now() + timedelta(seconds=seconds if seconds is not None else get_settings().browser_session_seconds)
    return token


def create_session(db: Session, data: Credentials, previous: str | None, *, register: bool) -> tuple[BrowserSessionView, str]:
    if register and not get_settings().public_signup_enabled:
        raise HTTPException(404, "Public signup is disabled")
    password = data.password.get_secret_value()
    with db.begin():
        if register:
            salt = token_bytes(16)
            account = BrowserAccount(account_id=uuid4(), username=data.username, password_salt=salt,
                                     password_hash=_password_hash(password, salt), group_bootstrap=True)
            db.add(account)
            try:
                db.flush()
            except IntegrityError:
                raise HTTPException(409, "Username is already registered") from None
        else:
            account = db.scalar(select(BrowserAccount).where(BrowserAccount.username == data.username))
            candidate = _password_hash(password, account.password_salt if account is not None else bytes(16))
            if account is None or not compare_digest(candidate, account.password_hash):
                raise HTTPException(401, "Invalid username or password")
        if previous:
            discard_session(db, previous)
        session = BrowserSession(session_id=uuid4(), account_id=account.account_id, device_id=None,
                                 signup_bootstrap=register)
        token = _rotate(session, PREFLIGHT_SECONDS)
        db.add(session)
        return view(session, account.username), token


def find_session(db: Session, token: str | None, *, lock: bool = False) -> BrowserSession | None:
    if get_settings().browser_origin is None or not token:
        return None
    query = select(BrowserSession).where(
        BrowserSession.token_digest == digest_api_token(token), BrowserSession.expires_at > now(),
    )
    session = db.scalar(query.with_for_update() if lock else query)
    if session is not None and session.device_id is not None:
        device = db.get(BrowserDevice, session.device_id)
        if device is None or device.revoked_at is not None:
            return None
    return session


def require_session(db: Session, token: str | None, *, lock: bool = False, allow_unbound: bool = False) -> BrowserSession:
    session = find_session(db, token, lock=lock)
    if session is None:
        raise HTTPException(401, "Browser session expired or invalid")
    if not allow_unbound and session.device_id is None:
        raise HTTPException(403, "Complete browser sign-in first")
    return session


def _challenge(session: BrowserSession) -> bytes:
    return sha256(_DEVICE_LABEL + session.token_digest).digest()


def view(session: BrowserSession, username: str, pending: PendingLoginView | None = None) -> BrowserSessionView:
    return BrowserSessionView(account_id=session.account_id, username=username, device_id=session.device_id,
                              device_challenge=encode_binary(_challenge(session)), pending_login=pending)


def _verify(key: bytes, signature: bytes, message: bytes, error: str) -> None:
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
    except (InvalidSignature, ValueError):
        raise HTTPException(403, error) from None


def _validate_history_key(key: bytes) -> None:
    try:
        _ = EllipticCurvePublicKey.from_encoded_point(SECP256R1(), key)
    except ValueError:
        raise HTTPException(422, "Invalid history pairing key") from None


def _root(db: Session, account_id: UUID) -> BrowserDevice | None:
    # Retain the designation after revocation so another device cannot bootstrap a replacement.
    return db.scalar(select(BrowserDevice).where(BrowserDevice.account_id == account_id, BrowserDevice.is_root))


def _login(db: Session, session: BrowserSession) -> BrowserLoginRequest | None:
    return db.scalar(select(BrowserLoginRequest).where(BrowserLoginRequest.session_id == session.session_id))


def _code(token: str, request_id: UUID) -> str:
    # The requesting cookie can regenerate its code after a reload without storing plaintext.
    value = digest(token.encode(), request_id.bytes, "sha256")
    return f"{int.from_bytes(value, 'big') % 1_000_000:06d}"


def _code_digest(request_id: UUID, code: str) -> bytes:
    return sha256(request_id.bytes + code.encode("ascii")).digest()


def _utc(timestamp: datetime) -> datetime:
    return timestamp.replace(tzinfo=UTC) if timestamp.tzinfo is None else timestamp


def _pending_view(login: BrowserLoginRequest, root: BrowserDevice | None, token: str) -> PendingLoginView:
    state: Literal["pending", "approved", "denied", "expired", "unavailable"]
    if _utc(login.expires_at) <= now():
        state = "expired"
    elif root is None or not is_approved(root):
        state = "unavailable"
    elif login.state == "denied":
        state = "denied"
    elif login.state == "approved":
        state = "approved"
    else:
        state = "pending"
    label = "your root device"
    if root is not None:
        label = root.label or " on ".join(name for name in (root.browser_name, root.os_name) if name) or label
    return PendingLoginView(request_id=login.request_id, state=state, root_label=label,
                            code=_code(token, login.request_id) if state == "pending" else None)


def session_view(db: Session, session: BrowserSession, token: str) -> BrowserSessionView:
    account = db.get_one(BrowserAccount, session.account_id)
    login = _login(db, session) if session.device_id is None else None
    pending = _pending_view(login, _root(db, session.account_id), token) if login is not None else None
    return view(session, account.username, pending)


def _create_device(db: Session, account: BrowserAccount, key: bytes, *, root: bool) -> BrowserDevice:
    device_id = "browser-" + uuid4().hex
    db.add(User(user_id=device_id, display_name=account.username, signing_public_key=key, websocket_url=""))
    db.flush()
    device = BrowserDevice(device_id=device_id, account_id=account.account_id, signing_public_key=key,
                           group_approved=True, is_root=root)
    db.add(device)
    try:
        db.flush()
    except IntegrityError:
        raise HTTPException(409, "Device enrollment conflicted. Retry with a new session.") from None
    return device


def enroll(db: Session, session: BrowserSession, token: str, proof: DeviceEnrollmentProof,
           user_agent: str) -> tuple[BrowserSessionView, str | None]:
    key = proof.signing_public_key_b64
    recipient = proof.history_recipient_key
    binding = b""
    if recipient is not None:
        _validate_history_key(recipient)
        binding = encode_binary(recipient).encode("ascii")
    _verify(key, proof.proof_b64, _DEVICE_LABEL + _challenge(session) + binding, "Invalid device proof")

    account = db.get_one(BrowserAccount, session.account_id, with_for_update=True)
    if session.device_id is None and _login(db, session) is not None:
        raise HTTPException(409, "This session already has a browser sign-in request")
    device = db.scalar(select(BrowserDevice).where(BrowserDevice.signing_public_key == key).with_for_update())
    if device is not None and (device.account_id != session.account_id or device.revoked_at is not None):
        raise HTTPException(403, "Device identity is unavailable")
    if session.device_id is not None:
        if device is None or session.device_id != device.device_id:
            raise HTTPException(409, "Session is already bound to a different device")
        record_device_names(device, user_agent)
        return view(session, account.username), None
    if device is None:
        root = _root(db, account.account_id)
        if not (session.signup_bootstrap and account.group_bootstrap and root is None):
            if root is None:
                raise HTTPException(403, "Set up a root device in Manage devices on an already approved browser.")
            if not is_approved(root):
                raise HTTPException(403, "Your root device is unavailable.")
            request_id = uuid4()
            created_at = now()
            browser_name, os_name = device_names(user_agent)
            login = BrowserLoginRequest(
                request_id=request_id, session_id=session.session_id, signing_public_key=key,
                code_digest=_code_digest(request_id, _code(token, request_id)), state="pending", attempts=0,
                created_at=created_at, expires_at=min(created_at + timedelta(seconds=_LOGIN_SECONDS), _utc(session.expires_at)),
                browser_name=browser_name, os_name=os_name,
                history_recipient_key=recipient,
            )
            db.add(login)
            notify_devices(db, root.device_id)
            return view(session, account.username, _pending_view(login, root, token)), None
        device = _create_device(db, account, key, root=True)
        account.group_bootstrap = False
    session.device_id = device.device_id
    session.signup_bootstrap = False
    record_device_names(device, user_agent)
    replacement = _rotate(session)
    return view(session, account.username), replacement


def designate_root(db: Session, session: BrowserSession, proof: GroupApprovalProof) -> BrowserDevice:
    _ = db.get_one(BrowserAccount, session.account_id, with_for_update=True)
    device = db.get(BrowserDevice, session.device_id) if session.device_id is not None else None
    if device is None or not is_approved(device):
        raise HTTPException(403, "An approved browser is required to set up a root device")
    root = _root(db, session.account_id)
    if root is not None and root.device_id != device.device_id:
        raise HTTPException(409, "A root device has already been designated")
    _verify(device.signing_public_key, proof.proof_b64, _ROOT_SETUP_LABEL + _challenge(session), "Invalid root setup proof")
    device.is_root = True
    notify(db, (account_topic(session.account_id),))
    return device


def list_login_requests(db: Session, session: BrowserSession) -> list[LoginRequestView]:
    root = _root(db, session.account_id)
    if root is None or root.device_id != session.device_id or not is_approved(root):
        return []
    requests = db.scalars(select(BrowserLoginRequest).join(BrowserSession).where(
        BrowserSession.account_id == session.account_id, BrowserSession.device_id.is_(None),
        BrowserSession.expires_at > now(), BrowserLoginRequest.expires_at > now(),
        BrowserLoginRequest.state == "pending",
    ).order_by(BrowserLoginRequest.created_at, BrowserLoginRequest.request_id))
    return [LoginRequestView(request_id=row.request_id, browser_name=row.browser_name, os_name=row.os_name,
                             created_at=_utc(row.created_at), history_recipient_key=row.history_recipient_key)
            for row in requests]


def decide_login(db: Session, session: BrowserSession, request_id: UUID, decision: LoginDecision) -> int:
    _ = db.get_one(BrowserAccount, session.account_id, with_for_update=True)
    if _utc(session.expires_at) <= now():
        raise HTTPException(401, "Browser session expired or invalid")
    root = _root(db, session.account_id)
    if root is None or root.device_id != session.device_id or not is_approved(root):
        raise HTTPException(403, "Only the current root device can decide sign-in requests")
    message = (_LOGIN_DECISION_LABEL + _challenge(session) + str(request_id).encode("ascii")
               + decision.decision.encode("ascii") + (decision.code or "").encode("ascii"))
    login = db.scalar(select(BrowserLoginRequest).join(BrowserSession).where(
        BrowserLoginRequest.request_id == request_id, BrowserSession.account_id == session.account_id,
        BrowserSession.device_id.is_(None), BrowserSession.expires_at > now(),
    ).with_for_update(of=BrowserLoginRequest))
    if login is None:
        raise HTTPException(404, "Browser sign-in request unavailable")
    history = decision.history
    recipient = login.history_recipient_key
    if history is not None and recipient is not None:
        message += b"history\x00" + encode_binary(recipient).encode("ascii")
        if isinstance(history, PairingEnvelope):
            message += encode_binary(history.public_key).encode("ascii") + encode_binary(history.ciphertext).encode("ascii")
    _verify(root.signing_public_key, decision.proof_b64, message, "Invalid sign-in decision proof")
    if _utc(login.expires_at) <= now():
        raise HTTPException(410, "Browser sign-in request expired")
    if login.state != "pending":
        raise HTTPException(409, "Browser sign-in request already decided")
    if decision.code is not None and not compare_digest(login.code_digest, _code_digest(request_id, decision.code)):
        login.attempts += 1
        if login.attempts < _MAX_CODE_ATTEMPTS:
            return 422
        login.state = "denied"
        notify_devices(db, root.device_id)
        return 429
    if decision.decision == "approve" and recipient is not None:
        backup_exists = db.get(HistoryBackup, session.account_id) is not None
        if history is None or isinstance(history, PairingEnvelope) != backup_exists:
            raise HTTPException(409, "History backup changed or automatic history transfer needs setup")
        if isinstance(history, PairingEnvelope):
            _validate_history_key(history.public_key)
            login.history_sender_key = history.public_key
            login.history_ciphertext = history.ciphertext
    elif history is not None:
        raise HTTPException(422, "This sign-in request has no history pairing key")
    login.state = "approved" if decision.decision == "approve" else "denied"
    notify_devices(db, root.device_id)
    return 204


def exchange_login(db: Session, session: BrowserSession, proof: DeviceProof) -> tuple[BrowserSessionView, str]:
    account = db.get_one(BrowserAccount, session.account_id, with_for_update=True)
    login = _login(db, session)
    if session.device_id is not None or login is None:
        raise HTTPException(404, "Browser sign-in request unavailable")
    if _utc(login.expires_at) <= now() or _utc(session.expires_at) <= now():
        raise HTTPException(410, "Browser sign-in request expired")
    if login.state != "approved" or not is_approved(_root(db, account.account_id)):
        raise HTTPException(403, "This browser sign-in has not been approved")
    if login.signing_public_key != proof.signing_public_key_b64:
        raise HTTPException(403, "Invalid sign-in exchange proof")
    message = _LOGIN_EXCHANGE_LABEL + _challenge(session) + str(login.request_id).encode("ascii")
    _verify(login.signing_public_key, proof.proof_b64, message, "Invalid sign-in exchange proof")
    if db.scalar(select(BrowserDevice.device_id).where(BrowserDevice.signing_public_key == login.signing_public_key)):
        raise HTTPException(409, "Device identity already exists. Start a new sign-in.")
    device = _create_device(db, account, login.signing_public_key, root=False)
    device.browser_name, device.os_name = login.browser_name, login.os_name
    full = BrowserSession(session_id=uuid4(), account_id=account.account_id, device_id=device.device_id)
    replacement = _rotate(full)
    db.add(full)
    if login.history_recipient_key is None:
        db.delete(login)
    else:
        db.flush()
        login.session_id = full.session_id
    db.flush()
    db.delete(session)
    notify(db, (account_topic(account.account_id),))
    return view(full, account.username), replacement


def login_history(db: Session, session: BrowserSession) -> ApprovedLoginHistory | None:
    login = _login(db, session)
    if login is None:
        return None
    device = db.get(BrowserDevice, session.device_id) if session.device_id is not None else None
    if (login.state != "approved" or login.history_recipient_key is None or not is_approved(device)
            or device is None or device.signing_public_key != login.signing_public_key
            or not is_approved(_root(db, session.account_id))):
        raise HTTPException(403, "Approved history transfer unavailable")
    if _utc(login.expires_at) <= now():
        raise HTTPException(410, "Approved history transfer expired")
    envelope = None
    if login.history_sender_key is not None and login.history_ciphertext is not None:
        envelope = PairingEnvelope(public_key=login.history_sender_key, ciphertext=login.history_ciphertext)
    return ApprovedLoginHistory(request_id=login.request_id, recipient_key=login.history_recipient_key, envelope=envelope)


def acknowledge_login_history(db: Session, session: BrowserSession, request_id: UUID) -> None:
    transfer = login_history(db, session)
    if transfer is None or transfer.request_id != request_id:
        raise HTTPException(404, "Approved history transfer unavailable")
    login = db.get_one(BrowserLoginRequest, request_id)
    db.delete(login)


def cancel_login(db: Session, session: BrowserSession, token: str, request_id: UUID) -> None:
    login = _login(db, session)
    if session.device_id is not None or login is None or login.request_id != request_id:
        raise HTTPException(404, "Browser sign-in request unavailable")
    db.delete(login)
    db.flush()
    discard_session(db, token)


def renew(session: BrowserSession) -> str:
    if session.device_id is None:
        raise HTTPException(403, "Enroll the browser before renewing its session")
    return _rotate(session)


def discard_session(db: Session, token: str) -> None:
    digest_value = digest_api_token(token)
    session_id = db.scalar(select(BrowserSession.session_id).where(
        BrowserSession.token_digest == digest_value,
    ).with_for_update())
    if session_id is None:
        return
    revoke_participation(db, session_id=session_id)
    session = db.execute(delete(BrowserSession).where(
        BrowserSession.session_id == session_id,
    ).returning(BrowserSession.device_id, BrowserSession.account_id)).tuples().one_or_none()
    if session is not None:
        device_id, account_id = session
        if device_id is not None:
            notify_devices(db, device_id)
        else:
            root = _root(db, account_id)
            if root is not None:
                notify_devices(db, root.device_id)


def revoke(db: Session, account_id: UUID, device_id: str) -> None:
    lock_revocation(db, exclusive=True)
    device = db.get(BrowserDevice, device_id, with_for_update=True)
    if device is None or device.account_id != account_id:
        raise HTTPException(404, "Device unavailable")
    if device.revoked_at is None:
        device.revoked_at = now()
        revoke_participation(db, device_id=device_id)
        cancel_device_joins(db, device_id)
        release_revoked_device(db, device_id)
        notify_revocation(db, device_id)


def approve(db: Session, session: BrowserSession, device_id: str, proof: GroupApprovalProof) -> BrowserDevice:
    caller = db.get(BrowserDevice, session.device_id) if session.device_id is not None else None
    if caller is None or not is_approved(caller):
        raise HTTPException(403, "An approved browser on this account is required")
    try:
        message = _APPROVAL_LABEL + _challenge(session) + device_id.encode("utf-8")
        Ed25519PublicKey.from_public_bytes(caller.signing_public_key).verify(proof.proof_b64, message)
    except (InvalidSignature, ValueError):
        raise HTTPException(403, "Invalid device approval proof") from None
    device = db.get(BrowserDevice, device_id, with_for_update=True)
    if device is None or device.account_id != session.account_id or device.revoked_at is not None:
        raise HTTPException(404, "Device unavailable")
    if not device.group_approved:
        device.group_approved = True
        notify(db, (account_topic(session.account_id),))
    return device
