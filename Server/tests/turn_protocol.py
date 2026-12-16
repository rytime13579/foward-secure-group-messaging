"""Small RFC 8489 / RFC 8656 test peer for the disposable loopback relay."""

from contextlib import contextmanager
from collections.abc import Generator
from dataclasses import dataclass
import hashlib
import hmac
from ipaddress import IPv4Address
from pathlib import Path
from secrets import token_bytes
from socket import AF_INET, SOCK_DGRAM, SOCK_STREAM, socket
import ssl
import struct

from Server.schemas.voice import IceServer

_COOKIE = 0x2112A442
_REQUESTED_TRANSPORT = 0x0019
_XOR_PEER_ADDRESS = 0x0012
_XOR_RELAYED_ADDRESS = 0x0016
_XOR_MAPPED_ADDRESS = 0x0020
_DATA = 0x0013
_LIFETIME = 0x000D
_USERNAME = 0x0006
_INTEGRITY = 0x0008
_ERROR = 0x0009
_REALM = 0x0014
_NONCE = 0x0015


def attr(tag: int, value: bytes) -> bytes:
    return struct.pack("!HH", tag, len(value)) + value + bytes(-len(value) % 4)


def address(ip: str, port: int) -> bytes:
    return struct.pack("!HHI", 1, port ^ (_COOKIE >> 16), int(IPv4Address(ip)) ^ _COOKIE)


def decode_address(data: bytes) -> tuple[str, int]:
    assert len(data) == 8 and data[:2] == b"\0\1"
    return str(IPv4Address(int.from_bytes(data[4:], "big") ^ _COOKIE)), int.from_bytes(data[2:4], "big") ^ (_COOKIE >> 16)


@dataclass
class Reply:
    kind: int
    attributes: dict[int, bytes]

    @property
    def error(self) -> int:
        data = self.attributes.get(_ERROR)
        return data[2] * 100 + data[3] if data else 0


class TurnPeer:
    def __init__(self, connection: socket, stream: bool) -> None:
        self.connection: socket = connection
        self.stream: bool = stream
        self.auth: bytes = b""
        self.key: bytes = b""

    def _read(self, size: int) -> bytes:
        body = bytearray()
        while len(body) < size:
            chunk = self.connection.recv(size - len(body))
            if not chunk:
                raise EOFError("coturn closed the connection")
            body.extend(chunk)
        return bytes(body)

    def _receive(self, transaction: bytes | None) -> Reply:
        if self.stream:
            header = self._read(20)
            data = header + self._read(int.from_bytes(header[2:4], "big"))
        else:
            data = self.connection.recv(65536)
        assert len(data) >= 20 and data[4:8] == _COOKIE.to_bytes(4, "big")
        assert transaction is None or data[8:20] == transaction
        assert len(data) == 20 + int.from_bytes(data[2:4], "big")
        attributes: dict[int, bytes] = {}
        index = 20
        while index < len(data):
            tag = int.from_bytes(data[index:index + 2], "big")
            length = int.from_bytes(data[index + 2:index + 4], "big")
            value = data[index + 4:index + 4 + length]
            if tag == _INTEGRITY and self.key:
                covered = data[:2] + (index + 4).to_bytes(2, "big") + data[4:index]
                assert hmac.compare_digest(value, hmac.digest(self.key, covered, "sha1"))
            attributes[tag] = value
            index += 4 + length + (-length % 4)
        return Reply(int.from_bytes(data[:2], "big"), attributes)

    def _send(self, kind: int, body: bytes, *, authenticated: bool = False) -> bytes:
        transaction = token_bytes(12)
        if authenticated:
            body += self.auth
        length = len(body) + (24 if authenticated else 0)
        data = struct.pack("!HHI", kind, length, _COOKIE) + transaction + body
        if authenticated:
            data += attr(_INTEGRITY, hmac.digest(self.key, data, "sha1"))
        self.connection.sendall(data)
        return transaction

    def bind(self) -> None:
        result = self._receive(self._send(0x0001, b""))
        assert result.kind == 0x0101 and decode_address(result.attributes[_XOR_MAPPED_ADDRESS])[1] > 0

    def allocate(self, credentials: IceServer, *, expected_error: int = 0) -> tuple[str, int] | None:
        request = attr(_REQUESTED_TRANSPORT, b"\x11\0\0\0")
        challenge = self._receive(self._send(0x0003, request))
        assert challenge.kind == 0x0113 and challenge.error == 401
        realm, nonce = challenge.attributes[_REALM], challenge.attributes[_NONCE]
        assert realm == b"localhost" and nonce
        assert credentials.username and credentials.credential
        user, password = credentials.username.encode(), credentials.credential.encode()
        self.auth = attr(_USERNAME, user) + attr(_REALM, realm) + attr(_NONCE, nonce)
        self.key = hashlib.md5(b":".join((user, realm, password))).digest()
        result = self._receive(self._send(0x0003, request, authenticated=True))
        if expected_error:
            assert result.kind == 0x0113 and result.error == expected_error
            return None
        assert result.kind == 0x0103 and _INTEGRITY in result.attributes
        assert 0 < int.from_bytes(result.attributes[_LIFETIME], "big") <= 600
        return decode_address(result.attributes[_XOR_RELAYED_ADDRESS])

    def permit(self, peer: tuple[str, int], *, forbidden: bool = False) -> None:
        result = self._receive(self._send(0x0008, attr(_XOR_PEER_ADDRESS, address(*peer)), authenticated=True))
        if forbidden:
            assert result.kind == 0x0118 and result.error == 403
        else:
            assert result.kind == 0x0108

    def send_data(self, peer: tuple[str, int], payload: bytes) -> None:
        _ = self._send(0x0016, attr(_XOR_PEER_ADDRESS, address(*peer)) + attr(_DATA, payload))

    def receive_data(self, peer: tuple[str, int]) -> bytes:
        result = self._receive(None)
        assert result.kind == 0x0017 and decode_address(result.attributes[_XOR_PEER_ADDRESS]) == peer
        return result.attributes[_DATA]

    def refresh(self, lifetime: int) -> None:
        body = attr(_LIFETIME, lifetime.to_bytes(4, "big"))
        result = self._receive(self._send(0x0004, body, authenticated=True))
        assert result.kind == 0x0104 and int.from_bytes(result.attributes[_LIFETIME], "big") == lifetime


@contextmanager
def connection(port: int, *, tcp: bool = False, certificate: Path | None = None) -> Generator[TurnPeer, None, None]:
    stream = tcp or certificate is not None
    with socket(AF_INET, SOCK_STREAM if stream else SOCK_DGRAM) as sock:
        sock.settimeout(4)
        sock.connect(("127.0.0.1", port))
        if certificate is None:
            yield TurnPeer(sock, stream)
        else:
            context = ssl.create_default_context(cafile=str(certificate))
            with context.wrap_socket(sock, server_hostname="localhost") as secured:
                yield TurnPeer(secured, stream)
