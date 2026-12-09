"""MTProxy secret parsing, following the rules of the official Telegram client.

Reference (public specs): tdlib/td ``td/mtproto/ProxySecret.cpp`` /
``ProxySecret.h`` and https://core.telegram.org/mtproto/transports

Secret kinds
------------
classic  : 16 raw bytes                      -> intermediate transport (eeee tag)
secure   : 17 bytes, first byte 0xDD         -> padded intermediate (dddd tag)
faketls  : >= 18 bytes, first byte 0xEE      -> TLS emulation + padded transport,
                                                SNI domain = raw[17:]

The ``secret`` field of proxy links may be hex, base64url or base64 encoded;
the official client tries those decoders in that exact order.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass

MAX_DOMAIN_LENGTH = 182  # ProxySecret.h
_HEX = set("0123456789abcdefABCDEF")
_B64 = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
_B64URL = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=")


class SecretError(ValueError):
    """Raised when a secret string cannot be decoded like the official client."""


def _decode_hex(text: str) -> bytes:
    if len(text) % 2 != 0 or any(c not in _HEX for c in text):
        raise SecretError("not a hex string")
    return bytes.fromhex(text)


def _decode_base64(text: str, urlsafe: bool) -> bytes:
    charset = _B64URL if urlsafe else _B64
    if any(c not in charset for c in text):
        raise SecretError("not a base64 string")
    stripped = text.rstrip("=")
    padding = len(text) - len(stripped)
    if padding > 2 or (len(stripped) + padding) % 4 != 0:
        raise SecretError("wrong base64 padding")
    if urlsafe:
        raw = base64.urlsafe_b64decode(stripped + "=" * padding)
    else:
        raw = base64.b64decode(stripped + "=" * padding)
    return raw


@dataclass(frozen=True)
class Secret:
    """A validated MTProxy secret."""

    raw: bytes

    # ------------------------------------------------------------ factories
    @classmethod
    def from_link(cls, encoded: str) -> "Secret":
        """Decode the ``secret`` field of a proxy link exactly like TDLib."""
        encoded = encoded.strip()
        for decoder in (_decode_hex, lambda s: _decode_base64(s, True),
                        lambda s: _decode_base64(s, False)):
            try:
                raw = decoder(encoded)
            except SecretError:
                continue
            return cls.from_binary(raw)
        raise SecretError(f"wrong proxy secret: {encoded[:24]!r}")

    @classmethod
    def from_binary(cls, raw: bytes) -> "Secret":
        if len(raw) > 17 + MAX_DOMAIN_LENGTH:
            raise SecretError("secret too long")
        if len(raw) == 16:
            return cls(raw)
        if len(raw) == 17 and raw[0] == 0xDD:
            return cls(raw)
        if len(raw) >= 18 and raw[0] == 0xEE:
            return cls(raw)
        raise SecretError("unsupported secret shape")

    # ------------------------------------------------------------ properties
    @property
    def key(self) -> bytes:
        """The 16-byte key used for obfuscation and FakeTLS HMAC."""
        return self.raw[1:17] if len(self.raw) >= 17 else self.raw

    @property
    def padded(self) -> bool:
        """Use the padded-intermediate transport (random 0-15 byte padding)."""
        return len(self.raw) >= 17

    @property
    def emulate_tls(self) -> bool:
        """Emulate TLS 1.2 ClientHello (FakeTLS)."""
        return len(self.raw) >= 17 and self.raw[0] == 0xEE

    @property
    def domain(self) -> bytes:
        """SNI domain used inside the FakeTLS ClientHello."""
        return self.raw[17:] if self.emulate_tls else b""

    @property
    def kind(self) -> str:
        if self.emulate_tls:
            return "faketls"
        if self.padded:
            return "secure"
        return "classic"

    def hex(self) -> str:
        """Hex form - accepted by every client version, used in published links."""
        return self.raw.hex()
