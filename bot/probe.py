"""MTProto proxy prober - measures real Telegram reachability and latency.

Proof levels (monotonic):
  tcp : TCP connection accepted by the proxy
  tls : FakeTLS handshake verified (ServerHello HMAC with our secret)
  dc  : our ``req_pq_multi`` was relayed to a real Telegram datacenter and the
        ``resPQ`` answer echoes the 128-bit nonce we generated. This cannot be
        faked by a plain web server, a TCP honeypot or a wrong secret.

Protocol ground truth (public specs / reference implementations):
  https://core.telegram.org/mtproto/mtproto-transports   (obfuscation,
      padded intermediate transport, transport error framing)
  tdlib/td  td/mtproto/TcpTransport.cpp                  (64-byte init header)
  tdlib/td  td/mtproto/TlsInit.cpp                       (FakeTLS ClientHello,
      padding to 517 bytes, ServerHello HMAC check)
  https://core.telegram.org/mtproto/auth                 (req_pq_multi/resPQ)

This is an independent implementation written for this project; it is not a
copy of any single upstream file.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import os
import socket
import struct
import time
from dataclasses import dataclass

from Crypto.Cipher import AES  # pycryptodome

REQ_PQ_MULTI = 0xBE7E8EF1
RES_PQ = 0x05162463

# First 4 bytes the obfuscated header must never start with (TcpTransport.cpp).
_BAD_FIRST_INT = {
    0x44414548,  # "HEAD"
    0x54534F50,  # "POST"
    0x20544547,  # "GET "
    0x4954504F,  # "OPTI"
    0xDDDDDDDD,
    0xEEEEEEEE,
    0x02010316,
}


def _ctr(key: bytes, iv: bytes) -> AES:
    """Stateful AES-256-CTR stream cipher (keystream continues across calls)."""
    return AES.new(key, AES.MODE_CTR, nonce=b"",
                   initial_value=int.from_bytes(iv, "big"))


def build_obfuscated_header(key16: bytes, padded: bool, dc_id: int):
    """Return (64-byte header, encryptor, decryptor) for the obfuscated2 stream.

    Layout of the 64 bytes sent in clear:
      [0:56)   random (with constraints)
      [56:60)  transport tag: dddd*4 when padded, else eeee*4
      [60:62)  datacenter id, signed little-endian int16
      [62:64)  random
      [56:64)  then overwritten by their own encryption (TcpTransport.cpp init)
    """
    while True:
        head = bytearray(os.urandom(64))
        if head[0] == 0xEF:
            continue
        if struct.unpack("<I", bytes(head[0:4]))[0] in _BAD_FIRST_INT:
            continue
        if head[4:8] == b"\0\0\0\0":
            continue
        break
    head[56:60] = b"\xdd" * 4 if padded else b"\xee" * 4
    head[60:62] = struct.pack("<h", dc_id)
    reversed_head = bytes(head[::-1])
    encryptor = _ctr(hashlib.sha256(bytes(head[8:40]) + key16).digest(),
                     bytes(head[40:56]))
    decryptor = _ctr(hashlib.sha256(reversed_head[8:40] + key16).digest(),
                     bytes(reversed_head[40:56]))
    encrypted_tail = encryptor.encrypt(bytes(head))  # consumes 64 keystream bytes
    header = bytes(head[:56]) + encrypted_tail[56:64]
    return header, encryptor, decryptor


def build_client_hello(key16: bytes, domain: bytes):
    """FakeTLS ClientHello record (517-byte padded, per TlsInit.cpp).

    The 32-byte ClientHello random field = HMAC-SHA256(secret, record) with the
    current timestamp XOR-ed into its last 4 bytes.
    Returns (hello_record, digest_used_in_random).
    """
    def ext(ext_type: int, data: bytes) -> bytes:
        return struct.pack(">HH", ext_type, len(data)) + data

    extensions = b"".join([
        ext(0x0000, struct.pack(">HBH", len(domain) + 3, 0, len(domain)) + domain),  # SNI
        ext(0x0017, b""),                                                             # ext_neg
        ext(0xFF01, b"\x00"),                                                         # renegotiation
        ext(0x000A, bytes.fromhex("0006001d00170018")),                               # groups
        ext(0x000B, b"\x01\x00"),                                                     # ec formats
        ext(0x0010, bytes.fromhex("000c02683208687474702f312e31")),                   # ALPN h2,http/1.1
        ext(0x000D, bytes.fromhex("000804030804040108070805")),                       # sig algs
        ext(0x0033, struct.pack(">HHH", 36, 0x001D, 32) + os.urandom(32)),            # key share
        ext(0x002D, b"\x01\x01"),                                                     # psk modes
        ext(0x002B, bytes.fromhex("0403040303")),                                     # versions
    ])
    ciphers = bytes.fromhex("130113021303c02bc02fc02cc030cca9cca8")
    head = (b"\x03\x03"                      # client version TLS 1.2
            + b"\x00" * 32                   # random, zeroed for HMAC
            + b"\x20" + os.urandom(32)       # session id (32 bytes)
            + struct.pack(">H", len(ciphers)) + ciphers
            + b"\x01\x00")                   # compression methods
    # Grow the extensions block with a padding extension until the record is
    # 517 bytes long (TlsInit.cpp: servers reject hello shorter than 512).
    pad_len = 513 - (5 + 4 + len(head) + 2 + len(extensions))
    if pad_len > 0:
        extensions += ext(0x0015, b"\x00" * pad_len)
    body = head + struct.pack(">H", len(extensions)) + extensions
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake
    digest = bytearray(hmac.new(key16, record, hashlib.sha256).digest())
    timestamp = struct.pack("<I", int(time.time()) & 0xFFFFFFFF)
    for i in range(4):
        digest[28 + i] ^= timestamp[i]
    hello = record[:11] + bytes(digest) + record[43:]
    return hello, bytes(digest)


def req_pq_multi_message(nonce: bytes) -> bytes:
    """Plain-text MTProto handshake message asking the DC for resPQ."""
    body = struct.pack("<I", REQ_PQ_MULTI) + nonce
    msg_id = (int(time.time() * 2 ** 32) // 4) * 4
    return struct.pack("<qqi", 0, msg_id, len(body)) + body


@dataclass
class ProbeResult:
    level: str = "none"          # none | tcp | tls | dc
    error: str | None = None
    tcp_ms: int | None = None    # TCP connect latency ("ping")
    rtt_ms: int | None = None    # req_pq_multi -> resPQ round trip ("delay")
    ip: str | None = None        # IPv4 address the connection actually reached

    @property
    def verified(self) -> bool:
        return self.level == "dc"

    def latency_ms(self) -> int:
        """Best known end-to-end latency for ranking."""
        return self.rtt_ms if self.rtt_ms is not None else (self.tcp_ms or 10 ** 9)


class _ProtocolError(Exception):
    pass


async def _read_tls_record(reader):
    header = await reader.readexactly(5)
    length = struct.unpack(">H", header[3:5])[0]
    return header, await reader.readexactly(length)


def _check_server_hello(payload, key16: bytes, client_digest: bytes) -> None:
    """Verify the 3-record FakeTLS answer exactly like TlsInit::wait_hello_response."""
    h1, p1, h2, p2, h3, p3 = payload
    if h1[:3] != b"\x16\x03\x03":
        raise _ProtocolError("tls:bad-serverhello")
    if h2 + p2 != b"\x14\x03\x03\x00\x01\x01":
        raise _ProtocolError("tls:bad-ccs")
    if h3[:3] != b"\x17\x03\x03":
        raise _ProtocolError("tls:bad-appdata")
    response = h1 + p1 + h2 + p2 + h3 + p3
    zeroed = response[:11] + b"\x00" * 32 + response[43:]
    expected = hmac.new(key16, client_digest + zeroed, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, response[11:43]):
        raise _ProtocolError("tls:hmac-mismatch")


async def probe(host: str, port: int, key16: bytes, *, padded: bool,
                emulate_tls: bool, domain: bytes, dc_id: int = 2,
                timeout: float = 8.0) -> ProbeResult:
    """Probe a single MTProto proxy and measure ping / delay."""
    result = ProbeResult()
    start = time.monotonic()
    try:
        # AF_INET on purpose: the IPv4 we actually reached is what the
        # emitted link will pin (immune to ISP DNS poisoning inside Iran).
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, family=socket.AF_INET), timeout)
    except asyncio.TimeoutError:
        result.error = "tcp:timeout"
        return result
    except OSError as exc:
        result.error = "tcp:" + type(exc).__name__
        return result
    peer = writer.get_extra_info("peername")
    if peer:
        result.ip = peer[0]
    result.level = "tcp"
    result.tcp_ms = round((time.monotonic() - start) * 1000)
    try:
        await asyncio.wait_for(
            _session(reader, writer, key16, padded, emulate_tls, domain,
                     dc_id, result),
            timeout)
    except asyncio.TimeoutError:
        result.error = f"timeout@{result.level}"
    except asyncio.IncompleteReadError:
        result.error = f"eof@{result.level}"
    except _ProtocolError as exc:
        result.error = str(exc)
    except OSError as exc:
        result.error = f"{type(exc).__name__}@{result.level}"
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), 1)
        except Exception:
            pass
    return result


async def _session(reader, writer, key16: bytes, padded: bool, emulate_tls: bool,
                   domain: bytes, dc_id: int, result: ProbeResult) -> None:
    # ---- FakeTLS handshake -------------------------------------------------
    if emulate_tls:
        if not domain:
            domain = b"google.com"
        hello, digest = build_client_hello(key16, domain)
        writer.write(hello)
        await writer.drain()
        records = []
        for _ in range(3):
            records.append(await _read_tls_record(reader))
        # records is [(header, payload) x3]; the checker wants the flat list
        _check_server_hello([part for rec in records for part in rec],
                            key16, digest)
        result.level = "tls"

    # ---- obfuscated transport + req_pq_multi -------------------------------
    header, encryptor, decryptor = build_obfuscated_header(key16, padded, dc_id)
    nonce = os.urandom(16)
    message = req_pq_multi_message(nonce)
    padding = os.urandom(os.urandom(1)[0] % 16) if padded else b""
    frame = struct.pack("<I", len(message) + len(padding)) + message + padding
    payload = header + encryptor.encrypt(frame)
    if emulate_tls:
        writer.write(b"\x14\x03\x03\x00\x01\x01"          # change cipher spec
                     + b"\x17\x03\x03" + struct.pack(">H", len(payload)) + payload)
    else:
        writer.write(payload)
    await writer.drain()

    sent_at = time.monotonic()
    buffer = bytearray()

    async def need(n: int) -> bytes:
        nonlocal buffer
        while len(buffer) < n:
            if emulate_tls:
                rec_type, rec_payload = await _read_tls_record(reader)
                if rec_type[0] == 0x14:      # change cipher spec, ignore
                    continue
                if rec_type[0] != 0x17:      # application data expected
                    raise _ProtocolError("tls:unexpected-record")
                buffer += decryptor.encrypt(rec_payload)
            else:
                chunk = await reader.read(4096)
                if not chunk:
                    raise asyncio.IncompleteReadError(b"", n)
                buffer += decryptor.encrypt(chunk)
        out, buffer = bytes(buffer[:n]), buffer[n:]
        return out

    length = struct.unpack("<I", await need(4))[0]
    if length & 0x80000000 or length < 4 or length > 4096:
        raise _ProtocolError("dc:bad-frame")
    data = await need(length)
    if len(data) == 4:  # transport error code from the proxy
        code = -struct.unpack("<i", data)[0]
        raise _ProtocolError(f"dc:transport-error-{code}")
    if len(data) < 40 or struct.unpack("<I", data[20:24])[0] != RES_PQ:
        raise _ProtocolError("dc:unexpected-reply")
    if data[24:40] != nonce:
        raise _ProtocolError("dc:nonce-mismatch")
    result.level = "dc"
    result.rtt_ms = round((time.monotonic() - sent_at) * 1000)


async def probe_all(targets, *, concurrency: int = 120, timeout: float = 8.0,
                    deadline: float | None = None, dc_id: int = 2):
    """Probe many proxies concurrently. Stops launching after ``deadline``.

    ``targets`` must yield dicts with: host, port, key16, padded, emulate_tls,
    domain (see sources.collect_proxies). Returns results in input order.
    """
    semaphore = asyncio.Semaphore(concurrency)

    async def one(target):
        async with semaphore:
            if deadline is not None and time.monotonic() > deadline:
                return None
            try:
                return await probe(
                    target["host"], target["port"], target["key16"],
                    padded=target["padded"], emulate_tls=target["emulate_tls"],
                    domain=target["domain"], dc_id=dc_id, timeout=timeout)
            except Exception as exc:  # never let one bad target kill the run
                result = ProbeResult()
                result.error = f"internal:{type(exc).__name__}"
                return result

    tasks = [asyncio.create_task(one(t)) for t in targets]
    results = await asyncio.gather(*tasks)
    return [(t, r) for t, r in zip(targets, results) if r is not None]
