"""Client Initials, crafted for the docker test's check of CensorLab's
real parser: QUIC v1 Initial protection (RFC 9001 §5) over a minimal TLS
1.3 ClientHello, written to a pcap one UDP datagram per record."""

import os
import struct

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

SALT_V1 = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")


def _extract(salt, ikm):
    h = hmac.HMAC(salt, hashes.SHA256())
    h.update(ikm)
    return h.finalize()


def _expand_label(secret, label, n):
    full = b"tls13 " + label
    info = struct.pack(">HB", n, len(full)) + full + b"\x00"
    return HKDFExpand(hashes.SHA256(), n, info).derive(secret)


def _varint(v):
    if v < 64:
        return bytes([v])
    if v < 16384:
        return struct.pack(">H", v | 0x4000)
    return struct.pack(">I", v | 0x80000000)


def client_hello(sni: str) -> bytes:
    s = sni.encode()
    sni_ext = struct.pack(">HHHBH", 0, len(s) + 5, len(s) + 3, 0, len(s)) + s
    alpn = b"\x00\x10" + struct.pack(">HH", 5, 3) + b"\x02h3"
    versions = b"\x00\x2b\x00\x03\x02\x03\x04"
    groups = b"\x00\x0a\x00\x04\x00\x02\x00\x1d"
    share = b"\x00\x33" + struct.pack(">HHHH", 38, 36, 0x1d, 32) + os.urandom(32)
    sigalgs = b"\x00\x0d\x00\x04\x00\x02\x04\x03"
    params = b"\x00\x39\x00\x00"
    exts = sni_ext + alpn + versions + groups + share + sigalgs + params
    body = b"\x03\x03" + os.urandom(32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack(">H", len(exts)) + exts
    return b"\x01" + struct.pack(">I", len(body))[1:] + body


def crypto(offset: int, data: bytes) -> bytes:
    return b"\x06" + _varint(offset) + _varint(len(data)) + data


def initial(dcid: bytes, pn: int, frames: bytes, size: int = 1200) -> bytes:
    secret = _expand_label(_extract(SALT_V1, dcid), b"client in", 32)
    key, iv, hp = (_expand_label(secret, b"quic key", 16), _expand_label(secret, b"quic iv", 12),
                   _expand_label(secret, b"quic hp", 16))
    pnl = 4
    head = bytes([0xc0 | (pnl - 1)]) + struct.pack(">I", 1) + bytes([len(dcid)]) + dcid + b"\x00" + b"\x00"
    payload = frames
    overhead = len(head) + 2 + pnl + 16
    if overhead + len(payload) < size:
        payload += b"\x00" * (size - overhead - len(payload))
    hdr = head + struct.pack(">H", (pnl + len(payload) + 16) | 0x4000) + struct.pack(">I", pn)
    nonce = bytes(a ^ b for a, b in zip(iv, pn.to_bytes(12, "big")))
    pkt = bytearray(hdr + AESGCM(key).encrypt(nonce, payload, hdr))
    pn_off = len(hdr) - pnl
    mask = Cipher(algorithms.AES(hp), modes.ECB()).encryptor().update(bytes(pkt[pn_off + 4:pn_off + 20]))
    pkt[0] ^= mask[0] & 0x0f
    for i in range(pnl):
        pkt[pn_off + i] ^= mask[1 + i]
    return bytes(pkt)


def _ip_csum(h):
    s = sum(struct.unpack(">%dH" % (len(h) // 2), h))
    s = (s & 0xffff) + (s >> 16)
    s += s >> 16
    return (~s) & 0xffff


def write_pcap(path: str, datagrams) -> None:
    """datagrams: (src, dst, sport, dport, payload), one second apart."""
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for t, (src, dst, sport, dport, payload) in enumerate(datagrams, start=1):
            udp = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload
            ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                             bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))))
            ip = ip[:10] + struct.pack(">H", _ip_csum(ip)) + ip[12:]
            frame = b"\x02" * 6 + b"\x04" * 6 + b"\x08\x00" + ip + udp
            f.write(struct.pack("<IIII", t, 0, len(frame), len(frame)) + frame)
