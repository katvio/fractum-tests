"""A Fractum 2 decoder and encoder written from FORMAT.md alone.

Nothing here comes from Fractum's code or from recover.py. AES-GCM and HKDF come
from pycryptodome, where Fractum and recover.py use cryptography; GF(2^8),
Lagrange interpolation, the bc-shamir digest, BIP39 and share.txt are written
here. When this module and Fractum disagree, FORMAT.md is wrong or one of the two
is.
"""

import hashlib
import hmac
import json
import os
import random
import struct
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF

MAGIC = b"FRACTUM\x00"
VERSION = 2
FILE_KEY_INFO = b"fractum v2 file key"
SECRET_X, DIGEST_X = 255, 254
WORDLIST_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
SALT_SIZE, NONCE_SIZE, TAG_SIZE, KEY_SIZE = 32, 12, 16, 32


class Refused(Exception):
    """Input the format does not allow, or a key that does not check out."""


# ------------------------------------------------------------------ GF(2^8)
# Log and exp tables with generator 3, reduction polynomial 0x11B.
EXP = [0] * 510
LOG = [0] * 256
_x = 1
for _i in range(255):
    EXP[_i] = _x
    LOG[_x] = _i
    _double = ((_x << 1) ^ (0x11B if _x & 0x80 else 0)) & 0xFF
    _x = _double ^ _x  # times 3 = times 2 plus itself
for _i in range(255, 510):
    EXP[_i] = EXP[_i - 255]


def gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return EXP[LOG[a] + LOG[b]]


def gf_div(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError
    if a == 0:
        return 0
    return EXP[(LOG[a] - LOG[b]) % 255]


def interpolate(points: Sequence[Tuple[int, bytes]], x: int) -> bytes:
    """Value at x of the polynomial through points, byte by byte."""
    xs = [p[0] for p in points]
    if len(set(xs)) != len(xs):
        raise Refused("two points with the same x")
    weights = []
    for i, xi in enumerate(xs):
        w = 1
        for j, xj in enumerate(xs):
            if i != j:
                w = gf_mul(w, gf_div(x ^ xj, xi ^ xj))
        weights.append(w)
    size = len(points[0][1])
    out = bytearray(size)
    for (xi, yi), w in zip(points, weights):
        for k in range(size):
            out[k] ^= gf_mul(yi[k], w)
    return bytes(out)


# ------------------------------------------------------------------ shares
def digest_ok(secret: bytes, digest: bytes) -> bool:
    return hmac.compare_digest(hmac.new(digest[4:], secret, hashlib.sha256).digest()[:4], digest[:4])


def recover(shares: Dict[int, bytes], threshold: int) -> bytes:
    """Key from exactly `threshold` shares {number: 32 bytes}; Refused if the digest fails."""
    if len(shares) < threshold:
        raise Refused(f"{len(shares)} shares for a threshold of {threshold}")
    points = [(n - 1, data) for n, data in sorted(shares.items())][:threshold]
    secret = interpolate(points, SECRET_X)
    if not digest_ok(secret, interpolate(points, DIGEST_X)):
        raise Refused("digest check failed")
    return secret


def split(secret: bytes, threshold: int, total: int, rng=os.urandom) -> Dict[int, bytes]:
    """A share set Fractum must accept, built differently from bc-shamir.

    The polynomial goes through the secret at 255 and the digest at 254; the
    other threshold - 2 free points are random values at random x among the
    shares, where bc-shamir takes the first ones.
    """
    if not 2 <= threshold <= total <= 255 or len(secret) != KEY_SIZE:
        raise Refused("bad parameters")
    digest_key = rng(28)
    digest = hmac.new(digest_key, secret, hashlib.sha256).digest()[:4] + digest_key
    free = random.Random(rng(16)).sample(range(total), threshold - 2)
    base = [(SECRET_X, secret), (DIGEST_X, digest)] + [(x, rng(KEY_SIZE)) for x in free]
    return {x + 1: interpolate(base, x) for x in range(total)}


# ------------------------------------------------------------------ BIP39
def wordlist(path: Path) -> List[str]:
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != WORDLIST_SHA256:
        raise Refused("BIP39 list does not match FORMAT.md")
    words = raw.decode().split()
    if len(words) != 2048:
        raise Refused("BIP39 list is not 2048 words")
    return words


def to_words(entropy: bytes, words: List[str]) -> List[str]:
    if len(entropy) != KEY_SIZE:
        raise Refused("a share is 32 bytes")
    bits = (int.from_bytes(entropy, "big") << 8) | hashlib.sha256(entropy).digest()[0]
    return [words[(bits >> (11 * (23 - i))) & 0x7FF] for i in range(24)]


def from_words(ws: Sequence[str], words: List[str]) -> bytes:
    if len(ws) != 24:
        raise Refused(f"{len(ws)} words, a share has 24")
    index = {w: i for i, w in enumerate(words)}
    bits = 0
    for w in ws:
        if w not in index:
            raise Refused(f"{w!r} is not a BIP39 word")
        bits = (bits << 11) | index[w]
    entropy = (bits >> 8).to_bytes(KEY_SIZE, "big")
    if hashlib.sha256(entropy).digest()[0] != bits & 0xFF:
        raise Refused("BIP39 checksum failed")
    return entropy


# ------------------------------------------------------------------ share.txt
def render_share(share_set: str, number: int, total: int, threshold: int, label: str,
                 created: str, data: bytes, words: List[str]) -> str:
    ws = to_words(data, words)
    lines = [
        "Fractum 2 share",
        f"set:       {share_set}",
        f"share:     {number} of {total}",
        f"threshold: {threshold}",
        f"label:     {label}",
        f"created:   {created}",
        "words:",
    ]
    for row in range(4):
        cells = [f"{i + 1:02d} {ws[i]:<10}" for i in range(row * 6, row * 6 + 6)]
        lines.append(("  " + "".join(cells)).rstrip())
    return "\n".join(lines) + "\n"


def parse_share(text: str, words: List[str]) -> dict:
    lines = text.splitlines()
    if not lines or lines[0].strip() != "Fractum 2 share":
        raise Refused("not a Fractum 2 share")
    fields, numbered, in_words = {}, {}, False
    for line in lines[1:]:
        if in_words:
            tokens = line.split()
            if len(tokens) % 2:
                raise Refused("a word without its number")
            for num, w in zip(tokens[::2], tokens[1::2]):
                numbered[int(num)] = w
        elif line.strip() == "words:":
            in_words = True
        elif ":" in line:
            key, value = line.split(":", 1)
            fields[key.strip()] = value.strip()
    if sorted(numbered) != list(range(1, 25)):
        raise Refused("words are not numbered 1 to 24")
    number, of_total = fields["share"].split(" of ")
    return {
        "set": fields["set"],
        "number": int(number),
        "total": int(of_total),
        "threshold": int(fields["threshold"]),
        "label": fields.get("label", ""),
        "created": fields.get("created", ""),
        "data": from_words([numbered[i] for i in range(1, 25)], words),
    }


# ------------------------------------------------------------------ .enc
def file_key(master: bytes, salt: bytes) -> bytes:
    return HKDF(master, 32, salt, SHA256, context=FILE_KEY_INFO)


def parse_enc(enc: bytes) -> Tuple[dict, int]:
    """Header object, and the offset where the ciphertext starts."""
    if len(enc) < 14:
        raise Refused("shorter than the fixed prefix")
    magic, version, header_len = struct.unpack(">8sHI", enc[:14])
    if magic != MAGIC:
        raise Refused("bad magic")
    if version != VERSION:
        raise Refused(f"version {version}")
    start = 14 + header_len + SALT_SIZE + NONCE_SIZE
    if len(enc) < start + TAG_SIZE:
        raise Refused("truncated")
    try:
        header = json.loads(enc[14:14 + header_len].decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise Refused(f"header is not UTF-8 JSON: {e}")
    if not isinstance(header, dict):
        raise Refused("header is not an object")
    return header, start


def decrypt(enc: bytes, master: bytes) -> bytes:
    header, start = parse_enc(enc)
    salt = enc[start - NONCE_SIZE - SALT_SIZE:start - NONCE_SIZE]
    nonce = enc[start - NONCE_SIZE:start]
    cipher = AES.new(file_key(master, salt), AES.MODE_GCM, nonce=nonce, mac_len=TAG_SIZE)
    cipher.update(enc[:start])
    try:
        return cipher.decrypt_and_verify(enc[start:-TAG_SIZE], enc[-TAG_SIZE:])
    except ValueError:
        raise Refused("GCM tag check failed")


def encrypt(plaintext: bytes, master: bytes, header: dict, compact: bool = False,
            salt: Optional[bytes] = None, nonce: Optional[bytes] = None) -> bytes:
    """compact=False writes JSON with spaces and the keys in insertion order:
    FORMAT.md only asks for a UTF-8 JSON object."""
    if compact:
        raw = json.dumps(header, sort_keys=True, separators=(",", ":")).encode()
    else:
        raw = json.dumps(header, ensure_ascii=False).encode()
    salt = salt or os.urandom(SALT_SIZE)
    nonce = nonce or os.urandom(NONCE_SIZE)
    prefix = struct.pack(">8sHI", MAGIC, VERSION, len(raw)) + raw + salt + nonce
    cipher = AES.new(file_key(master, salt), AES.MODE_GCM, nonce=nonce, mac_len=TAG_SIZE)
    cipher.update(prefix)
    ct, tag = cipher.encrypt_and_digest(plaintext)
    return prefix + ct + tag
