"""Fractum against clean_room, an implementation written from FORMAT.md alone.

Each direction proves something the other cannot: what Fractum writes, a reader
that shares none of its code must read; what a writer that follows FORMAT.md
produces, Fractum must accept. Bytes produced by one side are checked by the
other, never by the side that produced them.
"""

import itertools
import json
import os
import random
from pathlib import Path

import pytest

import clean_room as cr
from conftest import VECTORS, make_zip, share_txt_of
from src.cli import main as cli
from src.crypto import fileformat
from src.errors import AuthenticationError, ShareError
from src.shares import shamir, words
from src.shares.shamir import Share

RNG = random.Random(int.from_bytes(os.urandom(8), "big"))


# ------------------------------------------------------------ published vectors


def test_vectors_read_by_both(bip39, work):
    key = bytes.fromhex((VECTORS / "key.hex").read_text().strip())
    plain = (VECTORS / "vector.zip").read_bytes()
    enc = (VECTORS / "vector.zip.enc").read_bytes()
    shares = {}
    for f in sorted(VECTORS.glob("share_*.txt")):
        p = cr.parse_share(f.read_text(), bip39)
        shares[p["number"]] = p["data"]
        k = p["threshold"]
    for sub in itertools.combinations(sorted(shares), k):
        assert cr.recover({n: shares[n] for n in sub}, k) == key
    assert cr.decrypt(enc, key) == plain

    (work / "v").mkdir()
    for f in VECTORS.glob("share_*.txt"):
        (work / "v" / f.name).write_text(f.read_text())
    (work / "vector.zip.enc").write_bytes(enc)
    cli.decrypt("vector.zip.enc", shares_dir="v", output="out.zip")
    assert (work / "out.zip").read_bytes() == plain


# ------------------------------------------------- Fractum writes, clean_room reads


@pytest.mark.parametrize("t,n", [(2, 2), (2, 3), (3, 5), (5, 9), (2, 16), (15, 16), (16, 16)])
def test_fractum_encrypt_clean_room_decrypt(bip39, work, t, n):
    payload = os.urandom(RNG.randrange(0, 3 * 1024 * 1024))
    src = make_zip(work / "doc.zip", payload)
    r = cli.encrypt(str(src), t, n, "lábel ✓")
    enc = r.enc.read_bytes()
    header, _ = cr.parse_enc(enc)
    assert header == {"label": "lábel ✓", "created": header["created"], "share_set_id": r.share_set_id,
                      "threshold": t, "total": n, "fractum_version": "2.0.0"}

    parsed = [cr.parse_share(share_txt_of(a), bip39) for a in r.archives]
    assert sorted(p["number"] for p in parsed) == list(range(1, n + 1))
    for p in parsed:
        assert (p["set"], p["total"], p["threshold"], p["label"]) == (r.share_set_id, n, t, "lábel ✓")
    data = {p["number"]: p["data"] for p in parsed}
    subsets = list(itertools.combinations(sorted(data), t))
    keys = {cr.recover({i: data[i] for i in sub}, t) for sub in RNG.sample(subsets, min(len(subsets), 200))}
    assert len(keys) == 1
    key = keys.pop()
    assert key != bytes(32)
    assert cr.decrypt(enc, key) == src.read_bytes()
    if t > 2:
        with pytest.raises(cr.Refused):
            cr.recover({i: data[i] for i in range(1, t)}, t - 1)


def test_fractum_split_clean_room_recover():
    """2 000 keys straight through the C extension, every threshold and total."""
    for _ in range(2000):
        n = RNG.randint(2, 16)
        t = RNG.randint(2, n)
        key = bytearray(os.urandom(32))
        pieces = shamir.split(key, t, n)
        sub = RNG.sample(range(1, n + 1), t)
        assert cr.recover({i: bytes(pieces[i - 1]) for i in sub}, t) == key


# ------------------------------------------------- clean_room writes, Fractum reads


def clean_room_set(work, bip39, plain: bytes, t: int, n: int, header: dict, compact: bool):
    key = os.urandom(32)
    set_id = os.urandom(8).hex()
    header = dict(header, share_set_id=set_id, threshold=t, total=n)
    (work / "in.zip.enc").write_bytes(cr.encrypt(plain, key, header, compact=compact))
    (work / "s").mkdir()
    for number, data in cr.split(key, t, n).items():
        text = cr.render_share(set_id, number, n, t, header["label"], header["created"], data, bip39)
        (work / "s" / f"part{number}.txt").write_text(text)
    return key


@pytest.mark.parametrize("compact", [False, True])
@pytest.mark.parametrize("t,n", [(2, 2), (3, 5), (7, 16), (16, 16)])
def test_clean_room_encrypt_fractum_decrypt(bip39, work, t, n, compact):
    plain = make_zip(work / "orig.zip", os.urandom(RNG.randrange(0, 2 * 1024 * 1024))).read_bytes()
    header = {"fractum_version": "2.0.0", "label": "témoin", "created": "2026-12-04 10:00"}
    clean_room_set(work, bip39, plain, t, n, header, compact)
    r = cli.decrypt("in.zip.enc", shares_dir="s", output="out.zip")
    assert (work / "out.zip").read_bytes() == plain
    assert len(r.used) == t and not r.rejected


def test_clean_room_shares_typed_as_words(bip39, work):
    plain = make_zip(work / "orig.zip", os.urandom(1000)).read_bytes()
    header = {"label": "mots", "created": "2026-12-04 10:00", "fractum_version": "2.0.0"}
    clean_room_set(work, bip39, plain, 3, 4, header, compact=False)
    picked = [cr.parse_share((work / "s" / f"part{i}.txt").read_text(), bip39) for i in (4, 1, 3)]

    def typed(threshold):
        assert threshold == 3
        return [Share(number=p["number"], data=bytearray(words.from_words(cr.to_words(p["data"], bip39))),
                      source=f"typed {p['number']}") for p in picked]

    cli.decrypt("in.zip.enc", words=True, output="out.zip", read_words=typed)
    assert (work / "out.zip").read_bytes() == plain


def test_clean_room_set_with_one_share_from_another_set(bip39, work):
    plain = make_zip(work / "orig.zip", os.urandom(1000)).read_bytes()
    header = {"label": "x", "created": "2026-12-04 10:00", "fractum_version": "2.0.0"}
    clean_room_set(work, bip39, plain, 2, 3, header, compact=True)
    p = cr.parse_share((work / "s" / "part3.txt").read_text(), bip39)
    other = cr.split(os.urandom(32), 2, 3)[3]
    (work / "s" / "part3.txt").write_text(
        cr.render_share(p["set"], 3, 3, 2, "x", "2026-12-04 10:00", other, bip39))
    r = cli.decrypt("in.zip.enc", shares_dir="s", output="out.zip")
    assert (work / "out.zip").read_bytes() == plain
    assert [src for src, _ in r.rejected] == ["part3.txt"]


def test_wrong_key_refused_by_both(bip39, work):
    plain = make_zip(work / "orig.zip", os.urandom(1000)).read_bytes()
    header = {"label": "x", "created": "2026-12-04 10:00", "fractum_version": "2.0.0"}
    clean_room_set(work, bip39, plain, 2, 2, header, compact=True)
    enc = (work / "in.zip.enc").read_bytes()
    with pytest.raises(cr.Refused):
        cr.decrypt(enc, os.urandom(32))
    with pytest.raises(AuthenticationError):
        fileformat.decrypt_file(bytearray(os.urandom(32)), "in.zip.enc", "out.zip")
    assert not (work / "out.zip").exists() and not (work / "out.zip.part").exists()


# ------------------------------------------------------------ building blocks


def test_words_agree_on_10000_shares(bip39):
    for _ in range(10000):
        data = os.urandom(32)
        ws = cr.to_words(data, bip39)
        assert words.to_words(bytearray(data)) == ws
        assert bytes(words.from_words(ws)) == data


def test_share_txt_identical(bip39):
    for _ in range(500):
        data = os.urandom(32)
        n = RNG.randint(2, 16)
        t, num = RNG.randint(2, n), RNG.randint(1, n)
        set_id = os.urandom(8).hex()
        mine = cr.render_share(set_id, num, n, t, "étiquette", "2026-12-04 10:00", data, bip39)
        theirs = words.render_share_txt(Share(num, bytearray(data), set_id=set_id, threshold=t, total=n,
                                              label="étiquette"), "2026-12-04 10:00")
        assert theirs == mine
        back = words.parse_share_txt(mine)
        assert (back.number, back.total, back.threshold, back.set_id, bytes(back.data)) == (num, n, t, set_id, data)


def test_bip39_checksum_refused_by_both(bip39):
    """Every single-word substitution that breaks the checksum is refused by both."""
    ws = cr.to_words(os.urandom(32), bip39)
    for pos in range(24):
        for w in RNG.sample(bip39, 40):
            if w == ws[pos]:
                continue
            mutated = ws[:pos] + [w] + ws[pos + 1:]
            try:
                mine = cr.from_words(mutated, bip39)
            except cr.Refused:
                mine = None
            try:
                theirs = bytes(words.from_words(mutated))
            except ShareError:
                theirs = None
            assert mine == theirs, (pos, w)


def test_hkdf_and_header_agree():
    for _ in range(1000):
        master, salt = os.urandom(32), os.urandom(32)
        assert bytes(fileformat.derive_file_key(bytearray(master), salt)) == cr.file_key(master, salt)
    h = fileformat.Header("l", "2026-12-04 10:00", "00112233aabbccdd", 2, 3, "2.0.0")
    assert json.loads(h.to_json()) == h.__dict__


def test_existing_shares_encrypt_clean_room_decrypt(bip39, work):
    """encrypt --existing-shares reuses a set written by clean_room: the new .enc
    opens with the key clean_room split, read by clean_room."""
    plain = make_zip(work / "orig.zip", os.urandom(1000)).read_bytes()
    header = {"label": "reuse", "created": "2026-12-04 10:00", "fractum_version": "2.0.0"}
    key = clean_room_set(work, bip39, plain, 3, 5, header, compact=False)
    second = make_zip(work / "second.zip", os.urandom(50_000))
    r = cli.encrypt(str(second), None, None, "reuse", existing_shares="s")
    assert r.archives == [] and (r.threshold, r.total) == (3, 5)
    enc = r.enc.read_bytes()
    assert cr.parse_enc(enc)[0]["share_set_id"] == r.share_set_id
    assert cr.decrypt(enc, key) == second.read_bytes()
