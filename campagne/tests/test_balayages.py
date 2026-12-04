"""Exhaustive sweeps where fractum's own suite samples.

Every bit of a .enc, every truncation, every subset of shares up to seven, and
the limits of the share count.
"""

import itertools
import os
import shutil
from pathlib import Path

import pytest

import clean_room as cr
from conftest import VECTORS
from src.cli import main as cli
from src.config import MAX_SHARES
from src.crypto import fileformat
from src.errors import FractumError, ShareError, UsageError
from src.shares import shamir
from src.shares.shamir import Share

KEY = bytearray(bytes.fromhex((VECTORS / "key.hex").read_text().strip()))
ENC = (VECTORS / "vector.zip.enc").read_bytes()


def left_behind(directory: Path):
    return sorted(p.name for p in directory.iterdir() if p.name.startswith("out"))


def fractum_written(work):
    """A .enc written by the fractum under test: a format defect shared by its
    writer and its reader passes the round trip, and only shows in a sweep of
    its own output."""
    key = bytearray(os.urandom(32))
    (work / "p.zip").write_bytes(b"PK\x05\x06" + bytes(18) + os.urandom(200))
    header = fileformat.Header("balayage", "2026-12-04 10:00", "00112233aabbccdd", 2, 3, "2.0.0")
    fd = os.open(work / "w.enc", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    fileformat.encrypt_file(key, str(work / "p.zip"), fd, header)
    raw = (work / "w.enc").read_bytes()
    (work / "w.enc").unlink()
    (work / "p.zip").unlink()
    return key, raw


@pytest.mark.parametrize("source", ["published vector", "written by fractum"])
def test_every_bit_of_the_enc(work, source):
    """Each of the 8 x len(.enc) single-bit flips is refused, and leaves no file.

    Through fileformat.decrypt_file with the right key: the flip has to be caught
    by the format, not by a share mismatch. The independent decoder must refuse
    the same flips.
    """
    key, enc = (KEY, ENC) if source == "published vector" else fractum_written(work)
    accepted = []
    for bit in range(len(enc) * 8):
        raw = bytearray(enc)
        raw[bit // 8] ^= 1 << (bit % 8)
        (work / "f.enc").write_bytes(raw)
        try:
            fileformat.decrypt_file(key, "f.enc", "out.zip")
            accepted.append(bit)
        except FractumError:
            assert left_behind(work) == [], bit
        for p in work.glob("out*"):
            p.unlink()
        with pytest.raises(cr.Refused):
            cr.decrypt(bytes(raw), bytes(key))
    assert accepted == [], f"{len(accepted)} flips accepted, first at byte {accepted[0] // 8}"


def test_every_bit_of_the_header_through_the_cli(work):
    """The header drives share recovery (threshold, set id) before the tag is
    checked: each flip in it goes through the whole decrypt command."""
    shutil.copytree(VECTORS, work / "v", ignore=shutil.ignore_patterns("vector.zip", "key.hex", "*.enc"))
    header_end = 14 + int.from_bytes(ENC[10:14], "big")
    for bit in range(header_end * 8):
        raw = bytearray(ENC)
        raw[bit // 8] ^= 1 << (bit % 8)
        (work / "f.enc").write_bytes(raw)
        with pytest.raises(FractumError):
            cli.decrypt("f.enc", shares_dir="v", output="out.zip")
        assert left_behind(work) == [], bit


def test_every_truncation_and_extension(work):
    for cut in range(len(ENC)):
        (work / "f.enc").write_bytes(ENC[:cut])
        with pytest.raises(FractumError):
            fileformat.decrypt_file(KEY, "f.enc", "out.zip")
        assert left_behind(work) == [], cut
    for extra in (b"\x00", os.urandom(1), os.urandom(16), os.urandom(4096)):
        (work / "f.enc").write_bytes(ENC + extra)
        with pytest.raises(FractumError):
            fileformat.decrypt_file(KEY, "f.enc", "out.zip")
        assert left_behind(work) == []


def shares_of(pieces, numbers):
    return [Share(n, bytearray(pieces[n - 1]), f"s{n}") for n in numbers]


@pytest.mark.parametrize("n", range(2, 8))
def test_every_subset_up_to_seven(n):
    """For each threshold t <= n: each of the 2^n subsets recovers iff it has t shares."""
    for t in range(2, n + 1):
        key = bytearray(os.urandom(32))
        pieces = [bytes(p) for p in shamir.split(key, t, n)]
        for size in range(0, n + 1):
            for sub in itertools.combinations(range(1, n + 1), size):
                if size >= t:
                    rec = shamir.recover(shares_of(pieces, sub), t)
                    assert rec.key == key and not rec.rejected, (t, n, sub)
                else:
                    with pytest.raises(ShareError):
                        shamir.recover(shares_of(pieces, sub), t)


@pytest.mark.parametrize("n", range(3, 8))
def test_every_subset_with_one_damaged_share(n):
    """One damaged share among the subset: recovered iff t intact ones remain, and
    the damaged one is named whenever the key comes back."""
    for t in range(2, n):
        key = bytearray(os.urandom(32))
        pieces = [bytes(p) for p in shamir.split(key, t, n)]
        for size in range(t, n + 1):
            for sub in itertools.combinations(range(1, n + 1), size):
                bad = sub[0]
                shares = shares_of(pieces, sub)
                shares[0].data[os.urandom(1)[0] % 32] ^= 1 + os.urandom(1)[0] % 255
                if size - 1 >= t:
                    rec = shamir.recover(shares, t)
                    assert rec.key == key, (t, n, sub)
                    assert [s for s, _ in rec.rejected] == [f"s{bad}"], (t, n, sub)
                else:
                    with pytest.raises(ShareError):
                        shamir.recover(shares, t)


@pytest.mark.parametrize("t", [2, 3, MAX_SHARES - 1, MAX_SHARES])
def test_sixteen_shares_every_x(t):
    key = bytearray(os.urandom(32))
    pieces = [bytes(p) for p in shamir.split(key, t, MAX_SHARES)]
    subsets = list(itertools.combinations(range(1, MAX_SHARES + 1), t))
    step = max(1, len(subsets) // 3000)
    for sub in subsets[::step] + [subsets[-1]]:
        assert shamir.recover(shares_of(pieces, sub), t).key == key
        assert cr.recover({i: pieces[i - 1] for i in sub}, t) == key


@pytest.mark.parametrize("t,n", [(1, 2), (0, 3), (3, 2), (2, 1), (2, MAX_SHARES + 1), (17, 17), (-1, 5)])
def test_out_of_range_parameters(work, t, n):
    (work / "doc.zip").write_bytes(b"PK\x05\x06" + bytes(18))
    with pytest.raises(UsageError):
        cli.encrypt("doc.zip", t, n, "x")
    assert sorted(p.name for p in work.iterdir()) == ["doc.zip", "net", "proc"]


def test_sixteen_shares_end_to_end(work, bip39):
    from conftest import make_zip, share_txt_of
    src = make_zip(work / "doc.zip", os.urandom(200_000))
    r = cli.encrypt(str(src), MAX_SHARES, MAX_SHARES, "seize")
    assert len(r.archives) == MAX_SHARES
    out = cli.decrypt(str(r.enc), shares_dir="shares", output="back.zip")
    assert (work / "back.zip").read_bytes() == src.read_bytes() and len(out.used) == MAX_SHARES
    (work / "back.zip").unlink()
    r.archives[0].unlink()
    with pytest.raises(ShareError):
        cli.decrypt(str(r.enc), shares_dir="shares", output="back.zip")
    assert not (work / "back.zip").exists()
