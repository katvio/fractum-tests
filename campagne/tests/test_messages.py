"""No key and no share in what Fractum prints, on any path.

Gap found while mapping the 1.x tests (TestKeyNotInErrorMessages): fractum's V2
suite checks memory with memscan.py, not the text a holder sees, copies or
pastes into a ticket. The key and the shares are built here by clean_room, so
the test knows every secret it looks for.
"""

import base64
import os

import pytest

import clean_room as cr
from conftest import make_zip
from src.cli import main as cli


def forms(secret: bytes):
    return {secret.hex(), secret.hex().upper(), base64.b64encode(secret).decode(), secret.decode("latin-1")}


def word_runs(data: bytes, bip39, size=3):
    ws = cr.to_words(data, bip39)
    return {" ".join(ws[i:i + size]) for i in range(len(ws) - size + 1)}


@pytest.fixture
def case(work, bip39):
    plain = make_zip(work / "orig.zip", os.urandom(5000)).read_bytes()
    key, set_id = os.urandom(32), os.urandom(8).hex()
    header = {"label": "messages", "created": "2026-12-04 10:00", "share_set_id": set_id,
              "threshold": 3, "total": 5, "fractum_version": "2.0.0"}
    enc = cr.encrypt(plain, key, header)
    (work / "in.zip.enc").write_bytes(enc)
    shares = cr.split(key, 3, 5)
    secrets = forms(key)
    for data in shares.values():
        secrets |= forms(data) | word_runs(data, bip39)

    def write(numbers, directory="s", data=None):
        d = work / directory
        d.mkdir(exist_ok=True)
        for n in numbers:
            payload = (data or shares)[n]
            (d / f"p{n}.txt").write_text(cr.render_share(set_id, n, 5, 3, "messages", "2026-12-04 10:00",
                                                          payload, bip39))
        return str(d)

    return {"work": work, "enc": enc, "key": key, "shares": shares, "secrets": secrets, "write": write,
            "set_id": set_id}


def run(capsys, *argv):
    code = cli.run(list(argv))
    out = capsys.readouterr()
    return code, out.out + out.err


def assert_clean(text, case):
    for s in case["secrets"]:
        assert s not in text, f"secret material in output: {text!r}"


def test_success_and_set_aside_share(case, capsys, bip39):
    d = case["write"]([1, 2, 3])
    other = cr.split(os.urandom(32), 3, 5)
    case["write"]([4], data=other)
    code, text = run(capsys, "decrypt", "in.zip.enc", "-s", d, "-o", "out.zip")
    assert code == 0 and "p4.txt" in text
    assert_clean(text, case)


def test_too_few_shares(case, capsys):
    d = case["write"]([1, 2])
    code, text = run(capsys, "decrypt", "in.zip.enc", "-s", d, "-o", "out.zip")
    assert code == 2
    assert_clean(text, case)


def test_all_shares_damaged(case, capsys):
    bad = {n: bytes(b ^ 0x5A for b in data) for n, data in case["shares"].items()}
    d = case["write"]([1, 2, 3, 4, 5], data=bad)
    code, text = run(capsys, "decrypt", "in.zip.enc", "-s", d, "-o", "out.zip")
    assert code == 2
    assert_clean(text, case)


def test_shares_of_another_key_under_the_same_set_id(case, capsys):
    """bc-shamir's digest passes, AES-GCM fails: the wrong key reaches the cipher."""
    wrong = os.urandom(32)
    case["secrets"] |= forms(wrong)
    d = case["write"]([1, 2, 3], data=cr.split(wrong, 3, 5))
    code, text = run(capsys, "decrypt", "in.zip.enc", "-s", d, "-o", "out.zip")
    assert code == 3
    assert_clean(text, case)


def test_tampered_tag_and_header(case, capsys):
    d = case["write"]([1, 2, 3])
    for pos in (len(case["enc"]) - 1, 20):
        raw = bytearray(case["enc"])
        raw[pos] ^= 0x01
        (case["work"] / "bad.zip.enc").write_bytes(raw)
        code, text = run(capsys, "decrypt", "bad.zip.enc", "-s", d, "-o", "out.zip")
        assert code in (1, 3)
        assert_clean(text, case)


def test_bad_checksum_word_and_unreadable_share(case, capsys, bip39):
    d = case["write"]([1, 2, 3])
    p = case["work"] / "s" / "p1.txt"
    lines = p.read_text().splitlines()
    tokens = lines[7].split()
    tokens[1] = "zoo" if tokens[1] != "zoo" else "abandon"
    lines[7] = "  " + " ".join(tokens)
    p.write_text("\n".join(lines) + "\n")
    (case["work"] / "s" / "p9.txt").write_text("Fractum 2 share\nset: x\n")
    code, text = run(capsys, "decrypt", "in.zip.enc", "-s", d, "-o", "out.zip")
    assert code == 2
    assert_clean(text, case)


def test_output_exists_and_encrypt_with_existing_shares(case, capsys):
    d = case["write"]([1, 2, 3, 4])
    (case["work"] / "out.zip").write_bytes(b"x")
    code, text = run(capsys, "decrypt", "in.zip.enc", "-s", d, "-o", "out.zip")
    assert code == 1
    assert_clean(text, case)
    make_zip(case["work"] / "second.zip", os.urandom(100))
    code, text = run(capsys, "encrypt", "second.zip", "-l", "again", "--existing-shares", d)
    assert code == 0
    assert_clean(text, case)
