"""Shared fixtures. The campaign runs in /app of the fractum test image: `src`
is the code under test, clean_room is the independent implementation."""

import os
import zipfile
from pathlib import Path

import pytest

import clean_room as cr
from src.crypto import machine

CAMPAGNE = Path(__file__).resolve().parent.parent
VECTORS = Path(os.environ.get("FRACTUM_HOME", "/app")) / "vectors"


@pytest.fixture(scope="session")
def bip39():
    return cr.wordlist(CAMPAGNE / "bip39-english.txt")


@pytest.fixture
def work(tmp_path, monkeypatch):
    """A machine with AES-NI, no swap, no network, as fractum's own suite fakes it."""
    monkeypatch.chdir(tmp_path)
    proc = tmp_path / "proc"
    proc.mkdir()
    (proc / "cpuinfo").write_text("processor : 0\nflags : fpu sse2 aes pclmulqdq avx\n")
    (proc / "swaps").write_text("Filename Type Size Used Priority\n")
    (proc / "cmdline").write_text("BOOT_IMAGE=/vmlinuz ro init_on_free=1\n")
    (tmp_path / "net").mkdir()
    monkeypatch.setattr(machine, "PROC", proc)
    monkeypatch.setattr(machine, "SYS_NET", tmp_path / "net")
    return tmp_path


def make_zip(path: Path, payload: bytes) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as z:
        z.writestr("data.bin", payload)
    return path


def share_txt_of(archive: Path) -> str:
    with zipfile.ZipFile(archive) as z:
        return z.read("share.txt").decode()
