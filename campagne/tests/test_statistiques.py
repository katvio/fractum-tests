"""Statistical properties: what k - 1 shares reveal, and what random_key draws.

Every threshold is fixed here, before any draw, so that a false alarm has a
stated probability: below 1e-4 per test, and the campaign holds few enough tests
for a red result to mean a defect. A test that fails on a rerun with fresh
randomness is a defect; one that fails once and never again is noise and goes
into the report as such.
"""

import math
import os
from collections import Counter

import pytest

from src.crypto.memory import random_key
from src.shares import shamir

P_MIN = 1e-4


def chi2_sf(x: float, df: int) -> float:
    """Upper tail of chi-squared, Wilson-Hilferty approximation (good for df >= 30)."""
    z = ((x / df) ** (1 / 3) - (1 - 2 / (9 * df))) / math.sqrt(2 / (9 * df))
    return 0.5 * math.erfc(z / math.sqrt(2))


def chi2_uniform(counts, cells: int):
    n = sum(counts)
    expected = n / cells
    x = sum((c - expected) ** 2 / expected for c in counts)
    return x, chi2_sf(x, cells - 1)


def byte_counts(data: bytes):
    c = Counter(data)
    return [c.get(i, 0) for i in range(256)]


# ------------------------------------------------------------- k - 1 shares


@pytest.mark.parametrize("t,n", [(2, 3), (3, 5), (5, 5)])
def test_fewer_than_threshold_shares_look_the_same_for_any_secret(t, n):
    """t - 1 shares of the all-zero key and of the all-0xFF key: each share's
    bytes are uniform, and the two distributions cannot be told apart."""
    draws = 12000
    per_secret = {}
    for name, secret in (("zero", bytes(32)), ("ff", b"\xff" * 32)):
        cols = [bytearray() for _ in range(t - 1)]
        for _ in range(draws):
            pieces = shamir.split(bytearray(secret), t, n)
            for i in range(t - 1):
                cols[i] += pieces[i]
        per_secret[name] = cols
        for i, col in enumerate(cols):
            x, p = chi2_uniform(byte_counts(col), 256)
            assert p > P_MIN, f"share {i + 1} of a {name} key: chi2 {x:.1f}, p {p:.2e}"
        # Bytes at the same position of two shares, as pairs: no dependence
        # between the shares an attacker holds together.
        if t >= 3:
            pairs = Counter((a >> 4) << 4 | (b >> 4) for a, b in zip(cols[0], cols[1]))
            x, p = chi2_uniform([pairs.get(i, 0) for i in range(256)], 256)
            assert p > P_MIN, f"pairs of shares 1 and 2, {name} key: p {p:.2e}"
    for i in range(t - 1):
        a, b = byte_counts(per_secret["zero"][i]), byte_counts(per_secret["ff"][i])
        x = sum((u - v) ** 2 / (u + v) for u, v in zip(a, b) if u + v)
        p = chi2_sf(x, 255)
        assert p > P_MIN, f"share {i + 1}: zero and ff keys differ, chi2 {x:.1f}, p {p:.2e}"


def test_threshold_shares_do_reveal_the_secret():
    """The witness of the test above: with t shares the zero key comes back, so a
    split that ignored the secret would fail here, not pass there."""
    for t, n in ((2, 3), (3, 5), (5, 5)):
        pieces = shamir.split(bytearray(32), t, n)
        rec = shamir.recover([shamir.Share(i + 1, bytearray(pieces[i]), str(i)) for i in range(t)], t)
        assert rec.key == bytearray(32)


# --------------------------------------------------------------- random_key
# NIST SP 800-22 rev. 1a, tests 2.1 (frequency), 2.2 (block frequency, M = 128)
# and 2.3 (runs), on SEQUENCES sequences of 2^20 bits, each made of random_key()
# outputs. Per test: at most MAX_FAILURES sequences below ALPHA (Poisson tail of
# 1e-4 for SEQUENCES * ALPHA = 2), and the p-values uniform over ten bins
# (P-value_T >= 1e-4, section 4.2.2).

SEQUENCES = 200
BITS = 1 << 20
ALPHA = 0.01
MAX_FAILURES = 9


@pytest.fixture(scope="module")
def sequences():
    out = []
    for _ in range(SEQUENCES):
        buf = bytearray()
        while len(buf) < BITS // 8:
            buf += random_key()
        out.append(bytes(buf))
    return out


def frequency(seq: bytes) -> float:
    n = len(seq) * 8
    ones = int.from_bytes(seq, "big").bit_count()
    s = abs(2 * ones - n) / math.sqrt(n)
    return math.erfc(s / math.sqrt(2))


def block_frequency(seq: bytes, m_bytes: int = 16) -> float:
    m = m_bytes * 8
    blocks = len(seq) // m_bytes
    x = 0.0
    for i in range(blocks):
        pi = int.from_bytes(seq[i * m_bytes:(i + 1) * m_bytes], "big").bit_count() / m
        x += (pi - 0.5) ** 2
    x *= 4 * m
    return math.exp(-x / 2) if blocks == 2 else _igamc(blocks / 2, x / 2)


def runs(seq: bytes) -> float:
    n = len(seq) * 8
    v = int.from_bytes(seq, "big")
    pi = v.bit_count() / n
    if abs(pi - 0.5) >= 2 / math.sqrt(n):
        return 0.0
    transitions = (v ^ (v >> 1)).bit_count() - (1 if v >> (n - 1) else 0)
    v_obs = transitions + 1
    num = abs(v_obs - 2 * n * pi * (1 - pi))
    return math.erfc(num / (2 * math.sqrt(2 * n) * pi * (1 - pi)))


def _igamc(a: float, x: float) -> float:
    """Regularized upper incomplete gamma Q(a, x), for large a: normal tail of
    the equivalent chi-squared with 2a degrees of freedom."""
    return chi2_sf(2 * x, int(2 * a))


@pytest.mark.parametrize("name,fn", [("frequency", frequency), ("block frequency", block_frequency),
                                     ("runs", runs)])
def test_random_key_nist(sequences, name, fn):
    ps = [fn(s) for s in sequences]
    failures = sum(p < ALPHA for p in ps)
    assert failures <= MAX_FAILURES, f"{name}: {failures} of {SEQUENCES} sequences below {ALPHA}"
    bins = [0] * 10
    for p in ps:
        bins[min(int(p * 10), 9)] += 1
    x, p_t = chi2_uniform(bins, 10)
    # 9 degrees of freedom: Wilson-Hilferty is still within 1e-3 of the exact tail.
    assert p_t >= 1e-4, f"{name}: p-values not uniform, bins {bins}"


def test_random_key_bytes_and_repeats(sequences):
    data = b"".join(sequences)
    x, p = chi2_uniform(byte_counts(data), 256)
    assert p > P_MIN, f"bytes of random_key: chi2 {x:.1f}, p {p:.2e}"
    keys = [data[i:i + 32] for i in range(0, len(data), 32)]
    assert len(set(keys)) == len(keys)
    assert bytes(32) not in set(keys)


def test_the_statistics_see_a_bad_generator():
    """Witness: the same tests on a generator that repeats its 32 bytes, or
    zeroes half of them, must fail."""
    bad = (os.urandom(16) + bytes(16)) * (BITS // 256)
    assert frequency(bad) < ALPHA and runs(bad) < ALPHA
    x, p = chi2_uniform(byte_counts(bad), 256)
    assert p < P_MIN
