# Fractum pre-release campaign

[![Campaign](https://github.com/katvio/fractum-tests/actions/workflows/campagne.yml/badge.svg)](https://github.com/katvio/fractum-tests/actions/workflows/campagne.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

Tests run against [Fractum](https://github.com/katvio/fractum) before each
release, on top of the suite that runs on every pull request in the Fractum
repository itself.

Since Fractum 2.0, the tests of every pull request live with the code: unit and
regression tests, fuzzing, mutation testing, the C core under ASan and UBSan,
memory scans and the offline path. This repository keeps only what shares no
code with Fractum or is too heavy for each pull request:

| Part | What it does |
|---|---|
| [`campagne/tests/clean_room.py`](campagne/tests/clean_room.py) | A decoder and an encoder written from Fractum's `FORMAT.md` alone, with another AES library. Fractum's output must open with it, and its output must open with Fractum |
| [`campagne/tests/test_balayages.py`](campagne/tests/test_balayages.py) | Every bit of a `.enc` flipped, every truncation, every subset of shares up to seven, the 16-share limit |
| [`campagne/tests/test_statistiques.py`](campagne/tests/test_statistiques.py) | Fewer shares than the threshold reveal nothing measurable (chi-squared), and the key generator passes NIST SP 800-22 frequency, block frequency and runs tests |
| [`campagne/tests/test_messages.py`](campagne/tests/test_messages.py) | No key and no share in anything Fractum prints |
| [`campagne/pannes.sh`](campagne/pannes.sh) | Real failures against the release image: full disk at every stage, `kill -9`, hostile share archives |
| Fractum's fuzz targets | Run with 20,000 examples each instead of 300 |

The commit under campaign is in [`FRACTUM_REF`](FRACTUM_REF). Each campaign
writes its report to [`campagne/rapports/`](campagne/rapports/).

## Running it

Docker only, two CPUs and 2 GiB per container:

```sh
campagne/run.sh                      # clones katvio/fractum at FRACTUM_REF
campagne/run.sh ../fractum           # or a local tree
FUZZ_EXAMPLES=300 campagne/run.sh    # quick pass
```

The procedure, the tools and how a result is read are in
[`campagne/README.md`](campagne/README.md).

## Fractum 1.x

The 1.x suites (221 tests against 1.4.2 on Linux, macOS and Windows) were
removed for 2.0. They remain in the history of `main`, last at commit `231bdae`.
[`campagne/correspondance-1x.md`](campagne/correspondance-1x.md) maps each of
them to the 2.0 test that took over, or says why it no longer applies.

## License

Apache 2.0, see [LICENSE](LICENSE). "Fractum" is a trademark of KATVIO, see
[TRADEMARK.md](TRADEMARK.md).
