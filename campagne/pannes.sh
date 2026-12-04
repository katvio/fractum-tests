#!/bin/sh
# Real failures against the release image, from the host, as a holder would hit
# them. fractum's test_faults.py injects errors into system calls from inside
# Python; here the kernel produces them.
#
#   1. disk full during encrypt, at sizes spread from "the input barely fits" to
#      "one page short": exit 1, no traceback, nothing left but the input;
#   2. disk full during decrypt, same sweep: no plaintext, no .part;
#   3. kill -9 during decrypt and during encrypt, on a real disk;
#   4. hostile share archives received by the image: decryption goes through
#      with the good shares, each hostile archive is named and set aside, and
#      nothing is written outside the output.
#
# Usage: campagne/pannes.sh RELEASE_IMAGE HELPER_IMAGE
#   RELEASE_IMAGE  the image under campaign (no shell, entrypoint fractum)
#   HELPER_IMAGE   the campaign image, used for its python3 only
# PANNES_DIR: where the kill -9 test writes its 2 GiB files (default: a
# directory under campagne/, on disk; /tmp is often RAM).
set -eu
release=$1
helper=$2
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d -p "${PANNES_DIR:-$here}" pannes.XXXXXX)
chmod 777 "$work"
vol=fractum-pannes-$$
keeper=fractum-pannes-keeper-$$
cleanup() {
  docker rm -f "$keeper" fractum-pannes-kill-$$ >/dev/null 2>&1 || true
  docker volume rm -f "$vol" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
pass() { echo "ok:   $*"; }

# Python from the helper image, on $work mounted at /w.
py() {
  code=$1; shift
  docker run --rm --network none -u "$(id -u)" -v "$work:/w" -w /w --entrypoint python3 "$helper" -I -c "$code" "$@"
}
run_release() {  # extra docker options in $1, then fractum's arguments
  opts=$1; shift
  # shellcheck disable=SC2086
  docker run --rm --network none --cpus 2 --memory 1g --ulimit memlock=-1 $opts "$release" "$@"
}

# ---------------------------------------------------------- tmpfs held open
# A tmpfs volume is unmounted when its last container stops: a keeper container
# holds it for the whole scenario, and every look inside goes through it.
tmpfs_up() {
  docker volume create --driver local --opt type=tmpfs --opt device=tmpfs \
    --opt "o=size=$1,mode=1777" "$vol" >/dev/null
  docker run -d --name "$keeper" --network none -u "$(id -u)" -v "$vol:/data" -v "$work:/src:ro" \
    --entrypoint python3 "$helper" -c "import time; time.sleep(3600)" >/dev/null
}
tmpfs_down() {
  docker rm -f "$keeper" >/dev/null
  docker volume rm "$vol" >/dev/null
}
in_tmpfs() {
  docker exec "$keeper" python3 -I -c "$1"
}
LIST='import os
for d, _, fs in sorted(os.walk("/data")):
    for f in sorted(fs):
        p = os.path.join(d, f); print(os.path.relpath(p, "/data"), oct(os.stat(p).st_mode & 0o777), os.path.getsize(p))'
USED='import os; s = os.statvfs("/data"); print((s.f_blocks - s.f_bfree) * s.f_frsize)'

# ------------------------------------------------------------- inputs
py 'import os, zipfile
with zipfile.ZipFile("in.zip", "w", zipfile.ZIP_STORED) as z:
    z.writestr("data.bin", os.urandom(1 << 20))'

# ======================================================= 1. disk full, encrypt
tmpfs_up 64m
in_tmpfs 'import shutil; shutil.copy("/src/in.zip", "/data/in.zip")'
base=$(in_tmpfs "$USED")
run_release "-v $vol:/data" encrypt in.zip -t 2 -n 3 -l panne >/dev/null
need=$(in_tmpfs "$USED")
enc_size=$(in_tmpfs 'import os; print(os.path.getsize("/data/in.zip.enc"))')
in_tmpfs 'import os, shutil, zipfile
os.makedirs("/data/keep", exist_ok=True)
for i, a in enumerate(sorted(os.listdir("/data/shares"))[:2]):
    with zipfile.ZipFile("/data/shares/" + a) as z:
        open("/data/keep/share_%d.txt" % i, "wb").write(z.read("share.txt"))'
# Inputs of the decrypt sweep, saved through the keeper into $work.
docker cp "$keeper:/data/in.zip.enc" "$work/in.zip.enc"
docker cp "$keeper:/data/keep" "$work/keep"
tmpfs_down
echo "encrypt needs $need bytes of tmpfs (input $base, .enc $enc_size)"

steps=14
half=7  # sizes 0..6 stop inside the .enc, 7..14 inside the share archives
enc_fail=0; arch_fail=0; i=0
while [ $i -le $steps ]; do
  if [ $i -lt $half ]; then
    size=$(( base + 4096 + (enc_size - 8192) * i / (half - 1) ))
  else
    size=$(( base + enc_size + 4096 + (need - base - enc_size - 8192) * (i - half) / (steps - half) ))
  fi
  size=$(( size / 4096 * 4096 ))
  tmpfs_up "$size"
  in_tmpfs 'import shutil; shutil.copy("/src/in.zip", "/data/in.zip")'
  set +e
  run_release "-v $vol:/data" encrypt in.zip -t 2 -n 3 -l panne >"$work/out.txt" 2>"$work/err.txt"
  rc=$?
  set -e
  left=$(in_tmpfs "$LIST")
  if grep -q Traceback "$work/err.txt"; then
    fail "encrypt, tmpfs $size: traceback"; cat "$work/err.txt"
  elif [ $rc -eq 0 ]; then
    fail "encrypt, tmpfs $size below the $need needed: exit 0"
  elif [ "$rc" -ne 1 ] || [ "$(printf '%s\n' "$left" | cut -d' ' -f1)" != "in.zip" ]; then
    fail "encrypt, tmpfs $size: exit $rc, left: $left"
  else
    if [ $(( size - base )) -lt "$enc_size" ]; then enc_fail=$((enc_fail + 1)); else arch_fail=$((arch_fail + 1)); fi
  fi
  tmpfs_down
  i=$((i + 1))
done
[ $enc_fail -gt 0 ] && [ $arch_fail -gt 0 ] \
  && pass "encrypt on a full disk: $enc_fail stops while writing the .enc, $arch_fail while writing the archives, nothing left but the input" \
  || fail "encrypt sweep did not hit both phases ($enc_fail, $arch_fail)"

# ======================================================= 2. disk full, decrypt
tmpfs_up 64m
in_tmpfs 'import shutil; shutil.copy("/src/in.zip.enc", "/data/in.zip.enc"); shutil.copytree("/src/keep", "/data/keep")'
base=$(in_tmpfs "$USED")
run_release "-v $vol:/data" decrypt in.zip.enc -s keep -o out.zip >/dev/null
need=$(in_tmpfs "$USED")
tmpfs_down
i=0; dec_fail=0
while [ $i -le $steps ]; do
  size=$(( base + 4096 + (need - base - 8192) * i / steps ))
  size=$(( size / 4096 * 4096 ))
  tmpfs_up "$size"
  in_tmpfs 'import shutil; shutil.copy("/src/in.zip.enc", "/data/in.zip.enc"); shutil.copytree("/src/keep", "/data/keep")'
  set +e
  run_release "-v $vol:/data" decrypt in.zip.enc -s keep -o out.zip >"$work/out.txt" 2>"$work/err.txt"
  rc=$?
  set -e
  left=$(in_tmpfs "$LIST" | cut -d' ' -f1 | tr '\n' ' ')
  if grep -q Traceback "$work/err.txt"; then
    fail "decrypt, tmpfs $size: traceback"; cat "$work/err.txt"
  elif [ $rc -ne 1 ] || [ "$left" != "in.zip.enc keep/share_0.txt keep/share_1.txt " ]; then
    fail "decrypt, tmpfs $size: exit $rc, left: $left"
  else
    dec_fail=$((dec_fail + 1))
  fi
  tmpfs_down
  i=$((i + 1))
done
[ $dec_fail -eq $((steps + 1)) ] && pass "decrypt on a full disk: $dec_fail stops, no plaintext and no .part left" \
  || fail "decrypt sweep: $dec_fail clean stops of $((steps + 1))"

# ================================================================ 3. kill -9
kill_when_growing() {  # file to watch, container name
  n=0
  while [ ! -s "$1" ]; do
    n=$((n + 1)); [ $n -gt 2000 ] && return 1
    sleep 0.01
  done
  docker kill -s KILL "$2" >/dev/null
  docker wait "$2" >/dev/null 2>&1 || true
}
mkdir "$work/k"; chmod 777 "$work/k"
py 'import zipfile
with open("k/big.bin", "wb") as f: f.truncate(2 << 30)
with zipfile.ZipFile("k/big.zip", "w", zipfile.ZIP_STORED, allowZip64=True) as z: z.write("k/big.bin", "big.bin")
import os; os.unlink("k/big.bin")'
run_release "-v $work/k:/data" encrypt big.zip -t 2 -n 2 -l kill >/dev/null

docker run -d --name fractum-pannes-kill-$$ --network none --cpus 2 --memory 1g --ulimit memlock=-1 \
  -v "$work/k:/data" "$release" decrypt big.zip.enc -s shares -o out.zip >/dev/null
if kill_when_growing "$work/k/out.zip.part" fractum-pannes-kill-$$; then
  docker rm fractum-pannes-kill-$$ >/dev/null
  if [ -e "$work/k/out.zip" ]; then
    fail "kill -9 during decrypt: out.zip exists"
  elif [ -e "$work/k/out.zip.part" ] && [ "$(stat -c %a "$work/k/out.zip.part")" != 600 ]; then
    fail "kill -9 during decrypt: .part is $(stat -c %a "$work/k/out.zip.part")"
  else
    pass "kill -9 during decrypt: no out.zip, .part left $( [ -e "$work/k/out.zip.part" ] && echo "in 0600, $(stat -c %s "$work/k/out.zip.part") bytes" || echo none)"
  fi
  set +e
  run_release "-v $work/k:/data" decrypt big.zip.enc -s shares -o out.zip >"$work/out.txt" 2>"$work/err.txt"
  rc=$?
  set -e
  echo "note: decrypt run again after the kill: exit $rc, $(tail -n 1 "$work/err.txt" "$work/out.txt" | grep -v '^==>' | grep . | tail -n 1)"
  grep -q Traceback "$work/err.txt" && fail "decrypt after the kill: traceback"
else
  docker rm -f fractum-pannes-kill-$$ >/dev/null
  fail "kill -9 during decrypt: out.zip.part never appeared"
fi
rm -rf "$work/k/out.zip" "$work/k/out.zip.part" "$work/k/shares" "$work/k/big.zip.enc"

docker run -d --name fractum-pannes-kill-$$ --network none --cpus 2 --memory 1g --ulimit memlock=-1 \
  -v "$work/k:/data" "$release" encrypt big.zip -t 2 -n 2 -l kill >/dev/null
if kill_when_growing "$work/k/big.zip.enc" fractum-pannes-kill-$$; then
  docker rm fractum-pannes-kill-$$ >/dev/null
  archives=$(ls "$work/k/shares" 2>/dev/null | wc -l)
  if [ "$archives" -ne 0 ]; then
    fail "kill -9 during encrypt: $archives share archive(s) without a complete .enc"
  else
    pass "kill -9 during encrypt: no share archive"
  fi
  [ -e "$work/k/big.zip.enc" ] && echo "note: kill -9 during encrypt leaves big.zip.enc, $(stat -c %s "$work/k/big.zip.enc") bytes of $(( $(stat -c %s "$work/k/big.zip") + 400 )) or so, under its final name; the next encrypt refuses to overwrite it"
else
  docker rm -f fractum-pannes-kill-$$ >/dev/null
  fail "kill -9 during encrypt: big.zip.enc never appeared"
fi
rm -rf "$work/k"

# ====================================================== 4. hostile archives
mkdir "$work/h" "$work/h/shares"
docker run --rm --entrypoint python3 "$helper" -I -c "import sys; sys.stdout.buffer.write(open('/app/vectors/vector.zip.enc','rb').read())" > "$work/h/vector.zip.enc"
for n in 1 2 3; do
  docker run --rm --entrypoint python3 "$helper" -I -c "print(open('/app/vectors/share_$n.txt').read(), end='')" > "$work/h/share_$n.txt"
done
docker run --rm --entrypoint python3 "$helper" -I -c "import sys; sys.stdout.buffer.write(open('/app/vectors/vector.zip','rb').read())" > "$work/h/expected.zip"
mv "$work/h/share_1.txt" "$work/h/share_2.txt" "$work/h/shares/"
py 'import io, os, stat, zipfile
third = open("h/share_3.txt", "rb").read()
d = "h/shares/"
def make(name, members, method=zipfile.ZIP_DEFLATED):
    with zipfile.ZipFile(d + name, "w", method) as z:
        for info, data in members:
            z.writestr(info, data)
def link(name, target):
    i = zipfile.ZipInfo(name); i.external_attr = (stat.S_IFLNK | 0o777) << 16
    return (i, target)
make("traversal.zip", [("share.txt", third), ("../../evil-traversal", b"x")])
make("backslash.zip", [("share.txt", third), ("..\\..\\evil-backslash", b"x")])
make("absolute.zip", [("share.txt", third), ("/tmp/evil-absolute", b"x")])
make("drive.zip", [("share.txt", third), ("C:/evil-drive", b"x")])
make("symlink.zip", [link("share.txt", b"/etc/passwd")])
make("bomb.zip", [("share.txt", third), ("zeros", bytes(64 << 20))])
make("big-share.zip", [("share.txt", third + os.urandom(1 << 20).hex().encode())], zipfile.ZIP_STORED)
make("no-share.zip", [("readme.txt", b"hello")])
good = io.BytesIO()
with zipfile.ZipFile(good, "w") as z: z.writestr("share.txt", third)
raw = good.getvalue()
open(d + "truncated.zip", "wb").write(raw[: len(raw) // 2])
open(d + "random.zip", "wb").write(os.urandom(4096))
enc = bytearray(raw); enc[6] |= 1  # general purpose flag: encrypted member
enc[raw.rfind(b"PK\x01\x02") + 8] |= 1
open(d + "encrypted.zip", "wb").write(enc)'
chmod -R a+rwX "$work/h"
set +e
run_release "-v $work/h:/data" decrypt vector.zip.enc -s shares -o out.zip >"$work/out.txt" 2>"$work/err.txt"
rc=$?
set -e
if [ $rc -ne 0 ]; then
  fail "hostile archives: exit $rc"; cat "$work/err.txt"
elif ! cmp -s "$work/h/out.zip" "$work/h/expected.zip"; then
  fail "hostile archives: wrong plaintext"
else
  missing=""
  for z in traversal backslash absolute drive symlink bomb big-share no-share truncated random encrypted; do
    grep -q "Share set aside: $z.zip" "$work/out.txt" || missing="$missing $z"
  done
  [ -z "$missing" ] && pass "11 hostile archives set aside by name, plaintext correct" \
    || { fail "hostile archives not named:$missing"; cat "$work/out.txt"; }
fi
strays=$(find "$work" -name 'evil-*' | head -n 5)
[ -z "$strays" ] && pass "nothing written outside the output" || fail "written outside: $strays"

echo
[ $failures -eq 0 ] && echo "pannes: all passed" || echo "pannes: $failures failure(s)"
exit $(( failures > 0 ))
