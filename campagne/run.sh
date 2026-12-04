#!/bin/sh
# Pre-release campaign of Fractum (V2-42, V2-45, V2-47). Builds the release image
# from the commit under campaign, runs the campaign against it, and writes
# campagne/rapports/<version>.md.
#
# Usage: campagne/run.sh [FRACTUM_SRC]
#   FRACTUM_SRC  a fractum source tree; without it, katvio/fractum is cloned at
#                the commit named in FRACTUM_REF.
#   FUZZ_EXAMPLES  examples per fuzz target (default 20000; 300 on every PR).
#
# Bounded on purpose: two CPUs and 2 GiB per container, one container at a time.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
fuzz=${FUZZ_EXAMPLES:-20000}
limits="--network none --cpus 2 --memory 2g --ulimit memlock=-1"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
if [ $# -ge 1 ]; then
  src=$(cd "$1" && pwd)
else
  ref=$(grep -v '^#' "$root/FRACTUM_REF" | head -n 1)
  git clone --quiet https://github.com/katvio/fractum.git "$tmp/fractum"
  git -C "$tmp/fractum" checkout --quiet "$ref"
  src=$tmp/fractum
fi
commit=$(git -C "$src" rev-parse HEAD)
dirty=$(git -C "$src" status --porcelain --untracked-files=no | wc -l)

echo "== images (fractum $commit, $dirty modified file(s))"
docker build -q -t fractum:campagne "$src" >/dev/null
docker build -q --build-arg IMAGE=fractum:campagne -f "$src/tests/Dockerfile" -t fractum-tests:campagne "$src" >/dev/null
docker build -q --build-arg TESTS_IMAGE=fractum-tests:campagne -t fractum-campagne "$here" >/dev/null
release_id=$(docker image inspect --format '{{.Id}}' fractum:campagne)
version=$(docker run --rm --network none --entrypoint python3 fractum:campagne -I -c "from src.config import VERSION; print(VERSION)")
tools=$(docker run --rm --network none --entrypoint python3 fractum-campagne -c "
import sys, importlib.metadata as m
print('Python', sys.version.split()[0] + ',', ', '.join(p + ' ' + m.version(p) for p in ('pytest', 'hypothesis', 'pycryptodome')))")

mkdir -m 777 "$tmp/out"
status=0
part() {  # name, then the command; its output goes to $tmp/<name>.log
  name=$1; shift
  echo "== $name"
  if "$@" >"$tmp/$name.log" 2>&1; then echo ok; echo 0 >"$tmp/$name.rc"; else echo FAILED; echo 1 >"$tmp/$name.rc"; status=1; fi
  tail -n 3 "$tmp/$name.log"
}
# shellcheck disable=SC2086
part campagne docker run --rm $limits -v "$tmp/out:/out" fractum-campagne /campagne/tests \
  -q --junitxml=/out/campagne.xml --durations=5
# shellcheck disable=SC2086
part fuzz docker run --rm $limits -e FRACTUM_FUZZ_EXAMPLES="$fuzz" -v "$tmp/out:/out" fractum-campagne \
  /app/tests/test_fuzz.py -q --junitxml=/out/fuzz.xml
part pannes sh "$here/pannes.sh" fractum:campagne fractum-campagne

summary() { grep -E '^[0-9]+ (passed|failed)|[0-9]+ (passed|failed).* in [0-9.]+s' "$tmp/$1.log" | tail -n 1 | sed 's/=//g; s/^ *//; s/ *$//'; }
verdict() { [ "$(cat "$tmp/$1.rc")" = 0 ] && echo "vert" || echo "ROUGE"; }

report="$here/rapports/v$version.md"
{
  echo "# Campagne d'avant release, Fractum $version"
  echo
  echo "**Date** $(date -u +%Y-%m-%d)"
  echo
  echo "**Commit** $commit$( [ "$dirty" -gt 0 ] && echo " (+ $dirty fichier(s) modifié(s) non commité(s) : campagne de répétition, pas de release)")"
  echo
  echo "**Image de release** $release_id"
  echo
  echo "**Outils** $tools"
  echo
  echo "| Partie | Résultat | Détail |"
  echo "|---|---|---|"
  echo "| Différentiel, balayages, statistiques, messages | $(verdict campagne) | $(summary campagne) |"
  echo "| Fuzz, $fuzz exemples par cible, graine fixe (derandomize) | $(verdict fuzz) | $(summary fuzz) |"
  echo "| Pannes réelles contre l'image | $(verdict pannes) | $(tail -n 1 "$tmp/pannes.log") |"
  echo
  echo "## Pannes réelles"
  echo
  echo '```'
  grep -E '^(ok|FAIL|note):' "$tmp/pannes.log"
  echo '```'
  echo
  echo "## Durées les plus longues"
  echo
  echo '```'
  sed -n '/slowest/,/^$/p' "$tmp/campagne.log" | grep -E '^[0-9.]+s'
  echo '```'
  for name in campagne fuzz; do
    if [ "$(cat "$tmp/$name.rc")" != 0 ]; then
      echo
      echo "## Échecs : $name"
      echo
      echo '```'
      grep -E '^(FAILED|ERROR)' "$tmp/$name.log"
      echo '```'
    fi
  done
  echo
  echo "## Revue IA du diff depuis la dernière release"
  echo
  echo "Faite à la main selon revue-ia.md. Modèle, diff revu et constats à reporter ici."
} >"$report"
echo "== rapport : $report"
exit $status
