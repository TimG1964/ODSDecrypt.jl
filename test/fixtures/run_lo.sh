#!/usr/bin/env bash
# Run Module1.xba (LibreOffice Basic) headless in a throwaway profile.
#   run_lo.sh JOBS OUT
# JOBS is a UTF-8, tab-separated job file (see Module1.xba); results go to OUT.
# Used by make_fixtures.jl (fixture generation) and by the LibreOffice oracle
# check of files written by encrypt_ods. Needs LibreOffice; not used in CI.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
S="${SOFFICE:-/c/Program Files/LibreOffice/program/soffice.com}"
PROF="$HERE/out/lo-profile"
PROFURL="file:///$(cygpath -m "$PROF")"
mkdir -p "$HERE/out"
# 1. create the profile (a no-op conversion)
if [ ! -d "$PROF/user/basic/Standard" ]; then
  echo "x" > "$HERE/out/init.csv"
  timeout 180 "$S" -env:UserInstallation="$PROFURL" --headless --norestore \
    --convert-to ods --outdir "$(cygpath -w "$HERE/out")" "$(cygpath -w "$HERE/out/init.csv")" >/dev/null 2>&1
fi
# 2. install the macro and run it
cp "$HERE/Module1.xba" "$PROF/user/basic/Standard/Module1.xba"
export ODSD_JOBS="$(cygpath -aw "$1")"
export ODSD_OUT="$(cygpath -aw "$2")"
rm -f "$2"
timeout "${LO_TIMEOUT:-600}" "$S" -env:UserInstallation="$PROFURL" --headless --norestore \
  "macro:///Standard.Module1.Main" >/dev/null 2>&1
cat "$2"
