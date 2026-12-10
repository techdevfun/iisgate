#!/usr/bin/env bash
# Capture a real transcript from live CLI runs. Never hand-edit the output.
set -u
cd "$(dirname "$0")/.."
npm run build >/dev/null
out="demo/transcript.txt"
: > "$out"
run() {
  echo "\$ node dist/cli.js $*" >> "$out"
  node dist/cli.js "$@" >> "$out" 2>&1
  echo "exit: $?" >> "$out"
  echo "" >> "$out"
}
echo "# iisgate 0.1.0 - offline verdict gate for CVE-2026-142748 (NemesIIS)" >> "$out"
echo "" >> "$out"
run scan examples/exposed-app
run check examples/patched-host
run scan examples/core-app
run check examples/container
echo "\$ node dist/cli.js explain | head -n 6" >> "$out"
node dist/cli.js explain | head -n 6 >> "$out"
echo "exit: 0" >> "$out"
wc -l "$out"
