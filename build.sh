#!/usr/bin/env bash
# Usage: ./build.sh            compile
#        ./build.sh test       compile + run tests
#        ./build.sh run [args] compile + run the CLI (e.g. ./build.sh run --breach)
set -euo pipefail
cd "$(dirname "$0")"

rm -rf out && mkdir -p out
javac -Xlint:all -d out src/passwordstrength/*.java test/passwordstrength/*.java
cp src/passwordstrength/*.txt out/passwordstrength/

case "${1:-}" in
  test) java -cp out passwordstrength.Tests ;;
  run)  shift; java -cp out passwordstrength.Main "$@" ;;
  *)    echo "Built into ./out" ;;
esac
