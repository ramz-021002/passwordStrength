#!/usr/bin/env bash
# Usage: ./build.sh            compile
#        ./build.sh test       compile + run tests
#        ./build.sh jar        compile + build passwordstrength.jar (runnable: java -jar passwordstrength.jar)
#        ./build.sh run [args] compile + run the CLI (e.g. ./build.sh run --breach)
set -euo pipefail
cd "$(dirname "$0")"

rm -rf out && mkdir -p out/main out/test
javac -Xlint:all -d out/main src/passwordstrength/*.java
cp src/passwordstrength/*.txt out/main/passwordstrength/
# bundle the leaked-password list so it works from any directory and inside the jar
if compgen -G "wordlists/*.txt" > /dev/null; then cp wordlists/*.txt out/main/passwordstrength/; fi

case "${1:-}" in
  test)
    javac -Xlint:all -cp out/main -d out/test test/passwordstrength/*.java
    java -cp out/main:out/test passwordstrength.Tests ;;
  jar)
    jar --create --file passwordstrength.jar --main-class passwordstrength.Main -C out/main .
    echo "Built passwordstrength.jar ($(du -h passwordstrength.jar | cut -f1)). Run: java -jar passwordstrength.jar --help" ;;
  run)
    shift; java -cp out/main passwordstrength.Main "$@" ;;
  *)
    echo "Built into ./out/main" ;;
esac
