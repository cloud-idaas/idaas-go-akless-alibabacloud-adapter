#!/bin/sh
# Check the actual ZIP from a shallow tag checkout, using a local fixture dependency.
set -eu
scripts_dir=$(cd scripts && pwd)
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
cd "$scratch"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_ALLOW_PROTOCOL=file
export GIT_AUTHOR_NAME=CI GIT_AUTHOR_EMAIL=ci@example.com
export GIT_COMMITTER_NAME=CI GIT_COMMITTER_EMAIL=ci@example.com
export GOPROXY=direct GOSUMDB=off GOWORK=off GOFLAGS=-modcacherw
export GOMODCACHE="$scratch/modcache"
library=github.com/cloud-idaas/release-assets-library
export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0="url.$scratch/library.insteadOf"
export GIT_CONFIG_VALUE_0="https://$library"
tag=v0.1.0

git init -q library
cd library
go mod init "$library"
echo 'package library; func Message() string { return "fixture" }' > library.go
echo 'Fixture library license' > LICENSE.txt
echo 'Fixture library notices' > NOTICE
git add .
git commit -qm library
git tag "$tag"
cd ..

git init -q app
cd app
go mod init example.com/release-assets
printf 'package main\nimport ("%s"; "fmt")\nfunc main() { fmt.Println(library.Message()) }\n' "$library" > main.go
go get "$library@$tag"
mkdir scripts
cp "$scripts_dir"/release-version.sh scripts/
echo 'Fixture application license' > LICENSE
echo 'Fixture application notice' > NOTICE
git add .
git commit -qm application
git tag -a "$tag" -m "$tag"
cd ..
git -c advice.detachedHead=false clone -q --depth=1 --branch "$tag" "file://$scratch/app" checkout
cd checkout
go build -o "$scratch/example" .
python3 "$scripts_dir/package-release-examples.py" "$tag" "$scratch/assets" "$scratch/example"
python3 - "$scratch" "$library@$tag" "$(go env GOVERSION)" "$(go env GOROOT)" <<'PY'
import sys
from pathlib import Path
from zipfile import ZipFile

scratch, module, runtime, goroot = sys.argv[1:]
scratch = Path(scratch)
with ZipFile(next((scratch / "assets").glob("*.zip"))) as archive:
    assert archive.testzip() is None
    for entry, origin in [
        ("example", scratch / "example"),
        ("LICENSE", Path("LICENSE")),
        ("NOTICE", Path("NOTICE")),
        (f"third_party/{module}/LICENSE.txt", scratch / "library/LICENSE.txt"),
        (f"third_party/{module}/NOTICE", scratch / "library/NOTICE"),
        (f"third_party/{runtime}/LICENSE", Path(goroot) / "LICENSE"),
    ]:
        assert archive.read(entry) == origin.read_bytes(), entry
PY
if python3 "$scripts_dir/package-release-examples.py" v0.1.1 "$scratch/wrong-tag" "$scratch/example" >"$scratch/rejected.log" 2>&1; then
  echo "accepted a binary labeled with the wrong tag" >&2
  exit 1
fi
grep -q 'expected example.com/release-assets@v0.1.1' "$scratch/rejected.log"
