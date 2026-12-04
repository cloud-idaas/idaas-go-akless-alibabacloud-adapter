#!/bin/sh
set -eu

check_dependencies() {
  example=$1
  expected=$2
  dependencies=$(go list -mod=readonly -tags="example_$example" -deps ./examples)
  actual=$(printf '%s\n' "$dependencies" | awk -F/ '
    $1 == "github.com" && $2 == "aliyun" &&
    $3 ~ /^(aliyun-oss-go-sdk|alibabacloud-oss-go-sdk-v2|aliyun-log-go-sdk)$/ {print $3}' | sort -u)
  if [ "$actual" != "$expected" ]; then
    printf '%s: expected service SDKs <%s>, found <%s>\n' "$example" "$expected" "$actual" >&2
    return 1
  fi
}

check_dependencies generic ''
check_dependencies oss_v1 aliyun-oss-go-sdk
check_dependencies oss_v2 alibabacloud-oss-go-sdk-v2
check_dependencies sls aliyun-log-go-sdk
