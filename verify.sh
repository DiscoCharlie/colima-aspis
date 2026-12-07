#!/bin/sh
# Run the Aspis offline verification suite (policy validation, Go vet/race tests,
# zero-dependency check, reproducible Linux ARM64 cross-compile, Python tests,
# and plist/shell syntax checks).
set -eu

source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
cd "$source_dir"

printf '==> Validating Jamf configuration profile and LaunchDaemon plist\n'
/usr/bin/plutil -lint jamf/aspis-policy.mobileconfig
/usr/bin/plutil -lint jamf/org.example.colima.aspis.plist

printf '==> Checking shell script syntax\n'
for script in service/prepare-vm.sh jamf/activate-service.sh \
    jamf/self-service-rebuild.sh \
    jamf/build-policy-reader-pkg.sh jamf/build-toolchain-pkg.sh \
    jamf/build-service-pkg.sh verify.sh; do
    /bin/sh -n "$script"
done

printf '==> Validating osquery health pack JSON\n'
python3 -c 'import json; d=json.load(open("osquery/aspis-health.conf")); q=d.get("queries",{}); assert d.get("platform")=="darwin" and len(q)>=5 and "status IS NULL" in q["aspis_health_alert"]["query"]'

printf '==> Validating toolchain-versions.json manifest\n'
python3 -c 'import json, re; d=json.load(open("toolchain-versions.json")); assert all(k in d and d[k]["url"].startswith("https://") and re.fullmatch(r"[0-9a-f]{64}", d[k]["sha256"]) for k in ("colima","lima","dockerCli","python","sysbox"))'

printf '==> Validating policy-reader.swift against sample profile\n'
swift policy-reader.swift --validate-profile jamf/aspis-policy.mobileconfig > /dev/null

if command -v go > /dev/null 2>&1; then
    printf '==> Running Go Docker AuthZ plugin checks, race tests, and reproducible ARM64 build\n'
    (
        cd authz
        export GOTOOLCHAIN=local GOWORK=off
        modules=$(go list -m all)
        [ "$(printf '%s\n' "$modules" | /usr/bin/wc -l | /usr/bin/tr -d ' ')" = '1' ] || {
            printf 'Unexpected third-party Go modules:\n%s\n' "$modules" >&2
            exit 1
        }
        go vet ./...
        go test -race -v ./...
        CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build \
            -mod=readonly -buildvcs=false -trimpath -ldflags='-s -w' \
            -o /dev/null .
    )
else
    printf 'WARNING: go not found on PATH; skipping Go AuthZ plugin tests.\n' >&2
fi

printf '==> Running Python unit tests\n'
python3 -m unittest discover -s tests -q

printf 'All Aspis verification checks passed.\n'
