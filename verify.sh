#!/bin/sh
# Run the Aspis offline verification suite (policy validation, Go AuthZ tests,
# Python supervisor/relay unit tests, and plist/shell syntax checks).
set -eu

source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
cd "$source_dir"

printf '==> Validating Jamf configuration profile and LaunchDaemon plist\n'
/usr/bin/plutil -lint jamf/aspis-policy.mobileconfig
/usr/bin/plutil -lint jamf/org.example.colima.aspis.plist

printf '==> Checking shell script syntax\n'
for script in service/prepare-vm.sh jamf/activate-service.sh jamf/check-vm-freshness.sh \
    jamf/aspis-inventory.sh jamf/build-policy-reader-pkg.sh jamf/build-toolchain-pkg.sh \
    jamf/build-service-pkg.sh verify.sh; do
    /bin/sh -n "$script"
done

printf '==> Validating policy-reader.swift against sample profile\n'
swift policy-reader.swift --validate-profile jamf/aspis-policy.mobileconfig > /dev/null

if command -v go > /dev/null 2>&1; then
    printf '==> Running Go Docker AuthZ plugin tests and Linux ARM64 cross-compile check\n'
    (
        cd authz
        go test -v ./...
        GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -o /dev/null .
    )
else
    printf 'WARNING: go not found on PATH; skipping Go AuthZ plugin tests.\n' >&2
fi

printf '==> Running Python unit tests\n'
python3 -m unittest discover -s tests -q

printf 'All Aspis verification checks passed.\n'
