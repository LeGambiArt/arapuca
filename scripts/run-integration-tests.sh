#!/usr/bin/env bash
# Run the Linux integration suites with skip accounting.
#
# The supervisor/UDS-policy/loopback-egress suites gate on host
# capabilities (Yama ptrace_scope, userns availability, python3,
# ...). A gated test that skips prints "skipping:" and returns
# success — so a restricted runner reports a green suite that
# validated nothing. This wrapper fails when EVERY test in a suite
# skipped, so a capability regression on the CI runner (or a test
# that silently stopped running) turns red instead of green.
#
# libtest captures per-test output by default, which would hide the
# "skipping:" lines from the accounting below — so the wrapper passes
# --nocapture unless the caller already set libtest arguments.
#
# The loopback_egress suite additionally gets a zero-skip tripwire:
# its "connect broker unavailable" skip means the deny was never
# enforced, and a capable PR runner must never print it.
#
# Usage: scripts/run-integration-tests.sh [cargo test args...]

set -uo pipefail

suites=(
    adversarial
    supervisor
    uds_policy
    unix_sockets
    unotify
    pidns
    userns
    fd_inheritance
    helper_hardening
    ipcns
    signal_scope
    audit
    loopback_egress
    run
    dispatch
    bridge
    fork_stress
    stdio
    seccomp_debug
)

overall=0
# Probe the namespace capability once: suites that need user
# namespaces legitimately all-skip on hosts without them (containers
# without CAP_SYS_ADMIN, for instance) — there an all-skipped suite
# is the environment, not a regression, and the tripwire below
# downgrades to a loud warning. On a host where the probe SUCCEEDS,
# an all-skipped suite means something broke, and it still fails.
userns_available=0
if unshare --user --net --map-root-user -- /bin/true >/dev/null 2>&1; then
    userns_available=1
fi

for suite in "${suites[@]}"; do
    log=$(mktemp)
    # --nocapture only when the caller passed no libtest args of
    # their own: "--" introduces them, and duplicated output flags
    # would make cargo fail on argument parsing, not on tests.
    extra=()
    if ! printf '%s\n' "$@" | grep -qx -- '--'; then
        extra=(-- --nocapture)
    fi
    if ! cargo test --test "$suite" "$@" "${extra[@]}" 2>&1 | tee "$log"; then
        echo "FAIL: suite $suite failed" >&2
        overall=1
        rm -f "$log"
        continue
    fi
    # tail, not head: head closes the pipe early, which under pipefail
    # makes sed exit 141 and can leave the count empty.
    passed=$(sed -n 's/^test result: ok\. \([0-9]*\) passed.*/\1/p' "$log" | tail -1)
    skipped=$(grep -c 'skipping:' "$log" || true)
    if [ -z "$passed" ]; then
        echo "FAIL: suite $suite produced no result line — it did not run" >&2
        overall=1
        rm -f "$log"
        continue
    fi
    if [ "$passed" -gt 0 ] && [ "$skipped" -ge "$passed" ]; then
        if [ "$userns_available" -eq 1 ]; then
            echo "FAIL: suite $suite ran $passed tests, ALL skipped — validated nothing despite the host having user namespaces (capability regression?)" >&2
            overall=1
            rm -f "$log"
            continue
        fi
        echo "WARN: suite $suite ran $passed tests, ALL skipped — user namespaces unavailable on this host; nothing was validated" >&2
        rm -f "$log"
        continue
    fi
    if [ "$suite" = loopback_egress ] \
        && grep -q 'skipping: connect broker unavailable' "$log"; then
        echo "FAIL: suite loopback_egress skipped enforcement tests — the connect broker was reported unavailable (host capability regression? Yama? wrapper resolution?)" >&2
        overall=1
        rm -f "$log"
        continue
    fi
    echo "ok: suite $suite — $passed passed, $skipped skips" >&2
    rm -f "$log"
done

exit "$overall"
