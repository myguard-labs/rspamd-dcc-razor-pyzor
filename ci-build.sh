#!/usr/bin/env bash
# CI / local test runner for rspamd-dcc-razor-pyzor.
#
# The backend is a static Go binary (gozer) — its source lives in its own repo,
# pulled in here as the docker/gozer submodule — that speaks Razor (gazor),
# Pyzor (gyzor) and DCC (gdcc) all in-process. Deps are vendored, so all Go
# stages build offline.
#
# Stages (each skipped with a notice if its tool is absent, so this runs in a
# minimal env; CI installs the tools so nothing is skipped there):
#   lint   — shellcheck (shell) + gofmt + go vet + luacheck (rspamd lua plugin)
#   unit   — go test (HTTP layer + config + cache + DCC parse; razor/pyzor
#            networks are not contacted — gazor/gyzor have their own suites)
#            + prove (SpamAssassin plugin against a fake local backend)
#   docker — build the image, run it, smoke-test the HTTP API, clean up
#            (needs docker, curl and the docker/gozer submodule).
#            Enabled when docker is present; force-skip with DRP_CI_DOCKER=0.
#
# Usage:  ./ci-build.sh [lint|unit|docker|all]   (default: all)
set -euo pipefail
cd "$(dirname "$0")"

want="${1:-all}"
rc=0
note() { printf '\n\033[1m== %s ==\033[0m\n' "$*"; }
skip() { printf '   (skip: %s)\n' "$*"; }

# Run go in the gozer module dir (docker/gozer submodule) regardless of cwd.
go_() { (cd docker/gozer && go "$@"); }

run_lint() {
    note "lint"
    if command -v shellcheck >/dev/null; then
        # SC1091: env files are sourced at runtime; not available to follow here.
        # (gozer is the distroless entrypoint now — no s6/healthcheck shell.)
        shellcheck -s sh -e SC1091 dovecot/drp-report ci/*.sh || rc=1
    else skip "shellcheck not installed"; fi

    if command -v go >/dev/null; then
        local unformatted
        unformatted=$(cd docker/gozer && gofmt -l cmd internal)
        if [ -n "$unformatted" ]; then
            echo "FAIL: gofmt needed on:"; echo "$unformatted"; rc=1
        fi
        go_ vet ./... || rc=1
    else skip "go not installed"; fi

    if command -v luacheck >/dev/null; then
        luacheck rspamd/plugins/ || rc=1
    else skip "luacheck not installed"; fi
}

run_unit() {
    note "unit (go test)"
    if command -v go >/dev/null; then
        go_ test ./... || rc=1
    else skip "go not installed"; fi

    note "unit (SpamAssassin plugin)"
    if perl -MMail::SpamAssassin -e1 2>/dev/null; then
        prove ci/spamassassin.t || rc=1
    else skip "Mail::SpamAssassin not installed"; fi
}

run_docker() {
    note "docker integration"
    if [ "${DRP_CI_DOCKER:-1}" = "0" ] || ! command -v docker >/dev/null; then
        skip "docker disabled or absent"; return
    fi
    command -v curl >/dev/null || { skip "curl not installed"; return; }
    local img="drp-ci:test" tok="ci-token-$$"
    # Not local: the EXIT trap also runs when `set -e` ends the script here.
    name="drp-ci-$$"
    docker build -f docker/Dockerfile-deb -t "$img" docker/ || { rc=1; return; }
    trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
    # The backends point at a closed local port: this check must not query the
    # public DCC, Razor and Pyzor networks.
    docker run -d --name "$name" --read-only -p 127.0.0.1::8077 \
        -e GOZER_TOKEN="$tok" -e GOZER_BACKEND_TIMEOUT=2 \
        -e DCC_SERVERS=127.0.0.1:1 -e GYZOR_SERVERS=127.0.0.1:1 \
        -e GAZOR_DISCOVERY=127.0.0.1:1 "$img" >/dev/null \
        || { echo "FAIL: container did not start"; rc=1; return; }

    local addr url i
    addr=$(docker port "$name" 8077/tcp | head -n1) || true
    url="http://$addr"
    for i in $(seq 1 30); do
        curl -fs -m 5 -o /dev/null "$url/health" && break
        if [ "$i" -eq 30 ]; then
            echo "FAIL: no answer on /health"
            docker logs "$name" 2>&1 | tail -n 20
            rc=1; return
        fi
        sleep 1
    done

    # The image is distroless: one static binary, no shell, not root.
    docker exec "$name" /usr/local/bin/gozer health \
        || { echo "FAIL: gozer health"; rc=1; }
    docker exec "$name" /usr/local/bin/gozer version >/dev/null \
        || { echo "FAIL: gozer version"; rc=1; }
    local user; user=$(docker inspect -f '{{.Config.User}}' "$name")
    [ "$user" = nonroot ] || { echo "FAIL: image user is '$user' (want nonroot)"; rc=1; }
    if docker exec "$name" /bin/sh -c : >/dev/null 2>&1; then
        echo "FAIL: the image contains a shell"; rc=1
    fi

    # expect <status> <description> <curl args...>
    expect() {
        local want_code="$1" what="$2" code; shift 2
        code=$(curl -s -m 20 -o /dev/null -w '%{http_code}' "$@") || true
        [ "$code" = "$want_code" ] \
            || { echo "FAIL: $what = $code (want $want_code)"; rc=1; }
    }
    local msg=$'Subject: t\n\nhi\n'
    expect 200 "/health" "$url/health"
    expect 401 "/check without token" --data-binary "$msg" "$url/check"
    expect 401 "/check with a wrong token" -H 'X-DRP-Token: wrong' \
        --data-binary "$msg" "$url/check"
    expect 400 "/check with an empty body" -H "X-DRP-Token: $tok" \
        --data-binary '' "$url/check"
    expect 200 "/check" -H "X-DRP-Token: $tok" --data-binary "$msg" "$url/check"

    # Unreachable networks must read as "no hit", not as an error or a hit.
    local body want_body
    want_body='{"dcc":{"action":"unknown","bulk":null},"razor":{"hit":false},"pyzor":{"count":0,"wl":0}}'
    body=$(curl -s -m 20 -H "X-DRP-Token: $tok" --data-binary "$msg" "$url/check") || true
    [ "$body" = "$want_body" ] || { echo "FAIL: /check body = $body"; rc=1; }
    echo "   docker integration checks done"
}

case "$want" in
    lint) run_lint ;;
    unit) run_unit ;;
    docker) run_docker ;;
    all) run_lint; run_unit; run_docker ;;
    *) echo "usage: $0 [lint|unit|docker|all]" >&2; exit 2 ;;
esac

note "result: $([ $rc -eq 0 ] && echo PASS || echo FAIL)"
exit $rc
