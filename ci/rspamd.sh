#!/bin/sh
# Follows the rspamd steps from the README in a real rspamd, against a fake backend.
# Changes /etc, so run it in a throwaway Debian container as root:
#   docker run --rm -v "$PWD":/src:ro debian:trixie-slim sh /src/ci/rspamd.sh
set -eu
cd "$(dirname "$0")/.."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends rspamd python3 >/dev/null

mkdir -p /etc/rspamd/plugins /etc/rspamd/local.d
cp rspamd/plugins/dcc_razor_pyzor.lua  /etc/rspamd/plugins/
cp rspamd/local.d/dcc_razor_pyzor.conf /etc/rspamd/local.d/
cp -n rspamd/local.d/groups.conf       /etc/rspamd/local.d/
echo 'dofile("/etc/rspamd/plugins/dcc_razor_pyzor.lua")' >> /etc/rspamd/rspamd.local.lua
sed -i 's/^token = .*/token = "ci-token";/' /etc/rspamd/local.d/dcc_razor_pyzor.conf

# The test must notice a missing section.
if rspamadm configdump dcc_razor_pyzor 2>&1 | grep -q ci-token; then
    echo "FAIL: settings load without the section, so this test proves nothing"; exit 1
fi
cat rspamd/rspamd.conf.local >> /etc/rspamd/rspamd.conf.local
rspamadm configtest
rspamadm configdump dcc_razor_pyzor | grep -q ci-token \
    || { echo "FAIL: rspamd does not read local.d/dcc_razor_pyzor.conf"; exit 1; }

python3 ci/fake-backend.py /tmp/requests > /tmp/backend &
for _ in $(seq 50); do grep -q ready /tmp/backend && break; sleep 0.2; done
mkdir -p /run/rspamd && chown _rspamd:_rspamd /run/rspamd
rspamd -u _rspamd -g _rspamd
printf 'From: a@example.org\nTo: b@example.org\nSubject: test\n\nHello\n' > /tmp/m.eml
for _ in $(seq 30); do
    rspamc symbols /tmp/m.eml > /tmp/out 2>&1 && break
    sleep 1
done
for symbol in 'DRP_DCC_BULK (3.00)' 'DRP_RAZOR (1.00)' 'DRP_PYZOR (2.00)'; do
    grep -qF "Symbol: $symbol" /tmp/out \
        || { echo "FAIL: no $symbol"; cat /tmp/out; tail -n 20 /var/log/rspamd/rspamd.log; exit 1; }
done
grep -qx '/check ci-token test' /tmp/requests || { echo "FAIL: wrong request"; cat /tmp/requests; exit 1; }
echo "ok: rspamd $(rspamd --version | grep -o '[0-9.]*' | head -n 1) reads the settings and scores all three symbols"
