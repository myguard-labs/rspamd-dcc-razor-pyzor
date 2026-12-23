#!/bin/sh
# Follows the Dovecot steps from the README and moves mail over IMAP, against a fake
# backend. Changes /etc, so run it in a throwaway Debian container as root:
#   docker run --rm -v "$PWD":/src:ro debian:trixie-slim sh /src/ci/dovecot.sh
# trixie has Dovecot 2.4, bookworm has 2.3.
set -eu
cd "$(dirname "$0")/.."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
    dovecot-imapd dovecot-sieve curl python3 >/dev/null
version=$(dovecot --version)

# A test account. Everything after this block comes from the README.
useradd -m ci
case "$version" in
    2.3.*)
        conf=dovecot/90-drp-sieve-2.3.conf
        cat > /etc/dovecot/conf.d/99-ci.conf <<'C'
passdb {
  driver = static
  args = password=ci
}
userdb {
  driver = static
  args = uid=ci gid=ci home=/home/ci
}
mail_location = maildir:~/Maildir
disable_plaintext_auth = no
log_path = /tmp/dovecot.log
C
        ;;
    *)
        conf=dovecot/90-drp-sieve.conf
        cat > /etc/dovecot/conf.d/99-ci.conf <<'C'
passdb static {
  password = ci
}
userdb static {
  fields {
    uid = ci
    gid = ci
    home = /home/ci
  }
}
mail_driver = maildir
mail_path = ~/Maildir
mail_inbox_path =
auth_allow_cleartext = yes
log_path = /tmp/dovecot.log
C
        ;;
esac
dovecot

mkdir -p /usr/lib/dovecot/sieve-pipe /usr/lib/dovecot/sieve
install -m 0755 dovecot/drp-report /usr/lib/dovecot/sieve-pipe/drp-report
cp dovecot/sieve/report-*.sieve    /usr/lib/dovecot/sieve/
cp "$conf"                         /etc/dovecot/conf.d/90-drp-sieve.conf
printf 'DRP_URL=http://127.0.0.1:8077\nDRP_TOKEN=ci-token\n' > /etc/dovecot/drp.env
sievec /usr/lib/dovecot/sieve/report-spam.sieve
sievec /usr/lib/dovecot/sieve/report-ham.sieve
doveadm reload

python3 ci/fake-backend.py /tmp/requests > /tmp/backend &
for _ in $(seq 50); do grep -q ready /tmp/backend && break; sleep 0.2; done
sleep 1    # doveadm reload returns before the listeners are back
python3 - <<'P' || { tail -n 20 /tmp/dovecot.log; exit 1; }
import imaplib
import pathlib
import sys
import time

imap = imaplib.IMAP4("127.0.0.1")
imap.login("ci", "ci")


def ok(answer):
    assert answer[0] == "OK", answer


def move(box, target):
    ok(imap.select(box))
    ok(imap.uid("MOVE", "1:*", target))
    ok(imap.close())


for box in ("Junk", "Other", "Trash"):
    imap.create(box)
ok(imap.append("INBOX", None, None, b"Subject: moved\r\n\r\nHello\r\n"))
move("INBOX", "Other")              # between other folders: no report
move("Other", "Junk")               # into Junk: report
move("Junk", "INBOX")               # out of Junk: revoke
ok(imap.append("Junk", None, None, b"Subject: saved\r\n\r\nHello\r\n"))
ok(imap.select("Junk"))
ok(imap.uid("COPY", "1:*", "Junk"))  # within Junk: no revoke
ok(imap.close())
move("Junk", "Trash")               # deleted spam: no revoke
imap.logout()
time.sleep(1)

log = pathlib.Path("/tmp/requests")
got = log.read_text().splitlines() if log.exists() else []
want = ["/report ci-token moved", "/revoke ci-token moved", "/report ci-token saved",
        "/report ci-token saved"]          # the copy within Junk
if got != want:
    sys.exit(f"FAIL: requests {got}, want {want}")
P
echo "ok: Dovecot $version reports mail moved into Junk and revokes mail moved out"
