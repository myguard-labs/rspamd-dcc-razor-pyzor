# rspamd-dcc-razor-pyzor

DCC, Razor and Pyzor for [rspamd](https://rspamd.com) and
[SpamAssassin](https://spamassassin.apache.org), through one small HTTP backend.

The three networks collect fingerprints of mail that other people received or
reported as spam. This repository contains:

- a Docker image with [gozer](https://github.com/myguard-labs/gozer), a Go server
  that asks all three networks at once and caches the answer
- [`rspamd/`](rspamd/): a Lua plugin for rspamd
- [`spamassassin/`](spamassassin/): a Perl plugin for SpamAssassin
- [`dovecot/`](dovecot/): sieve scripts that report mail when a user moves it into
  or out of Junk

```
 rspamd        dcc_razor_pyzor.lua ─┐                     ┌─ DCC
 SpamAssassin  DccRazorPyzor.pm    ─┼─ HTTP + token ─ gozer ─ Razor
 Dovecot       drp-report          ─┘      :8077          └─ Pyzor
```

rspamd has a DCC module but nothing for Razor or Pyzor, and running their
command-line clients inside a worker would block it. SpamAssassin has a plugin for
each network, but by default these need the DCC, Razor and Pyzor clients installed
next to it. With gozer the mail filter sends one request and needs none of those
clients.

The image contains no mail filter. If a network is down, it adds no score and the
mail goes through.

## Quick start

### 1. Start the backend

```bash
git clone https://github.com/myguard-labs/rspamd-dcc-razor-pyzor.git
cd rspamd-dcc-razor-pyzor/docker
mkdir -p secrets
chmod 0700 secrets                    # keeps other users on this host out
openssl rand -hex 32 > secrets/drp_token.txt
chmod 0644 secrets/drp_token.txt      # gozer runs as uid 65532 and must read it
docker compose up -d
```

Every client has to send this token. Without one, gozer refuses all checks and
reports with a 503.

Containers on the same Docker network reach the backend at
`http://rspamd-drp:8077`. The compose file publishes no port. If your mail filter
runs on the host, publish it on loopback only:

```yaml
    ports:
      - "127.0.0.1:8077:8077"
```

Now install the plugin for your mail filter.

### 2a. rspamd

From the root of the repository:

```bash
cp rspamd/plugins/dcc_razor_pyzor.lua  /etc/rspamd/plugins/
cp rspamd/local.d/dcc_razor_pyzor.conf /etc/rspamd/local.d/
cp -n rspamd/local.d/groups.conf       /etc/rspamd/local.d/
echo 'dofile("/etc/rspamd/plugins/dcc_razor_pyzor.lua")' >> /etc/rspamd/rspamd.local.lua
cat rspamd/rspamd.conf.local >> /etc/rspamd/rspamd.conf.local
```

Do not skip the last line. rspamd reads a `local.d` file only for a module that has a
section in its configuration, and this adds the section. Without it, the plugin ignores
your settings and tries `127.0.0.1:8077` without a token.

If you already have a `local.d/groups.conf`, `cp -n` leaves it alone. Copy the
`group "DRP"` block into it by hand, or the symbols will score 0.

Set the address and the token in `local.d/dcc_razor_pyzor.conf`:

```
url   = "http://rspamd-drp:8077/check";
token = "the-shared-secret";
```

Check that rspamd sees your address, restart it and try a message:

```bash
rspamadm configdump dcc_razor_pyzor
rspamc symbols message.eml
```

rspamd looks up names with its own resolver. If that one does not know Docker's
service names, put the container's IP address in `url`.

### 2b. SpamAssassin

From the root of the repository. Some systems use `/etc/mail/spamassassin` instead
of `/etc/spamassassin`.

```bash
cp spamassassin/DccRazorPyzor.pm       /etc/spamassassin/
cp spamassassin/dcc_razor_pyzor.pre    /etc/spamassassin/
cp spamassassin/dcc_razor_pyzor.cf     /etc/spamassassin/
chgrp nogroup /etc/spamassassin/dcc_razor_pyzor.cf    # see below
chmod 0640    /etc/spamassassin/dcc_razor_pyzor.cf
```

Set the address and the token in `dcc_razor_pyzor.cf`. The address has no `/check`
here, because the plugin also uses `/report` and `/revoke`:

```
drp_url    http://127.0.0.1:8077
drp_token  the-shared-secret
```

The file holds the token, so other users should not be able to read it. The account
that loads SpamAssassin's configuration must be able to:

| How SpamAssassin runs | Group for the file |
|---|---|
| `spamd` started as root without `-u` (the Debian default) | `nogroup`, because it reads its configuration as `nobody` |
| `spamd -u debian-spamd` | `debian-spamd` |
| amavis | the group of the amavis account |

Check the configuration, restart `spamd` or amavis, and try a message. Run these
commands as root or as an account that can read `dcc_razor_pyzor.cf`:

```bash
spamassassin --lint
spamassassin -D drp -t < message.eml 2>&1 | grep drp:
# dbg: drp: check answer: {"dcc":{"action":"unknown","bulk":0},"razor":{"hit":false},...
```

`dcc_razor_pyzor.cf` switches off the stock DCC, Razor2 and Pyzor plugins.
Otherwise the same evidence would score twice. To keep one of them, set for example
`use_razor2 1` in `local.cf` and give `DRP_RAZOR` a score of 0. `--report` and
`--revoke` then reach that network twice.

The plugin uses only modules that come with Perl and SpamAssassin. It is tested
with SpamAssassin 4.0.0 and 4.0.1.

## Symbols and scores

Both plugins use the same names:

| Symbol | Hits when | rspamd | SpamAssassin | SpamAssassin with Bayes |
|---|---|---:|---:|---:|
| `DRP_DCC_BULK` | DCC's count for the body is high enough (see below) | 0.45 to 3.0 | 1.1 | 1.1 |
| `DRP_RAZOR` | Razor knows the signature as spam | 1.0 | 1.729 | 0.922 |
| `DRP_PYZOR` | Pyzor has at least 5 reports and no whitelist entry | 2.0 | 1.985 | 1.392 |

DCC measures how widely a message was sent, not whether it is spam. A popular
newsletter also reaches "many".

**rspamd:** the DCC score rises with the count. It starts at 1000
(`dcc_bulk_threshold`) with 15% of the full score (`dcc_score_min`) and reaches the
full score at 16777200, which DCC calls "many": it stops counting there. The scale is
logarithmic, so 130,000 scores 1.73. Change the full scores in `local.d/groups.conf`
and the Pyzor threshold with `pyzor_count_threshold`.

**SpamAssassin:** the scores are those of the stock `DCC_CHECK`, `RAZOR2_CHECK` and
`PYZOR_CHECK` rules. `DRP_DCC_BULK` hits only at "many". Override the scores in `local.cf`, which is read later:

```
score DRP_RAZOR 0 2.5 0 2.0
full  DRP_PYZOR eval:check_drp_pyzor('20')
```

The plugins differ in what they check. The rspamd plugin skips mail from
authenticated users; the SpamAssassin plugin checks every message it is given,
except with `spamassassin -L`. Both skip messages over 1 MiB (`max_size` and
`drp_max_size`).

## Reporting spam and ham

Reports go to the public networks and affect other people's mail, so send only what
a person has judged. A report to Razor can include
[message text](#privacy-and-security), and needs an [identity](#identities). DCC
cannot take a report back, so ham goes to Razor and Pyzor only.

### From SpamAssassin

```bash
spamassassin --report < spam.eml
spamassassin --revoke < ham.eml
```

Run them as an account that can read `dcc_razor_pyzor.cf`. These commands also run SpamAssassin's other reporting plugins. The stock
configuration loads SpamCop, which mails the message to spamcop.net.

### From Dovecot

[`drp-report`](dovecot/drp-report) sends a message to gozer when a user moves it:

| User moves a message | Request |
|---|---|
| into `Junk` | `POST /report` |
| out of `Junk`, but not to the trash | `POST /revoke` |

It needs `curl` and Dovecot's sieve plugins (`dovecot-sieve` on Debian). These steps are
for Dovecot 2.4. On 2.3, copy `90-drp-sieve-2.3.conf` to
`/etc/dovecot/conf.d/90-drp-sieve.conf` instead.

```bash
mkdir -p /usr/lib/dovecot/sieve-pipe /usr/lib/dovecot/sieve
install -m 0755 dovecot/drp-report /usr/lib/dovecot/sieve-pipe/drp-report
cp dovecot/sieve/report-*.sieve    /usr/lib/dovecot/sieve/
cp dovecot/90-drp-sieve.conf       /etc/dovecot/conf.d/

# Sieve clears the environment, so drp-report reads its settings from a file.
printf 'DRP_URL=http://rspamd-drp:8077\nDRP_TOKEN=the-shared-secret\n' > /etc/dovecot/drp.env

# After copying the configuration: sievec needs it to know the pipe extension.
sievec /usr/lib/dovecot/sieve/report-spam.sieve
sievec /usr/lib/dovecot/sieve/report-ham.sieve
doveadm reload
```

`report-ham.sieve` knows the trash as `Trash`, `Deleted Items` or `Deleted Messages`. If
yours has another name, add it there first. Otherwise every spam message a user deletes
from `Junk` is reported as ham.

`drp-report` always exits with 0, so a failed report never blocks the move. The
`eilandert/dovecot` image has all of this built in.

## Identities

Checking works anonymously on all three networks. Reporting to Razor needs an
identity. If a server operator gave you an account, set it up here too.

Run the `docker compose` commands in this README from the `docker/` directory.

**Razor.** Register once, then pass the result to the container as `RAZOR_USER` and
`RAZOR_PASS`:

```bash
docker compose run --rm --entrypoint /usr/local/bin/gozer rspamd-drp \
  razor-register --user you@example.com --pass 'a-password'
```

The command prints both variables. It then warns that it could not save them and
exits with 1. That is expected: the container is read-only.

**DCC.** Set `DCC_CLIENT_ID` and `DCC_CLIENT_PASSWD`, which you get from a DCC server
operator, or point `DCC_IDS` at a mounted DCC `ids` file.

**Pyzor.** Pyzor has no environment variables for this; gozer reads an `accounts`
file. Create one, and give the printed user name and key to the server's operator:

```bash
mkdir -p pyzor
docker compose run --rm --user "$(id -u):$(id -g)" -v "$PWD/pyzor:/out" \
  --entrypoint /usr/local/bin/gozer rspamd-drp \
  pyzor-register --home /out --user you@example.com
sudo chown 65532 pyzor/accounts       # the uid gozer runs as
```

```yaml
    volumes:
      - ./pyzor/accounts:/var/lib/pyzor/accounts:ro
```

`RAZOR_USER`, `RAZOR_PASS` and `DCC_CLIENT_PASSWD` also have a `_FILE` form that
reads the value from a file, such as a Docker secret.

## Backend configuration

Set these as environment variables on the container.

| Variable | Default | Purpose |
|---|---|---|
| `GOZER_TOKEN`, `GOZER_TOKEN_FILE` | none | Shared secret. Required. |
| `GOZER_HOST`, `GOZER_PORT` | `0.0.0.0`, `8077` | Listen address. |
| `GOZER_BACKEND_TIMEOUT` | `6` | Seconds for all three lookups together, which run at the same time. Keep the timeout in the mail filter (8) above it. |
| `GOZER_MAX_CONCURRENT` | `8` | Requests handled at once. Others wait up to the backend timeout, then get a 503. |
| `GOZER_CACHE_TTL` | `300` | Seconds to keep a verdict. `0` turns the cache off. |
| `GOZER_CACHE_SIZE` | `4096` | Verdicts kept in memory. |
| `GOZER_REDIS_URL` | none | Shares the cache between backends, e.g. `redis://valkey:6379/5`. |
| `GOZER_REDIS_PREFIX` | `drp:check:` | Prefix for the Redis keys. |
| `GOZER_VERBOSE` | `0` | `1` logs every check with its verdict, duration and cache status. |
| `GOZER_LOG_STDOUT` | `0` | `1` sends informational lines to stdout. Errors stay on stderr. |
| `RAZOR_MIN_CF` | `ac` | Lowest Razor confidence that counts: `ac` (the server's average), `ac+N`, `ac-N` or a number. |
| `DCC_SERVERS` | public servers | Comma-separated `host[:port]` list. |
| `GYZOR_SERVERS` | `public.pyzor.org:24441` | The same, for Pyzor. |
| `GAZOR_DISCOVERY` | Razor's own | The same, for Razor's discovery servers. |

Most of them are also command-line flags; see the
[gozer README](https://github.com/myguard-labs/gozer#configuration).

Older images ran a Python server with `SHIM_*` variables. gozer ignores those names:
rename them to `GOZER_*`, or every request gets a 503.

## HTTP API

The request body is the raw message, at most 8 MiB. `POST` requests need the token,
as `Authorization: Bearer <token>` or `X-DRP-Token: <token>`.

| Request | Purpose | Answer |
|---|---|---|
| `POST /check` | Look a message up. Reports nothing. | see below |
| `POST /report` | Report it as spam. | `{"dcc":true,"razor":true,"pyzor":true}` |
| `POST /revoke` | Report it as ham. | `{"dcc":null,"razor":true,"pyzor":true}` |
| `GET /health` | Health check, no token. | `ok` |
| `GET /metrics` | Prometheus metrics, no token. | text |

```bash
curl --data-binary @message.eml -H "X-DRP-Token: $TOKEN" http://127.0.0.1:8077/check
```

```json
{ "dcc":   { "action": "reject", "bulk": 16777200 },
  "razor": { "hit": true },
  "pyzor": { "count": 42, "wl": 0 } }
```

- `dcc.action` is `reject` for bulk mail, `accept` if the DCC server whitelists the
  message, and otherwise `unknown`. `bulk` is DCC's count for the body. It is null for
  a whitelisted message, one without a body, or a failed lookup.
- If Razor or Pyzor does not answer, the result looks the same as when it found
  nothing. For DCC, `bulk` is then null. The log and `gozer_backend_error_total` show
  which network failed. A verdict with a failed lookup is not cached.
- Errors are `400` for an empty body, `401` for a wrong token, `413` for a body over
  8 MiB, and `503` for a busy server or a missing `GOZER_TOKEN`.

`docker compose exec rspamd-drp /usr/local/bin/gozer stats` prints the metrics.

## Privacy and security

- A check sends only fingerprints of the message to the networks. So does a report,
  with one exception: the Razor server can ask for a reported message itself, and
  gozer then sends its headers and the parts the server asked for.
- gozer never writes a message to disk. The cache, in memory or in Redis, holds a
  SHA-256 hash of the message and its verdict.
- The traffic between the mail filter and gozer is plain HTTP and does contain the
  message. Keep it on a private network, or put a TLS proxy in front.
- The container runs as a non-root user on a read-only file system without
  capabilities. The image has no shell or package manager.
- SpamAssassin users cannot change `drp_url` or `drp_token` in their `user_prefs`.

## Performance

A cached answer takes well under a millisecond. Otherwise the slowest network
decides. Expect roughly 50 ms for Pyzor, 170 ms for DCC and a second for Razor,
depending on your distance to the servers.

rspamd handles other mail while it waits. A SpamAssassin process waits for the
answer, at most `drp_timeout` seconds per message.

The server itself is not the bottleneck. With a simulated 2 ms network on an
i9-14900HX, it handled about 13,000 messages per second without cache hits and
32,000 with 90% hits:

```bash
cd docker/gozer && go test -run xxx -bench BenchmarkServe ./internal/gozer
```

## Build and test

gozer is a Git submodule, so fetch it first:

```bash
git submodule update --init
docker build -f docker/Dockerfile-deb -t eilandert/rspamd-dcc-razor-pyzor:latest docker/

prove ci/spamassassin.t        # tests for the SpamAssassin plugin
```

The SpamAssassin tests run the plugin in a real SpamAssassin against a fake backend
on 127.0.0.1. They need the `spamassassin` package and no network.

`ci/rspamd.sh` and `ci/dovecot.sh` follow the install steps above in a real rspamd and
Dovecot. They change `/etc`, so run them in a throwaway container:

```bash
docker run --rm -v "$PWD":/src:ro debian:trixie-slim sh /src/ci/rspamd.sh
docker run --rm -v "$PWD":/src:ro debian:trixie-slim sh /src/ci/dovecot.sh    # Dovecot 2.4
docker run --rm -v "$PWD":/src:ro debian:bookworm-slim sh /src/ci/dovecot.sh  # Dovecot 2.3
```

## The Go rewrite: gazor, gyzor, gdcc, gozer

The first version of this backend started the Perl, Python and C clients for every
message. They have been rewritten in Go and are now libraries inside gozer:

| Original | Go library |
|---|---|
| `razor-agents` (Perl) | [gazor](https://github.com/myguard-labs/gazor) |
| `pyzor` (Python) | [gyzor](https://github.com/myguard-labs/gyzor) |
| `dccproc` (C) | [gdcc](https://github.com/myguard-labs/gdcc) |

They compute the same fingerprints as the originals and are tested against them. The
image went from 268 MB to 11 MB, a 5 MB download.

## Links

- [Image on Docker Hub](https://hub.docker.com/r/eilandert/rspamd-dcc-razor-pyzor)
- [Background article](https://deb.myguard.nl/articles/rspamd-dcc-razor-pyzor/)
- [dockerized](https://github.com/myguard-labs/dockerized), the repository that
  builds and publishes the image

## License

GPLv3, see [LICENSE](LICENSE). Copyright (C) 2026 Thijs Eilander. gozer, gazor, gyzor
and gdcc use the same licence. gdcc contains code ported from DCC; its notice is in
[LICENSE.DCC](https://github.com/myguard-labs/gozer/blob/main/LICENSE.DCC). The image has
both files in `/usr/share/doc/gozer/`.

Versions before 23 December 2026 were published under the MIT licence.
