<div align="center">

<img src="https://raw.githubusercontent.com/mangrisano/certminder/main/docs/logo.svg" alt="certminder" width="440">

[![CI](https://github.com/mangrisano/certminder/actions/workflows/ci.yml/badge.svg)](https://github.com/mangrisano/certminder/actions/workflows/ci.yml)
[![Performance](https://github.com/mangrisano/certminder/actions/workflows/performance.yml/badge.svg)](https://github.com/mangrisano/certminder/actions/workflows/performance.yml)
[![PyPI](https://img.shields.io/pypi/v/certminder?logo=pypi&logoColor=white&cacheSeconds=3600)](https://pypi.org/project/certminder/)
[![Python](https://img.shields.io/pypi/pyversions/certminder?logo=python&logoColor=white&cacheSeconds=3600)](https://pypi.org/project/certminder/)
[![Downloads](https://static.pepy.tech/badge/certminder)](https://pepy.tech/project/certminder)
[![License: MIT](https://img.shields.io/pypi/l/certminder?color=blue)](LICENSE)

**Scheduled checks · Expiry & revocation alerts · Fingerprint change detection · Deduplicated notifications · Console / email / Slack / webhook · Prometheus metrics**

[PyPI](https://pypi.org/project/certminder/) · [Quick start](#quick-start) · [Configure](#configure) · [Alerts](#what-it-alerts-on) · [Prometheus](#prometheus-metrics) · [Deployment](#deployment) · [Issues](https://github.com/mangrisano/certminder/issues)

</div>

**Continuous TLS certificate monitoring and alerting** — the watch loop on top
of [certinspect](https://github.com/mangrisano/certinspect).

`certinspect` tells you what a certificate looks like _right now_.
`certminder` runs it on a schedule, remembers what it saw last time, and
**alerts you when a certificate is about to expire, gets revoked, changes
fingerprint, or becomes unreachable**.

## Why a separate tool

certminder never re-implements TLS or X.509 logic — that all lives in
certinspect. certminder adds only what a monitor needs:

- a **schedule** (run once for cron, or loop as a daemon),
- **state memory** to detect _changes_ between runs,
- **deduplicated alerts** (notify once per condition, recover once),
- pluggable **notifiers** (console, email, Slack, generic webhook),
- optional **Prometheus** metrics for the node_exporter textfile collector.

## Install

```bash
pip install certminder       # pulls in certinspect automatically
# or from source:
pip install -e '.[dev]'
```

## Quick start

```bash
# inspect a single host ad hoc
certminder check example.com

# copy and edit the sample config, then:
certminder once   -c certminder.yml   # one cycle — ideal for cron
certminder run    -c certminder.yml   # run continuously as a daemon
certminder report -c certminder.yml   # print the current problems (from state)
```

## Configure

Everything is driven by a YAML file (see
[`certminder.example.yml`](certminder.example.yml)):

```yaml
interval: 6h
state_file: ~/.certminder/state.json
defaults:
  verify: true
  days: 30
  critical_days: 15
  retries: 2 # retry transient connection failures (forwarded to certinspect)
notifiers:
  - type: console
  - type: slack
    webhook_url: "https://hooks.slack.com/services/XXX/YYY/ZZZ"
    min_severity: critical # only critical events reach Slack
  - type: email
    host: smtp.example.com
    port: 587
    username: alerts@example.com
    password: CHANGE_ME
    from_addr: alerts@example.com
    to: [ops@example.com]
targets:
  - host: example.com
  - host: api.example.com
    port: 8443
  - host: mail.example.com
    starttls: smtp
  - host: internal.example.lan
    cafile: /etc/ssl/internal-ca.pem # verify against a private CA, not the public store
  - host: short-lived.example.com
    cab_forum: true # fail if validity exceeds today's CA/Browser Forum cap
  - host: hardened.example.com
    require_sct: true # require Certificate Transparency SCTs
    require_must_staple: true # require the OCSP Must-Staple extension
    require_revocation_check: true # fail if OCSP/CRL cannot prove GOOD
    min_tls_version: TLSv1.2 # require at least TLS 1.2
    check_legacy_tls: true # fail if TLS 1.0/1.1 are still accepted
  - host: strict.example.com
    profile: strict # one-flag hardening bundle (lenient/standard/strict)
```

The opt-in **policy checks** (all raise `POLICY_VIOLATION`) are: `cab_forum` or
`not_after_max` (maximum validity), `require_sct` (Certificate Transparency),
`require_must_staple` (OCSP Must-Staple), `require_revocation_check` (OCSP/CRL
must return a definitive `GOOD` verdict), `min_tls_version` (minimum
negotiated TLS version) and `check_legacy_tls` (the server must refuse TLS 1.0
and TLS 1.1, probed with extra handshakes). `cab_forum` and `not_after_max` are
mutually exclusive.
A `profile` (`lenient`, `standard` or `strict`) applies a named bundle of these
checks in one line; any explicit check above overrides it.

Any notifier also accepts `min_severity` (`info`/`warning`/`critical`) to
receive only events at or above that level — e.g. keep everything on the console
but send only `critical` to Slack. A `kinds:` allowlist narrows a sink to
specific event types instead (e.g. `kinds: [expired]` to be told only about
expired certificates); `recovered` is itself a kind, so add it to also hear when
a selected problem clears. Targets on an internal/private CA take
`cafile:`/`capath:` so the chain is verified against that bundle instead of the
public trust store, which avoids false `CHAIN_UNTRUSTED` alerts.

The `email` notifier also takes `order:` to control how the summary body is
sorted: `expiry` (default — the soonest-expiring certificates first, already
expired ones at the very top), `severity` (worst first), or `none` (in the order
problems were detected).

### Watching a local certificate file

A target may set `file:` instead of `host:` to watch a local certificate (PEM,
DER or a PKCS#12 `.p12`/`.pfx` bundle) rather than a live endpoint — e.g. a
certificate rotated onto disk by certbot/ACME before it is deployed, or one on
a shared filesystem:

```yaml
targets:
  - file: /etc/ssl/certs/vendored-leaf.pem
    label: "Vendored leaf"
  - file: /etc/ssl/private/server.p12
    password_env: P12_PASSWORD # passphrase from the environment or .env
```

`password_env` names the variable holding the PKCS#12 passphrase (not the
passphrase itself); it may be set in the environment or in the `.env` secrets
file, and the value never appears on certinspect's command line.

A file target has no live handshake, so `port`, `starttls`,
`min_tls_version`, `require_revocation_check`, `check_legacy_tls` and
`ip_version` don't apply to it and are
rejected at config load; every other setting (`verify`, `cafile`/`capath`,
`days`, the policy checks, `expect`, ...) works exactly as it does for a host.

### Discovering targets automatically (`discover`)

Instead of (or alongside) a static `targets:` list, `discover:` expands a
domain into every hostname Certificate Transparency logs have a certificate
for (via certinspect's `--discover-only`), so a forgotten subdomain or shadow
certificate is monitored without anyone adding it to the config by hand:

```yaml
discover:
  - domain: example.com
    discover_timeout: 30 # seconds for the crt.sh query (default: 30)
    verify: true # any target setting applies to every discovered host
  - domain: internal.example.lan
    cafile: /etc/ssl/internal-ca.pem
```

Discovery re-runs at the start of every cycle (not just once at startup), so a
newly issued certificate for a new subdomain is picked up on the next cycle
automatically — that's the point: it catches hosts nobody remembered to add.
A discovered host that coincidentally matches a static target is inspected
once, not twice. A domain whose crt.sh query fails (timeout, rate limit) is
skipped with a warning; the rest of the cycle still runs.

### Using environment variables in the file

Any string value anywhere in the file — a notifier secret, a target `host`,
`state_file`, `cafile`, `secrets_file` itself, etc. — can reference an
environment variable with Docker Compose-style `${VAR}` or `$VAR` syntax.
`$$` is a literal dollar sign. There is no default-value fallback: a variable
that isn't set is a hard error, so a missing value fails loudly instead of
being sent empty or interpolated as a literal `${VAR}` string.

The value is resolved `env > file`: the real environment first, then a `.env`
file next to the config (parsed with
[`python-dotenv`](https://pypi.org/project/python-dotenv/), so comments,
quoting and `export` prefixes all work as expected). Point at a different
file with a top-level `secrets_file:` (a relative path resolves against the
config's directory, and is itself resolved against the real environment
only, since the `.env` file it names doesn't exist yet to resolve it
against). Because the real environment wins, an `export`-ed shell variable
overrides the file for a single run.

```yaml
# certminder.yml
secrets_file: secrets.env # optional; a .env next to the config is auto-loaded
targets:
  - host: ${TARGET_HOST}
notifiers:
  - type: slack
    webhook_url: ${SLACK_WEBHOOK_URL}
  - type: webhook
    url: https://example.com/hook
    headers:
      Authorization: "Bearer ${WEBHOOK_TOKEN}"
  - type: email
    host: smtp.example.com
    from_addr: alerts@example.com
    to: [ops@example.com]
    password: ${SMTP_PASSWORD}
```

```dotenv
# .env — keep it out of version control
TARGET_HOST=internal.example.com
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/T00/B00/xxxx
WEBHOOK_TOKEN=abc123
SMTP_PASSWORD=SuperSecret
```

Copy [`.env.example`](.env.example) to `.env` and fill in real values as a
starting point.

### Grouping targets (shared settings)

Put targets that share settings — say a whole installation behind its own
internal CA — under a `groups:` entry instead of repeating the keys on every
target. Group-level keys apply to all of the group's targets; precedence is
`defaults` < group < per-target. Top-level `targets:` and `groups:` can coexist.

```yaml
defaults:
  verify: true
groups:
  - name: Site A (internal CA)
    cafile: /etc/certminder/site-a-ca.pem
    targets:
      - host: iap.site-a.lan
      - host: trustapp.site-a.lan
      - host: webauth.site-a.lan
        cafile: /etc/certminder/other-ca.pem # per-target override wins
targets:
  - host: public.example.com # ungrouped, uses only defaults
```

### Robustness against transient failures

A one-off network blip should not page you. Two knobs, at different layers, keep
transient errors from turning into false alerts (typically a false
`UNREACHABLE`):

- **`retries`** (per-target or in `defaults`, forwarded to certinspect): retries
  the check itself on a transient connection failure (timeout, refused/reset,
  DNS), so a blip is simply retried and never recorded as a bad reading. This is
  the cleaner fix — it adds **no delay** to genuine alerts. `connect_timeout`
  and `read_timeout` optionally split the single `timeout` (fail fast on a dead
  host, still allow a slow handshake). `ip_version: 4` (or `6`) pins the
  connection to one IP family, e.g. when IPv6 is advertised but not routed.
- **`failure_threshold`** (top-level, default `1`): a broader safety net — a
  problem must persist this many consecutive cycles before it alerts. It dampens
  _any_ flapping problem, but delays a genuine alert by up to one cycle, so
  prefer `retries` for plain network noise. The startup digest is unaffected
  (it always reports the current state immediately).

```yaml
failure_threshold: 1 # default; raise to require N consecutive bad cycles
defaults:
  timeout: 10
  retries: 2 # retry transient network failures before giving up
targets:
  - host: slow-handshake.example.com
    connect_timeout: 3 # fail fast if the TCP connect stalls
    read_timeout: 20 # but allow a slow TLS handshake
```

## What it alerts on

Each certificate is inspected on every axis, so a certificate with several
faults raises **one alert per problem** (e.g. expired _and_ an untrusted chain
give two separate events) — nothing is hidden behind a single headline status.
Every problem is deduplicated independently: it is notified once and clears with
its own `RECOVERED` event. When a **new** problem appears on a certificate its
full current set is re-shown together, so a fresh fault never hides the ones
already active. On (re)start the daemon reports every currently-active problem
once (`startup_report`, on by default), so a restart surfaces the current
picture instead of staying silent until the next change. Set `renotify_after`
(e.g. `24h`) to re-alert a still-active problem periodically so a persistent
fault is never silent for long, and `heartbeat` (on by default) prints a
one-line summary after each cycle so a quiet daemon is visibly alive. Set
`failure_threshold` (e.g. `2`) to require a problem to persist that many
consecutive cycles before it alerts, so a one-cycle network blip is dampened.
For transient network errors a per-target `retries` (forwarded to certinspect)
is often the cleaner fix — it retries the check itself, so a blip never becomes
a bad reading; `connect_timeout`/`read_timeout` split the per-target `timeout`.

| Event                  | Severity | Trigger                                           |
| ---------------------- | -------- | ------------------------------------------------- |
| `EXPIRING`             | warning  | within `--days` of expiry                         |
| `CRITICAL` / `EXPIRED` | critical | within `critical_days`, or already expired        |
| `NOT_YET_VALID`        | critical | validity period starts in the future              |
| `REVOKED`              | critical | OCSP/CRL says revoked (needs `verify`)            |
| `CHAIN_UNTRUSTED`      | critical | chain fails to validate                           |
| `HOSTNAME_MISMATCH`    | critical | cert does not match the hostname                  |
| `POLICY_VIOLATION`     | critical | fails an opt-in policy check (see below)          |
| `WEAK_CRYPTO`          | warning  | small key or SHA-1/MD5 signature                  |
| `CHAIN_EXPIRING`       | warning  | an intermediate/root CA is expired or near expiry |
| `FINGERPRINT_CHANGED`  | warning  | fingerprint differs from last cycle               |
| `UNREACHABLE`          | critical | host/handshake failed                             |
| `RECOVERED`            | info     | a specific problem cleared                        |

### Acknowledging known problems (`expect`)

Some problems are known and accepted: a test endpoint on a private CA that will
never be publicly trusted, a service that deliberately serves a shared
certificate, and so on. List those problem kinds per target in `expect` and
certminder stops alerting on them — while still alerting on **anything else**,
so a _new_, unexpected fault on the same host is never buried under the ones you
already know about.

```yaml
targets:
  - host: trustapp-cit.azero.veneto.it
    expect: [chain_untrusted, hostname_mismatch] # known: private CA + shared cert
  - host: internal.lab.example
    expect: [chain_untrusted] # internal CA, expected
```

Accepted kinds are the alertable ones: `expiring`, `critical`, `expired`,
`not_yet_valid`, `revoked`, `chain_untrusted`, `hostname_mismatch`,
`policy_violation`, `weak_crypto`, `chain_expiring`, `unreachable` (an unknown
kind is a config error).

How it behaves:

- An **expected** problem raises no alert and is not tracked as an active alert
  — it is silently accepted.
- Any **other** problem on the same target still alerts normally (with
  `expect: [chain_untrusted]`, an `EXPIRED` on that host is still reported).
- Remove a kind from `expect` and it starts alerting again on the next cycle.
- `expect` silences only the **alerts** (console/Slack/webhook/email and the
  startup digest). The Prometheus `certminder_certificate_problem` metric still
  reflects the real state, so Grafana keeps full visibility.

Each condition alerts **once**; certminder remembers it and stays quiet until it
changes, then sends a single recovery notice.

## Exit codes (`once`)

- `0` — no events this cycle
- `1` — at least one event was emitted
- `2` — configuration error

Add `--json` to `once` to print a machine-readable summary of the cycle (one
entry per target plus the events) to stdout, handy for piping:

```bash
certminder once -c certminder.yml --json | jq '.targets[] | {target, status, days_to_expire}'
```

## Prometheus metrics

Set `prometheus_file` in the config to a path inside the node_exporter
[textfile collector](https://github.com/prometheus/node_exporter#textfile-collector)
directory. certminder rewrites it atomically at the end of every cycle:

```
certminder_certificate_expiry_days{target="example.com:443",host="example.com",port="443",status="VALID"} 42
certminder_certificate_valid{...} 1
certminder_target_up{...} 1
certminder_certificate_problem{target="example.com:443",host="example.com",port="443",problem="chain_untrusted"} 1
certminder_certificate_problem{...,problem="expired"} 1
certminder_last_run_timestamp_seconds 1700000000
```

`certminder_certificate_problem` emits one series per active problem, so a
certificate with several faults is fully visible to Grafana/Alertmanager
instead of collapsing to the single `status` label — mirroring the per-problem
alerts. A healthy certificate emits no such series.

Example Alertmanager rules (per-problem, expiry, and a stalled-daemon guard):

```yaml
groups:
  - name: certminder
    rules:
      - alert: CertificateProblem
        expr: certminder_certificate_problem > 0
        for: 15m
        annotations:
          summary: "{{ $labels.problem }} on {{ $labels.target }}"
      - alert: CertificateExpiringSoon
        expr: certminder_certificate_expiry_days < 14
        for: 1h
      - alert: CertminderStalled
        expr: time() - certminder_last_run_timestamp_seconds > 86400
```

## Deployment

Ready-to-use units live in [`deploy/`](deploy/) plus a [`Dockerfile`](Dockerfile):

- **systemd timer** — [`certminder.service`](deploy/systemd/certminder.service) +
  [`certminder.timer`](deploy/systemd/certminder.timer) run one cycle on a
  schedule (cron-style, recommended).
- **systemd daemon** — [`certminder-daemon.service`](deploy/systemd/certminder-daemon.service)
  runs the `run` loop under supervision.
- **cron** — [`certminder.cron`](deploy/cron/certminder.cron) for hosts without
  systemd timers.
- **Docker** — multi-stage build; mount your `certminder.yml` at
  `/etc/certminder/certminder.yml` and a volume at `/var/lib/certminder`.

### Docker

Build the image:

```bash
docker build -t certminder .
```

Run a single cycle (cron-style — config and state mounted from the host):

```bash
docker run --rm \
  -v "$PWD/certminder.yml:/etc/certminder/certminder.yml:ro" \
  -v certminder-state:/var/lib/certminder \
  certminder once -c /etc/certminder/certminder.yml
```

Run continuously as a daemon (this is the default `CMD`):

```bash
docker run -d --name certminder \
  --restart unless-stopped \
  -v "$PWD/certminder.yml:/etc/certminder/certminder.yml:ro" \
  -v certminder-state:/var/lib/certminder \
  certminder
```

The named volume `certminder-state` persists `state.json` and the Prometheus
file across restarts — keep it so deduplication survives container recreation.
The console notifier prints to stdout; read it with `docker logs -f certminder`
(timestamps from Docker with `-t`, or set `timestamp: true` on the console
notifier). The container runs in **UTC**.

### Docker Compose

```yaml
services:
  certminder:
    build: . # or: image: certminder
    container_name: certminder
    restart: unless-stopped
    command: run -c /etc/certminder/certminder.yml
    volumes:
      - ./certminder.yml:/etc/certminder/certminder.yml:ro
      - certminder-state:/var/lib/certminder
    logging: # cap the daemon's logs so they don't grow without bound
      driver: json-file
      options:
        max-size: "10m"
        max-file: "5"

volumes:
  certminder-state:
```

```bash
docker compose up -d            # build (if needed) and start the daemon
docker compose logs -f certminder
docker compose up -d --build    # rebuild after upgrading certminder/certinspect
docker compose down             # stop and remove
```

## Development

```bash
ruff check . && ruff format --check .
pytest -q
```

Tests mock the certinspect subprocess, so the suite never touches the network.

## Support

If certminder is useful to you, the best ways to support it are:

- Star the repo to help others discover it
- [Open an issue](https://github.com/mangrisano/certminder/issues) for bugs or ideas
- Send a pull request
- Share it with others who monitor TLS certificates

## License

MIT — see [LICENSE](LICENSE).
