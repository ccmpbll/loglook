# <img src="app/static/logo.png" alt="" width="64"> loglook

![Build Status](https://img.shields.io/github/actions/workflow/status/ccmpbll/loglook/docker.yml) ![Tests](https://img.shields.io/github/actions/workflow/status/ccmpbll/loglook/tests.yml) ![Docker Image Size](https://img.shields.io/docker/image-size/ccmpbll/loglook/latest) ![Docker Pulls](https://img.shields.io/docker/pulls/ccmpbll/loglook.svg) ![License](https://img.shields.io/badge/License-MIT-blue.svg)

A read-only log viewer and API built for **Unraid's built-in syslog server**. Point your devices at
Unraid's syslog server, mount its folder, and loglook lets you (in a browser) or a script (n8n, an AI
agent) ask "what did the switch say in the last 24 hours" without reading gigabytes of rotated files.
It can read your Docker containers' logs too.

loglook doesn't interpret anything. It finds a time window, filters it, and returns lines, grouped
patterns or counts; deciding what's a problem is up to the caller.

## Features

- **Time-based reads** across `syslog-<ip>.log`, `.log.1`, `.log.2`, …, so quiet and chatty devices
  both work however often they rotate.
- **Three views:** the lines, top patterns (MACs, IPs and numbers collapsed so repeats count as one),
  and counts per captured regex value.
- **Filters:** contains, include regex, exclude regex. `ago` shifts the window back, e.g. to compare days.
- **Web UI:** log viewer, Sources page (last line seen, quiet or unnamed devices), API tokens, account.
- **Read-only JSON API** behind bearer tokens.

## Unraid setup

1. **Settings > Syslog Server:** set *Local syslog server* to Enabled and pick a *Local syslog folder*
   (a share, e.g. `syslog`). Unraid writes one `syslog-<ip>.log` per device there.
2. Point your devices' remote syslog at the Unraid server's IP (port 514).
3. Run loglook with that share mounted at `/logs`:

```
docker run -d --name loglook -p 8000:8000 \
  -v /mnt/user/syslog:/logs:ro \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -v /mnt/user/appdata/loglook/config:/config \
  -v /mnt/user/appdata/loglook/data:/data \
  ccmpbll/loglook:latest
```

Or use `docker-compose.yml`. Open <http://your-server:8000> and create the admin account. Devices
appear by IP and containers as `docker:<name>`; naming devices on **Sources** is optional.
Behind HTTPS (a reverse proxy), set `LOGLOOK_SECURE_COOKIES=true`.

Any syslog server that writes `syslog-<ip>.log` files with rotated `.1`, `.2` copies works the same way.

### Container logs

With the Docker socket mounted, containers show up automatically. loglook only lists containers and
reads their logs. Leave out the socket, or set `LOGLOOK_DOCKER_URL=off`, for syslog only.

A mounted socket grants full Docker control even with `:ro`. To limit that, use a read-only socket proxy
instead (it must allow `GET /containers/json` and `GET /containers/<id>/logs`, and share a network with
loglook):

```
LOGLOOK_DOCKER_URL=http://socket-proxy:2375
```

For [wollomatic/socket-proxy](https://github.com/wollomatic/socket-proxy), that's `SP_ALLOW_GET` plus
`loglook` in `SP_ALLOWFROM`.

How far back a container goes depends on Docker's log rotation (Unraid: **Settings > Docker**; the
default is small). Each result has `first_line`, the oldest line read: if it's much later than
`window.start`, older lines are gone. Containers are read by name, so an updated container keeps its
name but loses its old log.

### Sources

On the Sources page you can name each device IP, set an optional silence alert (`15m`, `24h`, `2d`),
add a device that hasn't logged yet, and set the timezone. Syslog lines carry no zone, so they're read
in that timezone (default `America/New_York`) and the year is inferred.

Settings live in `/config/sources.yml` (mount the folder writable, not just the file). Hand edits are
picked up, but saving from the page rewrites the file and drops comments. If the file stops parsing,
the last good version stays in use and the page shows the error until it's fixed or deleted.

## API

Create a token on the Tokens page (shown once; only a hash is stored) and send
`Authorization: Bearer <token>`. All tokens are read-only.

Every query takes `source`, `hours` (default 24, from 0.0833 to 336), `ago` (hours before now the
window ends, default 0) and the filters `q`, `include`, `exclude`.

```
GET /v1/health                  "ok", or "degraded" if sources.yml or Docker has a problem
GET /v1/sources                 every source: last line, quiet or not, lines in the last hour
GET /v1/lines?source=&limit=    most recent matching lines, oldest first (up to 500)
GET /v1/top?source=&top=        lines grouped into patterns: count, first, last, example
GET /v1/count?source=&pattern=  regex matches counted per captured value
GET /healthz                    no token; for container health checks
```

```
curl -H "Authorization: Bearer $TOKEN" \
  'https://loglook.example.com/v1/count?source=wifi-ap&pattern=STA%20([0-9a-f:]{17})%20IEEE&hours=24'
```

Results are capped in lines, bytes and time: `truncated` means something was left out, `scan_cut`
means the read stopped early. Regexes have a per-line time budget, so a runaway pattern is refused.
Control characters are stripped and the pages escape all log text.

## Security

- Logs are mounted read-only and the API writes nothing. Docker is only asked to list containers and
  read logs.
- With Docker connected, every login and token can read **every** container's logs, which often hold
  secrets. Treat tokens accordingly, or set `LOGLOOK_DOCKER_URL=off`.
- Pages (cookie login) and the API (bearer tokens) are separate: neither credential works for the other.
- Only token hashes are stored. Tokens can be disabled, expired or deleted; those actions and every API
  call are written to the container log.
- No API docs or schema are served.
- 10 wrong passwords in 10 minutes pauses logins briefly. Changing the password signs out other
  browsers. Keep `LOGLOOK_SECRET_KEY` private; changing it ends every session.

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `LOGLOOK_LOG_DIR` | `/logs` | the syslog folder (read-only is fine) |
| `LOGLOOK_DOCKER_URL` | mounted socket | `http://socket-proxy:2375`, `unix:///path`, or `off` |
| `LOGLOOK_CONFIG` | `/config/sources.yml` | device names and timezone |
| `LOGLOOK_DATA_DIR` | `/data` | admin login, tokens (`loglook.db`) and session key |
| `LOGLOOK_SECRET_KEY` | generated | signs the session cookie |
| `LOGLOOK_SECURE_COOKIES` | off | mark the cookie Secure (use behind HTTPS) |

`/data` holds `loglook.db` and `secret_key`. Losing it only means recreating the account and tokens.

## Development

```
python3 -m venv .venv && .venv/bin/pip install -r requirements-test.txt
./tests/run_all.sh
```

Each test builds a syslog folder from real log lines and checks the reader, queries, tokens, API and
pages. CI runs the same script.

## License

MIT
