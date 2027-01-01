# API Whisperer

A tool for **probing and solving multi-step APIs** - built for CTF and
API-testing environments where the API has short-lived tokens, requires the
right sequence, and the response from one step is needed directly in the next.
Such a flow is not practical to do by hand, but API Whisperer runs the whole
chain automatically and picks out the flag.

```
   \m/  \m/  \m/  \m/  \m/  \m/  \m/  \m/  \m/  \m/  \m/  \m/  \m/  \m/
  ___  ______ _____   _    _ _   _ _____ ___________ ___________ ___________
 / _ \ | ___ \_   _| | |  | | | | |_   _/  ___| ___ \  ___| ___ \  ___| ___ \
/ /_\ \| |_/ / | |   | |  | | |_| | | | \ `--.| |_/ / |__ | |_/ / |__ | |_/ /
|  _  ||  __/  | |   | |/\| |  _  | | |  `--. \  __/|  __||    /|  __||    /
| | | || |    _| |_  \  /\  / | | |_| |_/\__/ / |   | |___| |\ \| |___| |\ \
\_| |_/\_|    \___/   \/  \/\_| |_/\___/\____/\_|   \____/\_| \_\____/\_| \_|
   /m\  /m\  /m\  /m\  /m\  /m\  /m\  /m\  /m\  /m\  /m\  /m\  /m\  /m\
```

## Features

- **Probe mode** - probes an unknown API: tests common endpoints, shows status
  codes, finds 405s ("exists, try POST") and prints all JSON responses with
  endpoint references.
- **Swagger/OpenAPI mode** - fetches the API's own spec (`openapi.json`,
  `swagger.json`, `/v3/api-docs`, ...), lists every operation with its
  parameters and prints a ready-made step-file skeleton. Probe mode detects
  the spec automatically; `--swagger /openapi.json` reads it on demand.
- **Shell mode** - an interactive mini-REPL with variable memory: run requests
  by hand and token-like values are saved automatically between requests.
- **Chain mode** - runs a step file describing the whole flow: templating of
  values between steps, computing answers (e.g. a sum), automatic restart when
  the token expires.
- **One-shot mode** - a single request quickly, e.g. to double-check an
  endpoint.
- **Flag detection** - `FLAG{...}` is found and shown clearly wherever it
  appears in a response.
- **Log file** - the whole run (every request, response and status code) is
  mirrored to `whisperer_<time>.log`, handy for debugging or a write-up.
- The only dependency is `requests`.

## Quick start

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# discover what the API has (reads its swagger spec too, if it has one)
python api_whisperer.py --host <ip> --port <port> --probe

# test manually
python api_whisperer.py --host <ip> --port <port> --shell

# run the whole chain once you know the flow
python api_whisperer.py --host <ip> --port <port> --steps-file example_steps.json
```

Running the tool without `--probe`/`--shell`/`--steps-file`/`--request` shows an
interactive menu instead - the tool also asks for the host if it is missing.
`--host` accepts `ip:port` and even a full `https://ip[:port]` URL in one sweep.
If the target server uses `https` with a self-signed certificate, add `--insecure`
(for example `https://target-ip:8443`).

## Modes

### Probe: `--probe`

GETs a list of common endpoints (`/`, `/help`, `/register`, `/status`,
`/openapi.json`, and so on) and writes a summary:

```
  [200] /            json  {"service": "example-api", "message": "Welcome!"...
  [405] /register    json  {"error": "use POST /register"}  <- exists! try POST/another method
  [404] /admin       json  {"error": "not found"}
```

After the sweep, every response with content is printed in full, plus endpoint
references that occurred in the responses (e.g. a `"next": "/challenge/..."`).
Probe mode also tries the usual OpenAPI/Swagger locations and, if a spec is
found, prints every operation with its parameters and a step-file skeleton.

### Swagger: `--swagger /openapi.json`

Reads the API's own documentation (the JSON behind the Swagger UI page) and
prints something like:

```
OpenAPI/Swagger spec found: http://<ip>:<port>/openapi.json
  example-api  1.0.0  -  4 operations
  POST   /register                    body
  GET    /status                      header:X-Token
  GET    /challenge/{challenge_id}    path:challenge_id header:X-Token
  POST   /claim                       header:X-Token body
```

followed by a generated step-file skeleton with one step per operation - fill
in the placeholders, save it as a .json file and run it with `--steps-file`.

### Shell: `--shell`

```
whisperer> GET /
whisperer> POST /register {"team": "demo"}
    [auto] saved token=ab12cd34...
whisperer> GET /status
whisperer> vars
```

Commands: `GET/POST/PUT/PATCH/DELETE <path> [body]`, `vars`, `set`, `unset`,
`headers`, `help`, `quit`. Keys like `token`, `session`, `challenge_id` etc.
in a response are automatically saved as variables and can be used as
`{token}` in the next request.

### Chain: `--steps-file`

The step file (JSON) describes the flow as data. Adapt example_steps.json to
your target API's actual flow after probe mode has shown which endpoints exist.

Fields per step:

| Field            | Description                                                              |
|------------------|--------------------------------------------------------------------------|
| `name`           | Name shown in the output                                                 |
| `method`         | `GET` (default), `POST`, `PUT`, `PATCH`, `DELETE`                        |
| `path`           | Endpoint; `{variable}` is rendered                                       |
| `headers`        | Headers, e.g. `{"X-Token": "{token}"}`                                   |
| `params`         | Query parameters                                                         |
| `json`           | JSON body; `{variable}` and `{{ expression }}` are rendered              |
| `data`           | Raw text body                                                            |
| `extract`        | Save response fields as variables: `{"token": "token", "id": "user.id"}` (dot path) |
| `extract_regex`  | Save a regex match from the response text (group 1, else the whole match) |
| `set`            | Set variables without a request, e.g. `{"answer": "{{ alpha + beta }}"}` |
| `sleep`          | Pause for N seconds before the step (debugging token TTL)                |
| `optional`       | `true` = a failure in this step does not abort the chain                 |
| `description`    | Text printed before the step                                             |

Expressions `{{ ... }}` are evaluated safely (only arithmetic:
`+ - * / // % **`) with the ast module, never `eval()`. A body like
`{"answer": "{{ a + b }}"}` therefore sends the number `42` - not the string
`"42"` - because an expression that is the whole value keeps its data type.

On `401`/`403` the tool restarts the whole chain (2 times by default, change
with `--rerun`), because short-lived tokens expire if you are slow.

### One-shot: `--request`

```bash
python api_whisperer.py --host target-ip --request "GET /status"
python api_whisperer.py --host target-ip --request "POST /claim" --data '{"answer": 42}'
```

## Flag detection and log

Every response is scanned for `FLAG{...}` (case-insensitive). When a flag is
found it is printed in a clear box and the chain exits with a success code.

Every run logs by default to `whisperer_<time>.log` (disable with `--no-log`,
choose a name with `--log-file`). The log contains the full transcript plus
timestamped lines for every request/response.

## Common flags

| Flag             | Description                                             |
|------------------|---------------------------------------------------------|
| `--host`         | ip or hostname (`ip:port` and `https://ip[:port]` work too) |
| `--port`         | port (default 80 for http, 443 for https)               |
| `--scheme`       | `http` (default) or `https`                             |
| `--timeout`      | timeout per request in seconds (default 5)              |
| `--retries`      | attempts per request on network errors (default 3)      |
| `--rerun`        | restarts of the chain on 401/403 (default 2)            |
| `--header`       | extra header, can be repeated; rendered with variables, e.g. `--header "X-Token: {token}"` (filled in automatically once the token is saved) |
| `--swagger`      | fetch an OpenAPI/Swagger spec and print endpoints + skeleton |
| `-v`             | show headers and full response bodies                   |
| `--insecure`     | skip TLS verification (self-signed cert)                |
| `--no-color`     | no ANSI colors                                          |
| `--no-log`       | no log file                                             |

## Usage tips

1. Run `--probe` first - it shows which endpoints exist, which ones want POST
   (405), and it reads the API's swagger spec if it has one.
2. Run `--shell` and walk through the flow by hand with `-v` so you see exactly
   which fields to extract.
3. Write the step file and run `--steps-file`. The whole chain normally takes
   less than a second, which is the point when the token is short-lived.
4. Getting `401/403` mid-chain: run it again - the tool restarts automatically
   (`--rerun`). Getting `Connection refused`: check your network connection
   and that the IP/port are right.
5. The log file is a ready-made transcript for debugging or a write-up.

## Requirements and file structure

- Python 3.8+ (Python 2 is not supported - it has been EOL since 2020 and
  modern requests versions do not support it either)
- `requests` (installed via `pip install -r requirements.txt`)

```
api_whisperer.py        the tool
requirements.txt        dependencies
example_steps.json      example chain/step file
README.md               this file
```

## Terms of use

Only use the tool against systems you are allowed to test (CTF challenges or
authorized engagements).
