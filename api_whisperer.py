#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
API Whisperer - probe and solve multi-step APIs.

A small tool built for CTF and API-testing environments (e.g. multi-step APIs
with short-lived tokens) where you need to:

  * probe an unknown API                          (--probe)
  * test endpoints manually with variable memory  (--shell)
  * run a whole request chain automatically, fast, restarting when
    short-lived tokens expire                     (--steps-file)
  * fire a single request quickly                 (--request "GET /status")
  * read the API's own OpenAPI/Swagger spec       (--swagger /openapi.json)

Flags in the FLAG{...} format are detected automatically in every response.
All output is mirrored to a log file (disable with --no-log).

Requirements: Python 3.8+ and requests (see requirements.txt).
Only use this tool against systems you are allowed to test!
"""

import argparse
import ast
import ipaddress
import json
import operator
import os
import re
import sys
import time
from datetime import datetime
from urllib.parse import urlparse

try:
    import requests
except ImportError:
    sys.stderr.write(
        "Error: the 'requests' module is missing.\n"
        "Install it with:  pip install -r requirements.txt\n"
    )
    sys.exit(1)

__version__ = "1.1.0"

TAGLINE = "~ whispers to APIs until they give up the flag ~"

BANNER = r"""
   \m/  \m/  \m/  \m/  \m/  \m/  \m/  \m/  \m/  \m/  \m/  \m/  \m/  \m/
  ___  ______ _____   _    _ _   _ _____ ___________ ___________ ___________
 / _ \ | ___ \_   _| | |  | | | | |_   _/  ___| ___ \  ___| ___ \  ___| ___ \
/ /_\ \| |_/ / | |   | |  | | |_| | | | \ `--.| |_/ / |__ | |_/ / |__ | |_/ /
|  _  ||  __/  | |   | |/\| |  _  | | |  `--. \  __/|  __||    /|  __||    /
| | | || |    _| |_  \  /\  / | | |_| |_/\__/ / |   | |___| |\ \| |___| |\ \
\_| |_/\_|    \___/   \/  \/\_| |_/\___/\____/\_|   \____/\_| \_\____/\_| \_|
   /m\  /m\  /m\  /m\  /m\  /m\  /m\  /m\  /m\  /m\  /m\  /m\  /m\  /m\
"""

FLAG_RE = re.compile(r"FLAG\{[^}]+\}", re.IGNORECASE)
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
EXPR_RE = re.compile(r"\{\{\s*(.*?)\s*\}\}")
PATHLIKE_RE = re.compile(r"(/[A-Za-z0-9_\-.{}]+)")
AUTO_VAR_RE = re.compile(
    r"^(token|access_token|session|session_id|auth|key|api_key|secret|"
    r"challenge_id|challenge|uuid)$",
    re.IGNORECASE,
)

PROBE_PATHS = [
    "/", "/api", "/api/v1", "/api/v2", "/help", "/index.html", "/index.json",
    "/status", "/health", "/info", "/docs", "/openapi.json", "/swagger.json",
    "/robots.txt", "/api/help", "/start", "/register", "/login", "/auth",
    "/token", "/challenge", "/challenges", "/flag", "/step1", "/step/1",
    "/task", "/tasks", "/data", "/api/status",
]

# where an OpenAPI/Swagger spec typically lives (FastAPI, Flask, Springdoc...)
SWAGGER_CANDIDATES = [
    "/openapi.json", "/swagger.json", "/v3/api-docs", "/v2/api-docs",
    "/api-docs", "/api/swagger.json", "/swagger/doc.json",
]

SWAGGER_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")


# ---------------------------------------------------------------- colors

USE_COLOR = True


def _wrap(code, s):
    if USE_COLOR and s:
        return f"\033[{code}m{s}\033[0m"
    return s


def bold(s):    return _wrap("1;97", s)
def red(s):     return _wrap("1;31", s)
def green(s):   return _wrap("1;32", s)
def yellow(s):  return _wrap("1;33", s)
def cyan(s):    return _wrap("1;36", s)
def dim(s):     return _wrap("90", s)


def set_color(enabled):
    global USE_COLOR
    USE_COLOR = bool(enabled)


# ---------------------------------------------------------------- log

class Transcript:
    """Mirrors everything written to stdout into a log file (without ANSI colors).

    Installed as sys.stdout. On top of the printed output, log() also writes
    timestamped lines about every request/response straight to the file, so
    the log becomes a complete chronological report.
    """

    def __init__(self, path, cmdline, target):
        self.path = path
        self.file = open(path, "a", encoding="utf-8")
        self.log("=" * 72)
        self.log(f"API Whisperer {__version__} | {datetime.now().isoformat(timespec='seconds')}")
        self.log(f"command: {cmdline}")
        self.log(f"target: {target}")
        self.log("=" * 72)

    def write(self, text):
        sys.__stdout__.write(text)
        self.file.write(ANSI_RE.sub("", text))

    def flush(self):
        try:
            sys.__stdout__.flush()
        except Exception:
            pass
        try:
            self.file.flush()
        except Exception:
            pass

    def log(self, line):
        ts = datetime.now().strftime("%H:%M:%S")
        self.file.write(f"[{ts}] {line}\n")

    def close(self):
        try:
            self.file.close()
        except Exception:
            pass


# ---------------------------------------------------------------- errors

class ToolError(Exception):
    """Nicely handled error, shown as a real message instead of a traceback."""


class AuthFail(Exception):
    """A chain step got 401/403 - typically an expired token -> rerun the chain."""


# ------------------------------------------------------ templates & exprs

_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
}


def eval_expr(expr, vars):
    """Evaluates a small arithmetic expression with variables, safely.

    No eval() - only numbers, variable names and + - * / // % **, parsed
    with the ast module. Anything else is rejected.
    """
    node = ast.parse(expr.strip(), mode="eval").body

    def ev(n):
        if isinstance(n, ast.Constant) and isinstance(n.value, (int, float)):
            return n.value
        if isinstance(n, ast.Name):
            if n.id in vars:
                return vars[n.id]
            raise NameError(f"unknown variable '{n.id}'")
        if isinstance(n, ast.BinOp) and type(n.op) in _OPS:
            return _OPS[type(n.op)](ev(n.left), ev(n.right))
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, (ast.USub, ast.UAdd)):
            val = ev(n.operand)
            return -val if isinstance(n.op, ast.USub) else val
        raise ValueError("only arithmetic (numbers, + - * / // % **) is allowed")

    return ev(node)


def render(value, vars):
    """Replaces {variable} and {{ expression }} in strings, recursively in dict/list.

    A string that is only '{{ expression }}' keeps the value's data type
    (e.g. int), so the JSON body comes out right - {"answer": "{{ a + b }}"}
    sends the number 42, not the string "42".
    """
    if isinstance(value, str):
        whole = re.fullmatch(r"\{\{\s*(.*?)\s*\}\}", value.strip())
        if whole:
            try:
                return eval_expr(whole.group(1), vars)
            except Exception as e:
                raise ToolError(f"could not evaluate the expression '{value}': {e}")

        def sub(m):
            try:
                return str(eval_expr(m.group(1), vars))
            except Exception as e:
                raise ToolError(f"could not evaluate the expression '{{{{{m.group(1)}}}}}': {e}")

        value = EXPR_RE.sub(sub, value)
        for k in sorted(vars, key=lambda x: len(str(x)), reverse=True):
            value = value.replace("{" + str(k) + "}", str(vars[k]))
        return value
    if isinstance(value, dict):
        return {k: render(v, vars) for k, v in value.items()}
    if isinstance(value, list):
        return [render(v, vars) for v in value]
    return value


def dig(data, path):
    """Fetches a value out of nested JSON via a dot path: 'pieces.ALPHA',
    'items.0.name' and so on."""
    cur = data
    for part in str(path).split("."):
        if isinstance(cur, list):
            cur = cur[int(part)]
        elif isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            raise KeyError(path)
    return cur


def _url_host(host):
    try:
        if ipaddress.ip_address(host).version == 6:
            return f"[{host}]"
    except ValueError:
        pass
    return host


def build_url(args, path):
    if path.startswith("http://") or path.startswith("https://"):
        return path
    if not path.startswith("/"):
        path = "/" + path
    return f"{args.scheme}://{_url_host(args.host)}:{args.port}{path}"


# ---------------------------------------------------------------- CLI

EXAMPLES = """\
examples:
  python api_whisperer.py --host target-ip --port 8000 --probe
  python api_whisperer.py --host target-ip --port 8000 --shell
  python api_whisperer.py --host target-ip --port 8000 --steps-file example_steps.json
  python api_whisperer.py --host target-ip:8000 --request "GET /status"
  python api_whisperer.py --host https://target-ip --swagger /openapi.json
"""


def parse_args(argv=None):
    p = argparse.ArgumentParser(
        prog="api_whisperer",
        description="API Whisperer - probe and solve multi-step APIs (CTF / API testing).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=EXAMPLES,
    )
    p.add_argument("--host", help="target host: ip or hostname ('ip:port' and "
                   "'https://ip[:port]' work too)")
    p.add_argument("--port", type=int, default=None,
                   help="port (default: 80 for http, 443 for https)")
    p.add_argument("--scheme", choices=("http", "https"), default="http",
                   help="http (default) or https")
    p.add_argument("--timeout", type=float, default=5.0,
                   help="timeout per request in seconds (default: 5)")
    p.add_argument("--retries", type=int, default=3,
                   help="attempts per request on network errors (default: 3)")
    p.add_argument("--rerun", type=int, default=2,
                   help="restarts of the whole chain on 401/403 (default: 2)")
    p.add_argument("--probe", action="store_true",
                   help="probe common endpoints and show the responses")
    p.add_argument("--shell", action="store_true",
                   help="interactive mode with variable memory")
    p.add_argument("--request", metavar="'METHOD /path'",
                   help='single request, e.g. --request "GET /status"')
    p.add_argument("--data", metavar="JSON",
                   help="body for --request (JSON or raw text)")
    p.add_argument("--steps-file", metavar="FILE",
                   help="run a whole chain from a step file (see example_steps.json)")
    p.add_argument("--swagger", metavar="PATH",
                   help="fetch an OpenAPI/Swagger spec (path or full URL), list its "
                        "endpoints and print a step-file skeleton")
    p.add_argument("--header", action="append", metavar="'K: V'",
                   help="extra header, can be repeated; {variables} are rendered")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="show response headers and full response bodies")
    p.add_argument("--insecure", action="store_true",
                   help="skip TLS certificate verification (https with self-signed cert)")
    p.add_argument("--no-color", action="store_true", help="no ANSI colors")
    p.add_argument("--no-log", action="store_true", help="do not write a log file")
    p.add_argument("--log-file", metavar="FILE",
                   help="name of the log file (default: whisperer_<time>.log)")
    p.add_argument("--version", action="store_true", help="show version and exit")
    return p.parse_args(argv)

# ---------------------------------------------------------------- network

def _short(obj, limit=200):
    try:
        s = obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False)
    except Exception:
        s = str(obj)
    return s if len(s) <= limit else s[:limit] + "..."


def do_request(session, *, method, url, headers=None, params=None,
               json_body=None, data=None, timeout=5.0, retries=3,
               verify=True, transcript=None):
    """Runs a request with retries on network errors (timeout/connection).

    HTTP 4xx/5xx does NOT count as an error here - the response is returned
    as usual so the error body can be shown and analyzed.
    """
    last_exc = None
    for attempt in range(1, max(1, retries) + 1):
        try:
            if transcript:
                extra = ""
                if json_body is not None or data is not None:
                    extra = f" body={_short(json_body if json_body is not None else data)}"
                transcript.log(f">> {method.upper()} {url}{extra}")
            t0 = time.time()
            resp = session.request(method.upper(), url, headers=headers,
                                   params=params, json=json_body, data=data,
                                   timeout=timeout, verify=verify,
                                   allow_redirects=True)
            dt = (time.time() - t0) * 1000
            if transcript:
                transcript.log(f"<< {resp.status_code} ({dt:.0f} ms, {len(resp.content)} bytes)")
            return resp
        except (requests.exceptions.ConnectionError,
                requests.exceptions.Timeout) as e:
            last_exc = e
            if attempt < max(1, retries):
                time.sleep(min(0.4 * attempt, 1.5))
    raise last_exc


def explain_connection_error(args):
    print()
    print(red(f"Could not connect to {args.scheme}://{_url_host(args.host)}:{args.port}"))
    print("Possible causes:")
    print("  * is the target reachable from your network?")
    print("  * are the host and port correct?")
    print("  * is the server running?")
    print(dim("Tip: try 'ping <ip>' first, and run with --verbose."))


# ---------------------------------------------------------------- output

def color_json(pretty):
    return re.sub(r'"([^"\\]+)":', lambda m: cyan('"' + m.group(1) + '"') + ":", pretty)


def print_body(resp, verbose=False, max_body=1600, indent="    "):
    text = resp.text.strip()
    if not text:
        print(dim(indent + "(empty response)"))
        return
    ctype = resp.headers.get("Content-Type", "")
    pretty = None
    if "json" in ctype.lower() or text[0] in "{[":
        try:
            pretty = json.dumps(json.loads(text), indent=2, ensure_ascii=False)
        except ValueError:
            pretty = None
    if pretty is not None:
        if not verbose and len(pretty) > max_body:
            pretty = pretty[:max_body] + "\n" + indent + "... (truncated - run with -v for the full response)"
        for line in color_json(pretty).splitlines():
            print(indent + line)
    else:
        shown = text if verbose else text[:300]
        for line in shown.splitlines():
            print(indent + line)
        if not verbose and len(text) > 300:
            print(dim(indent + "... (truncated - run with -v for the full response)"))


def show_response(resp, verbose=False):
    code = resp.status_code
    col = green if code < 300 else (yellow if code < 400 else red)
    print(col(f"[{code}]") + dim(f" {resp.request.method} ") + resp.request.url)
    if verbose:
        for k, v in resp.headers.items():
            print(dim(f"    {k}: {v}"))
    print_body(resp, verbose)


def scan_flag(text, transcript=None):
    found = FLAG_RE.findall(text or "")
    if found:
        print()
        print(green("=" * 64))
        for f in found:
            print(green(f"  FLAG FOUND:  {f}"))
        print(green("=" * 64))
        print()
        if transcript:
            transcript.log("FLAG FOUND: " + ", ".join(found))
    return found


def parse_json_body(resp):
    try:
        return resp.json()
    except ValueError:
        return None


def auto_extract(data, vars):
    """Saves token-like keys as variables and hints about the next step.

    Used in shell and one-shot mode so {token} can be used directly in the
    next request without typing 'set' by hand.
    """
    if not isinstance(data, dict):
        return
    for k, v in data.items():
        if AUTO_VAR_RE.match(str(k)) and isinstance(v, (str, int, float)) \
                and not isinstance(v, bool):
            vars[k] = v
            print(dim(f"    [auto] saved {k}={v}"))
    for k, v in data.items():
        if isinstance(v, str) and v.startswith("/") and k.lower() in (
                "next", "endpoint", "url", "path", "submit", "location"):
            print(dim(f"    [hint] '{k}' points to: {v} - try it in the next request"))


def apply_session_headers(session, vars):
    """Renders {variables} in session headers (from --header).

    Renders from a pristine copy so the placeholders survive chain restarts
    (new token -> new rendering).
    """
    base = getattr(session, "_whisperer_headers", None)
    if base is None:
        base = dict(session.headers)
        session._whisperer_headers = base
    for k, v in base.items():
        if isinstance(v, str) and "{" in v:
            session.headers[k] = render(v, vars)


# ---------------------------------------------------------------- swagger

def looks_like_spec(data):
    return (isinstance(data, dict)
            and ("openapi" in data or "swagger" in data
                 or ("paths" in data and isinstance(data["paths"], dict))))


def fetch_swagger(args, session, transcript, path):
    """Fetches an OpenAPI/Swagger spec from a path or full URL."""
    url = build_url(args, path)
    resp = do_request(session, method="GET", url=url,
                      timeout=min(args.timeout, 5.0), retries=2,
                      verify=args.verify, transcript=transcript)
    if resp.status_code != 200:
        raise ToolError(f"GET {path} returned HTTP {resp.status_code}")
    data = parse_json_body(resp)
    if not looks_like_spec(data):
        raise ToolError(f"GET {path} does not look like an OpenAPI/Swagger spec "
                        "(no 'openapi'/'swagger'/'paths' key)")
    return url, data


def try_swagger(args, session, transcript):
    """Tries the usual spec locations; returns (url, spec) or (None, None)."""
    for path in SWAGGER_CANDIDATES:
        try:
            url, data = fetch_swagger(args, session, transcript, path)
        except (requests.exceptions.RequestException, ToolError):
            continue
        return url, data
    return None, None


def summarize_swagger(spec):
    """Flattens the spec into (method, path, summary, params, has_body) rows."""
    rows = []
    for path, item in (spec.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        for m in SWAGGER_METHODS:
            op = item.get(m)
            if not isinstance(op, dict):
                continue
            params = []
            for prm in op.get("parameters") or []:
                if isinstance(prm, dict) and prm.get("name") and \
                        prm.get("in") in ("query", "header", "path"):
                    params.append(f'{prm["in"]}:{prm["name"]}')
            has_body = isinstance(op.get("requestBody"), dict)
            summary = op.get("summary") or op.get("operationId") or ""
            rows.append((m.upper(), path, str(summary), params, has_body))
    return rows


def swagger_skeleton(rows):
    """Builds a step-file skeleton out of the swagger rows."""
    steps = []
    for m, path, summary, params, has_body in rows:
        name = path.strip("/").replace("/", "_").replace("{", "").replace("}", "") or "root"
        step = {"name": name, "method": m, "path": path}
        if summary:
            step["description"] = summary
        for p in params:
            kind, _, pname = p.partition(":")
            if kind == "query":
                step.setdefault("params", {})[pname] = f"{{<{pname}>}}"
            elif kind == "header":
                step.setdefault("headers", {})[pname] = f"{{<{pname}>}}"
        if has_body:
            step["json"] = {"_note": "fill in the request body per the swagger schema"}
        steps.append(step)
    return steps


def show_swagger(spec_url, spec, transcript):
    """Prints the endpoint list from a spec plus a step-file skeleton."""
    info = spec.get("info") or {}
    title = info.get("title", "API")
    version = info.get("version", "")
    rows = summarize_swagger(spec)
    print(bold(f"\nOpenAPI/Swagger spec found: {spec_url}"))
    print(bold(f"  {title} ") + dim(f"{version}  -  {len(rows)} operations"))
    for m, path, summary, params, has_body in rows:
        extras = []
        extras.extend(params)
        if has_body:
            extras.append("body")
        print(f"  {yellow(f'{m:<7}')}{path:<36} {dim(' '.join(extras))} "
              f"{dim('- ' + summary if summary else '')}")
    skeleton = {
        "description": "Skeleton generated from the swagger spec - fill in the "
                       "<placeholders> and values before running.",
        "steps": swagger_skeleton(rows),
    }
    print(bold("\nStep-file skeleton (save as a .json file and adapt):"))
    print(json.dumps(skeleton, indent=2, ensure_ascii=False))
    print(dim("\nNext: fill in the skeleton, then run:"))
    print(dim("  python api_whisperer.py --host <ip> --port <port> --steps-file steps.json"))
    if transcript:
        transcript.log(f"swagger spec: {spec_url} ({len(rows)} operations)")
    scan_flag(json.dumps(spec, ensure_ascii=False), transcript)


# ---------------------------------------------------------------- chain

def run_set_step(step, vars, i, total):
    name = step.get("name", "(unnamed)")
    print(bold(f"  step {i}/{total}: ") + cyan(name) + dim("  (computing variables)"))
    for k, v in (step.get("set") or {}).items():
        vars[k] = render(v, vars) if isinstance(v, str) else v
        print(dim(f"    {k} = {vars[k]}"))


def run_request_step(session, args, transcript, step, vars, i, total, verbose):
    """Runs one request step: send, show, extract, look for flags.

    Returns (flags, parsed-JSON-or-None). Raises AuthFail on 401/403 and
    ToolError on other failures (unless the step is optional).
    """
    name = step.get("name", "(unnamed)")
    method = str(step.get("method", "GET")).upper()
    path = render(step["path"], vars)
    url = build_url(args, path)
    headers = render(step["headers"], vars) if step.get("headers") else None
    params = render(step["params"], vars) if step.get("params") else None
    json_body = render(step["json"], vars) if step.get("json") is not None else None
    data = render(step["data"], vars) if step.get("data") is not None else None
    print(bold(f"  step {i}/{total}: ") + cyan(name) + dim(f"  ({method} {path})"))
    apply_session_headers(session, vars)
    resp = do_request(session, method=method, url=url, headers=headers,
                      params=params, json_body=json_body, data=data,
                      timeout=args.timeout, retries=args.retries,
                      verify=args.verify, transcript=transcript)
    show_response(resp, verbose)
    parsed = parse_json_body(resp)

    if resp.status_code >= 400:
        if resp.status_code in (401, 403):
            raise AuthFail(f"step '{name}' got HTTP {resp.status_code}: "
                           f"{resp.text.strip()[:200]}")
        if step.get("optional"):
            print(yellow(f"    (optional step - failed with {resp.status_code}, continuing)"))
        else:
            raise ToolError(f"step '{name}' failed with HTTP {resp.status_code}: "
                            f"{resp.text.strip()[:200]}")

    for var, jpath in (step.get("extract") or {}).items():
        try:
            vars[var] = dig(parsed, jpath)
            print(dim(f"    [extract] {var} = {vars[var]}"))
        except (KeyError, ValueError, IndexError):
            if step.get("optional"):
                print(yellow(f"    (optional step - cannot find '{jpath}', continuing)"))
                continue
            raise ToolError(
                f"step '{name}': cannot find the field '{jpath}' in the response. "
                "Run --probe or --shell -v and check the step file.")
    for var, pattern in (step.get("extract_regex") or {}).items():
        m = re.search(pattern, resp.text)
        if m:
            vars[var] = m.group(1) if m.groups() else m.group(0)
            print(dim(f"    [extract] {var} = {vars[var]}"))
        elif not step.get("optional"):
            raise ToolError(f"step '{name}': the pattern '{pattern}' does not match the response.")
    if isinstance(parsed, dict):
        extracted = set((step.get("extract") or {}).keys())
        missing = [k for k in parsed if AUTO_VAR_RE.match(str(k)) and k not in extracted]
        if missing:
            print(dim(f"    [hint] the response also contains: {', '.join(missing)}"
                      " - add them to 'extract' if the next step needs them"))
    return scan_flag(resp.text, transcript), parsed


def run_chain(args, session, cfg, transcript, verbose):
    """Runs every step in the step file in order.

    On 401/403 (expired token) the whole chain is restarted up to --rerun
    times, because short-lived tokens expire quickly and the whole flow must
    be fast.
    """
    steps = cfg.get("steps")
    if not steps or not isinstance(steps, list):
        raise ToolError("the step file must contain a list called 'steps'")
    for i, s in enumerate(steps, 1):
        if not isinstance(s, dict):
            raise ToolError(f"step {i} in the step file is not an object")
        if "path" not in s and "set" not in s and "sleep" not in s:
            raise ToolError(f"step {i} ('{s.get('name', '?')}') is missing 'path', 'set' or 'sleep'")

    base_vars = dict(cfg.get("vars") or {})
    base_vars.update({"host": args.host, "port": args.port, "scheme": args.scheme})
    total = len(steps)
    print(bold(f"\nRunning the chain ({total} steps)"))
    flags = []
    max_attempts = max(0, args.rerun) + 1
    for attempt in range(1, max_attempts + 1):
        vars = dict(base_vars)
        if attempt > 1:
            print(yellow(f"\n  --- attempt {attempt}/{max_attempts} (restart after auth failure) ---"))
            time.sleep(0.3)
        try:
            for i, step in enumerate(steps, 1):
                desc = step.get("description")
                if desc:
                    print(dim(f"  -- {desc}"))
                if "sleep" in step:
                    pause = float(step["sleep"])
                    print(bold(f"  step {i}/{total}: ") + cyan(step.get("name", "(pause)"))
                         + dim(f"  (waiting {pause}s)"))
                    time.sleep(pause)
                    continue
                if "set" in step and "path" not in step:
                    run_set_step(step, vars, i, total)
                    continue
                flags, _ = run_request_step(session, args, transcript, step,
                                            vars, i, total, verbose)
                if flags:
                    return flags
            print(yellow("\nThe chain completed, but no FLAG{...} was found in any response."))
            print(dim("Check the step file against the API's actual flow (--probe or --shell)."))
            return []
        except AuthFail as e:
            print(red(f"\n  {e}"))
            if attempt < max_attempts:
                print(yellow("  The token is short-lived - rerunning the whole chain."))
                continue
            print(red("  Gave up after the restarts. Run with -v to see all responses."))
            return []
    return flags


# ---------------------------------------------------------------- probe

def probe(args, session, transcript, verbose):
    """Probes common endpoints with GET and summarizes what exists."""
    print(bold("\nProbing the API - testing common endpoints (GET)...\n"))
    results = []
    width = max(len(p) for p in PROBE_PATHS)
    for path in PROBE_PATHS:
        url = build_url(args, path)
        resp = do_request(session, method="GET", url=url,
                          timeout=min(args.timeout, 4.0), retries=2,
                          verify=args.verify, transcript=transcript)
        results.append((path, resp))
        text = resp.text.strip()
        ctype = resp.headers.get("Content-Type", "")
        if not text:
            kind = "empty"
        elif "json" in ctype.lower() or text[0] in "{[":
            kind = "json"
        else:
            kind = "text"
        code = resp.status_code
        col = green if code < 300 else (yellow if code < 400 else red)
        note = dim("  <- exists! try POST/another method") if code == 405 else ""
        print(f"  {col(f'[{code}]')} {path:<{width}}  {kind:<5} "
              f"{text[:90].replace(chr(10), ' ')}{note}")
        time.sleep(0.02)

    flags = []
    bodies = [(p, r) for p, r in results if 200 <= r.status_code < 400 and r.text.strip()]
    if bodies:
        print(bold("\nResponses with content:"))
        for p, r in bodies:
            print(bold(f"\n  GET {p} -> [{r.status_code}]"))
            print_body(r, verbose, indent="    ")
            flags.extend(scan_flag(r.text, transcript))

    refs = set()
    for _, r in bodies:
        for ref in PATHLIKE_RE.findall(r.text):
            ref = ref.rstrip(".")
            if len(ref) > 1 and "://" not in ref and not ref.startswith("//"):
                refs.add(ref)
    known = set(PROBE_PATHS) | {p.rstrip("/") for p in PROBE_PATHS}
    new_refs = sorted(r for r in refs if r not in known and r.rstrip("/") not in known)
    if new_refs:
        print(bold("\nEndpoint references found in the responses (check them manually):"))
        for ref in new_refs:
            print(cyan(f"    {ref}"))

    spec_url, spec = try_swagger(args, session, transcript)
    if spec:
        show_swagger(spec_url, spec, transcript)
    else:
        print(dim("\nNo OpenAPI/Swagger spec found (tried: "
                  + ", ".join(SWAGGER_CANDIDATES) + ")"))

    print(bold("\nNext steps:"))
    print(dim("  * test endpoints manually:  python api_whisperer.py --host "
              f"{args.host} --port {args.port} --shell"))
    print(dim("  * build a step file (see example_steps.json) and run:"))
    print(dim(f"      python api_whisperer.py --host {args.host} --port {args.port} "
              "--steps-file my_chain.json"))
    return flags


# ---------------------------------------------------------------- shell

REPL_HELP = """\
Commands:
  GET <path>                 e.g. GET /status
  POST <path> <json-body>    e.g. POST /register {"team": "demo"}
  PUT/PATCH/DELETE ...       same form
  vars                       show saved variables
  set <name> <value>         set a variable (number, JSON or text)
  unset <name>               remove a variable
  headers                    show session headers
  help                       this help
  quit                       quit (also Ctrl-C)

Variables are used as {name} in path and body, e.g.:
  GET /challenge/{challenge_id}
Headers are set at startup, and rendered with the variables:
  python api_whisperer.py --host IP --port P --header "X-Token: {token}" --shell
Once a token has been saved, {token} is filled in automatically in every request.
Responses with keys like token/session/challenge_id are saved automatically.
Flags (FLAG{...}) are detected automatically.
"""


def repl(args, session, transcript, verbose):
    """Interactive mode: test requests by hand with variable memory."""
    vars = {"host": args.host, "port": args.port, "scheme": args.scheme}
    print(dim(f"Interactive mode against {args.scheme}://{_url_host(args.host)}:{args.port} "
              "- type 'help' for commands."))
    while True:
        try:
            line = input(cyan("whisperer") + dim("> ")).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not line:
            continue
        if line in ("quit", "exit", "q"):
            break
        if line == "help":
            print(REPL_HELP)
            continue
        if line == "vars":
            if not vars:
                print(dim("  (no variables)"))
            for k, v in vars.items():
                print(f"  {cyan(k)} = {v}")
            continue
        if line == "headers":
            for k, v in session.headers.items():
                print(f"  {cyan(k)}: {v}")
            continue
        if line.startswith("unset "):
            name = line.split(None, 1)[1].strip()
            if vars.pop(name, None) is not None:
                print(dim(f"  removed {name}"))
            else:
                print(yellow(f"  {name} does not exist"))
            continue
        if line.startswith("set "):
            parts = line.split(None, 2)
            if len(parts) < 3:
                print(yellow("  usage: set <name> <value>"))
                continue
            name, raw = parts[1], parts[2].strip()
            try:
                vars[name] = json.loads(raw)
            except ValueError:
                vars[name] = render(raw, vars)
            print(dim(f"  {name} = {vars[name]!r}"))
            continue

        m = re.match(r"^([A-Za-z]+)\s+(\S+)(?:\s+(\S.*))?$", line)
        if not m:
            print(red("  could not understand the command - type 'help'"))
            continue
        method, path, rawbody = m.group(1).upper(), m.group(2), m.group(3)
        json_body = data = None
        if rawbody:
            try:
                json_body = json.loads(rawbody)
            except ValueError:
                data = rawbody
        try:
            if json_body is not None:
                json_body = render(json_body, vars)
            if data is not None:
                data = render(data, vars)
            url = build_url(args, path)
            apply_session_headers(session, vars)
            resp = do_request(session, method=method, url=url,
                              json_body=json_body, data=data,
                              timeout=args.timeout, retries=args.retries,
                              verify=args.verify, transcript=transcript)
        except requests.exceptions.RequestException as e:
            print(red(f"  network error: {e.__class__.__name__} - check your "
                      "network connection and the host/port."))
            continue
        show_response(resp, verbose)
        parsed = parse_json_body(resp)
        if isinstance(parsed, dict):
            auto_extract(parsed, vars)
        if scan_flag(resp.text, transcript):
            break


# ---------------------------------------------------------------- one-shot

def one_shot(args, session, transcript, verbose):
    """Single request: --request 'GET /path' with optional --data."""
    m = re.match(r"^\s*([A-Za-z]+)\s+(\S+)\s*$", args.request or "")
    if not m:
        raise ToolError('--request should be "METHOD /path", e.g. --request "GET /"')
    method, path = m.group(1).upper(), m.group(2)
    vars = {"host": args.host, "port": args.port, "scheme": args.scheme}
    json_body = data = None
    if args.data:
        try:
            json_body = json.loads(args.data)
        except ValueError:
            data = args.data
    if json_body is not None:
        json_body = render(json_body, vars)
    if data is not None:
        data = render(data, vars)
    url = build_url(args, path)
    apply_session_headers(session, vars)
    resp = do_request(session, method=method, url=url, json_body=json_body,
                      data=data, timeout=args.timeout, retries=args.retries,
                      verify=args.verify, transcript=transcript)
    show_response(resp, verbose)
    parsed = parse_json_body(resp)
    if isinstance(parsed, dict):
        auto_extract(parsed, vars)
    scan_flag(resp.text, transcript)


# ------------------------------------------------------------ interactive

def load_steps_file(path):
    if not os.path.isfile(path):
        raise ToolError(f"step file not found: {path}")
    with open(path, encoding="utf-8") as fh:
        try:
            return json.load(fh)
        except ValueError as e:
            raise ToolError(f"the step file is not valid JSON: {e}")


def interactive_menu(args, session, transcript, verbose):
    print("What do you want to do?")
    print("  [1] Probe the API (probe)")
    print("  [2] Interactive mode (shell)")
    print("  [3] Run a chain from a step file")
    print("  [4] Single request")
    val = input("Choose [1-4, empty = 1]: ").strip() or "1"
    if val == "1":
        return probe(args, session, transcript, verbose)
    if val == "2":
        repl(args, session, transcript, verbose)
        return []
    if val == "3":
        p = input("Step file (e.g. example_steps.json): ").strip()
        if not p:
            raise ToolError("no step file given")
        cfg = load_steps_file(p)
        return run_chain(args, session, cfg, transcript, verbose)
    if val == "4":
        args.request = input("Request (e.g. GET /status): ").strip()
        if not args.request:
            raise ToolError("no request given")
        d = input("Body (JSON, empty for none): ").strip()
        if d:
            args.data = d
        one_shot(args, session, transcript, verbose)
        return []
    raise ToolError(f"invalid choice: {val}")


# ---------------------------------------------------------------- main

def print_banner():
    for line in BANNER.splitlines():
        print(red(line) if line.strip() else "")
    print(dim(f"        {TAGLINE}  v{__version__}"))
    print()


def _parsed_port(host, parsed):
    try:
        return parsed.port
    except ValueError:
        raise ToolError(f"invalid port in host '{host}'")


def normalize_target(args):
    """Fills in scheme/port; accepts 'ip', 'ip:port', 'https://ip[:port]', '[::1]:port'."""
    if getattr(args, "_port_defaulted", False):
        args.port = None  # discard the previous default, the host may have changed
    explicit_port = args.port is not None
    host = args.host
    if host and (host.startswith("http://") or host.startswith("https://")):
        parsed = urlparse(host)
        args.scheme = parsed.scheme
        args.host = parsed.hostname or host
        port = _parsed_port(host, parsed)
        if port and not explicit_port:
            args.port = port
    elif host and host.startswith("["):
        parsed = urlparse("//" + host)
        if parsed.hostname:
            args.host = parsed.hostname
            port = _parsed_port(host, parsed)
            if port and not explicit_port:
                args.port = port
    elif host and ":" in host:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            host_part, _, port = host.rpartition(":")
            if host_part and port.isdigit():
                args.host = host_part
                if not explicit_port:
                    args.port = int(port)
    if args.port is None:
        args.port = 443 if args.scheme == "https" else 80
        args._port_defaulted = True
    else:
        args._port_defaulted = False


def main(argv=None):
    args = parse_args(argv)
    if args.version:
        print(f"API Whisperer v{__version__}")
        return 0
    args.verify = not args.insecure

    set_color(sys.__stdout__.isatty() and not args.no_color)
    print_banner()

    if not args.host:
        try:
            raw = input("Enter host (e.g. target-ip or target-ip:8000): ").strip()
        except (EOFError, KeyboardInterrupt):
            return 130
        if not raw:
            print(red("Error: no host given"))
            return 1
        args.host = raw
    try:
        normalize_target(args)
    except ToolError as e:
        print(red(f"Error: {e}"))
        return 1

    transcript = None
    if not args.no_log:
        log_path = args.log_file or \
            f"whisperer_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
        cmdline = " ".join(sys.argv)
        target = f"{args.scheme}://{_url_host(args.host)}:{args.port}"
        transcript = Transcript(log_path, cmdline, target)
        sys.stdout = transcript
        print(dim(f"Log file: {log_path} (disable with --no-log)"))

    if args.insecure:
        print(yellow("Warning: --insecure - TLS certificates will not be verified."))
        try:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        except Exception:
            pass

    session = requests.Session()
    session.headers["User-Agent"] = f"API-Whisperer/{__version__}"
    verbose = args.verbose
    flags = []
    try:
        if args.header:
            for h in args.header:
                if ":" not in h:
                    raise ToolError(f"--header should be 'Key: Value' (got: {h})")
                k, _, v = h.partition(":")
                session.headers[k.strip()] = v.strip()
        print(bold("Target: ") + f"{args.scheme}://{_url_host(args.host)}:{args.port}")

        if args.swagger:
            spec_url, spec = fetch_swagger(args, session, transcript, args.swagger)
            show_swagger(spec_url, spec, transcript)
            return 0
        if args.probe:
            flags = probe(args, session, transcript, verbose)
        elif args.steps_file:
            cfg = load_steps_file(args.steps_file)
            flags = run_chain(args, session, cfg, transcript, verbose)
        elif args.request:
            one_shot(args, session, transcript, verbose)
        elif args.shell:
            repl(args, session, transcript, verbose)
        else:
            flags = interactive_menu(args, session, transcript, verbose)
        # only chain mode should fail without a flag; the other modes are exploration
        if args.steps_file:
            return 0 if flags else 1
        return 0
    except requests.exceptions.Timeout:
        print(red(f"\nTimeout against {args.scheme}://{_url_host(args.host)}:{args.port}."))
        print(dim("Raise --timeout or check that the server responds."))
        return 1
    except requests.exceptions.ConnectionError:
        explain_connection_error(args)
        return 1
    except ToolError as e:
        print(red(f"Error: {e}"))
        return 1
    except KeyboardInterrupt:
        print(yellow("\nAborted."))
        return 130
    finally:
        sys.stdout = sys.__stdout__
        if transcript:
            transcript.close()


if __name__ == "__main__":
    sys.exit(main())

