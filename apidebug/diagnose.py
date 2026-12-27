"""Rules that turn a request and its response into findings with evidence and a fix."""
import json
import re
from dataclasses import asdict, dataclass

from .request import redact


@dataclass
class Finding:
    problem: str
    evidence: str
    fix: str
    side: str          # client, server or network
    certainty: str     # "confirmed" when the data proves it, "likely" when it only suggests it


def json_error(text):
    """Return (message, hint) for invalid JSON, or None when it is valid."""
    try:
        json.loads(text)
        return None
    except json.JSONDecodeError as e:
        around = text[max(0, e.pos - 15):e.pos + 15].replace("\n", " ")
        if re.search(r"[{,\[]\s*'", text):
            hint = "Use double quotes, not single quotes."
        elif re.search(r",\s*[}\]]", text):
            hint = "Remove the comma before the closing bracket."
        elif re.search(r"[:\[,]\s*(True|False|None)\b", text):
            hint = "Use true, false and null, not the Python words."
        elif text.count("{") != text.count("}") or text.count("[") != text.count("]"):
            hint = "A bracket is not closed."
        else:
            hint = "Fix the syntax at the marked position."
        return f"{e.msg} at line {e.lineno} column {e.colno}, near: {around}", hint


NETWORK = {
    "dns": ("The host name cannot be resolved", "Check the spelling of the host, then DNS or VPN settings.", "client"),
    "refused": ("The server refuses the connection", "Check the port and whether the service is running.", "server"),
    "timeout": ("The server did not answer in time", "Try again with a longer timeout; check firewall rules and server load.", "network"),
    "tls": ("The secure connection failed", "Check the certificate's expiry date and host name, and that the port really uses HTTPS.", "server"),
    "network": ("The connection broke", "Try again; check proxy, VPN and server logs.", "network"),
}

STATUS = {
    403: ("The server refuses this action", "Check the permissions or scopes of the key, IP allow lists and the account's role.", "client"),
    406: ("The server cannot produce the requested format", "Change or remove the Accept header.", "client"),
    409: ("The request conflicts with existing data", "Read the current state first; the item may already exist.", "client"),
    410: ("This endpoint or item was removed", "Check the API changelog for its replacement.", "client"),
    413: ("The request body is too large", "Send less data per request.", "client"),
    500: ("The server failed internally", "Report it with the time and request ID. Repeat only if the call is safe to repeat.", "server"),
    502: ("A gateway got a bad answer from the service behind it", "Retry with increasing pauses; check the provider's status page.", "server"),
    503: ("The service is unavailable", "Retry with increasing pauses; check the provider's status page.", "server"),
    504: ("The service behind the gateway was too slow", "Retry later or request less data.", "server"),
}


def _request_checks(req):
    ctype = (req.header("Content-Type") or "").lower()
    body = (req.body or "").strip()
    if not body:
        return
    looks_json = body[0] in "{["
    if "json" in ctype:
        err = json_error(body)
        if err:
            yield Finding("The request body is not valid JSON", err[0], err[1], "client", "confirmed")
    elif looks_json:
        yield Finding("JSON is sent with the wrong Content-Type", f"Content-Type is {ctype or 'missing'}",
                      "Add the header Content-Type: application/json.", "client", "likely")


def _auth(req):
    a = req.header("Authorization")
    if a is None:
        other = [k for k in req.headers if re.search(r"(?i)key|token", k)]
        if other:
            return f"No Authorization header; credentials are in {other[0]}", "Check that the API expects this header, and that the key is current."
        return "The request has no Authorization header", "Add the credentials the API documentation asks for."
    if not a.strip():
        return "The Authorization header is empty", "The variable that holds the token is probably not set."
    if re.search(r"\$\{?\w+|<[^>]+>|\{\{|YOUR_", a):
        return "The Authorization header still holds a placeholder", "Replace the placeholder with a real token."
    if " " not in a.strip():
        return "The Authorization header has no scheme", "Most APIs expect 'Bearer <token>'."
    return f"A {a.split()[0]} credential was sent and rejected", "The credential may be expired, revoked or for another environment. Create a new one and compare."


def _response_checks(req, res):
    s, h, body = res.status, res.headers, res.body.strip()
    code = f"HTTP {s}"
    if s in (301, 302, 303, 307, 308):
        to = redact(type(req)(h.get("location", "unknown")))["url"]
        fix = "Use the new address."
        if s in (301, 302, 303) and req.method == "POST":
            fix += " Many clients turn POST into GET on this redirect and lose the body."
        yield Finding("The request is redirected", f"{code} to {to}", fix, "client", "confirmed")
    elif s == 401:
        ev, fix = _auth(req)
        yield Finding("Authentication failed", f"{code}. {ev}", fix, "client", "confirmed")
    elif s == 404:
        double = re.search(r"(?<!:)//", req.url.split("://", 1)[-1])
        ev = code + (". The path contains a double slash" if double else "")
        yield Finding("The address or item does not exist", ev,
                      "Check the path, API version and ID. Some APIs also answer 404 when you lack access.", "client", "confirmed")
    elif s == 405:
        allow = h.get("allow")
        yield Finding(f"{req.method} is not allowed here", code + (f", allowed: {allow}" if allow else ""),
                      f"Use {allow}." if allow else "Check the method in the documentation.", "client", "confirmed")
    elif s == 415:
        yield Finding("The server does not accept this body format", f"{code}, sent {req.header('Content-Type') or 'no Content-Type'}",
                      "Send the Content-Type the API documents, usually application/json.", "client", "confirmed")
    elif s in (400, 422):
        yield Finding("The server rejected the request data", f"{code}: {body[:200] or 'no details in the answer'}",
                      "Compare field names, types and required fields with the documentation.", "client", "confirmed")
    elif s == 429:
        wait = h.get("retry-after")
        yield Finding("Too many requests", code + (f", Retry-After: {wait}" if wait else ", no Retry-After header"),
                      (f"Wait as the header says ({wait}). " if wait else "") + "Add increasing pauses between retries and send fewer calls in parallel.",
                      "client", "confirmed")
    elif s in STATUS:
        p, fix, side = STATUS[s]
        yield Finding(p, code + (f": {body[:200]}" if body and "<html" not in body[:300].lower() else ""), fix, side, "confirmed")
    elif s >= 400:
        yield Finding("The request failed", f"{code}: {body[:200]}", "Look up this code in the API documentation.",
                      "server" if s >= 500 else "client", "confirmed")
    if 200 <= s < 300 and body and req.method != "HEAD":
        ctype = h.get("content-type", "").lower()
        wants_json = "json" in (req.header("Accept") or "").lower()
        html = body[:300].lower().lstrip().startswith(("<!doctype html", "<html"))
        if html and (wants_json or "json" in ctype):
            yield Finding("The answer is a web page, not API data", f"{code} with Content-Type {ctype or 'missing'}",
                          "The URL probably points to a website or login page. Check the API base URL.", "client", "likely")
        elif "json" in ctype and json_error(body) and len(res.body) < 190_000:
            yield Finding("The server says JSON but sends invalid JSON", json_error(body)[0],
                          "Report it to the API provider with this example.", "server", "confirmed")
    if s < 400 and res.seconds > 5:
        yield Finding("The answer is slow", f"{res.seconds:.1f} seconds", "Request less data or use pagination.", "server", "likely")


def diagnose(req, res=None):
    """res=None checks the request alone, without sending anything."""
    findings = list(_request_checks(req))
    if res is not None and res.error:
        p, fix, side = NETWORK[res.error]
        findings.append(Finding(p, res.detail, fix, side, "confirmed"))
    elif res is not None:
        findings += _response_checks(req, res)
    out = {"request": redact(req), "sent": res is not None, "findings": [asdict(f) for f in findings]}
    if res is not None:
        rid = next((v for k, v in res.headers.items() if re.fullmatch(r"(x-)?(amzn-)?(request|correlation|trace)-?id|cf-ray", k)), None)
        out["response"] = {"status": res.status, "seconds": res.seconds, "error": res.error, "request_id": rid}
    return out


def render(report):
    r = report["request"]
    lines = [f"{r['method']} {r['url']}"]
    if report["sent"]:
        a = report["response"]
        lines.append(f"-> {a['status'] or a['error']} in {a['seconds']:.2f}s" + (f", request ID {a['request_id']}" if a["request_id"] else ""))
    else:
        lines.append("-> not sent, request checked only")
    if not report["findings"]:
        lines.append("\nNo problem found.")
    for i, f in enumerate(report["findings"], 1):
        lines += ["", f"{i}. {f['problem']} [{f['side']}, {f['certainty']}]", f"   Evidence: {f['evidence']}", f"   Fix: {f['fix']}"]
    return "\n".join(lines)
