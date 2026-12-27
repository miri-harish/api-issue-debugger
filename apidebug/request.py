"""Turn a curl command into a request and send it safely."""
import base64
import http.client
import ipaddress
import re
import shlex
import socket
import ssl
import time
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
MAX_BODY = 200_000
SECRET_HEADER = re.compile(r"(?i)authorization|cookie|api[-_]?key|token|secret")
SECRET_PARAM = re.compile(r"(?i)key|token|secret|password|passwd|signature|^sig$|^auth$|^code$")


@dataclass
class Request:
    url: str
    method: str = "GET"
    headers: dict = field(default_factory=dict)
    body: str | None = None

    def header(self, name):
        return next((v for k, v in self.headers.items() if k.lower() == name.lower()), None)


@dataclass
class Response:
    status: int | None = None
    headers: dict = field(default_factory=dict)  # lower-case names
    body: str = ""
    seconds: float = 0.0
    error: str | None = None   # dns, refused, timeout, tls, network
    detail: str = ""


def parse_curl(command):
    """Read the common curl options. Unknown options raise an error, so nothing is silently ignored."""
    text = re.sub(r"[\\^]\r?\n", " ", command.strip())
    args = shlex.split(text)
    if not args or args[0] not in ("curl", "curl.exe"):
        raise ValueError("the command must start with curl")
    url = method = None
    headers, data, as_query = {}, [], False
    ignore = {"-s", "--silent", "-S", "--show-error", "-v", "--verbose", "-i", "--include", "--compressed", "-f", "--fail", "-sS", "-L", "--location"}
    i = 1

    def value():
        nonlocal i
        i += 1
        if i >= len(args):
            raise ValueError(f"{args[i - 1]} needs a value")
        return args[i]

    while i < len(args):
        a = args[i]
        if a.startswith("--") and "=" in a:
            name, _, val = a.partition("=")
            args[i:i + 1] = [name, val]
            a = name
        elif re.match(r"-[XHdu].", a):
            args[i:i + 1] = [a[:2], a[2:]]
            a = a[:2]
        if a in ("-X", "--request"):
            method = value().upper()
        elif a in ("-H", "--header"):
            k, sep, v = value().partition(":")
            if not sep:
                raise ValueError(f"header {k!r} has no colon")
            headers[k.strip()] = v.strip()
        elif a in ("-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--json"):
            v = value()
            if v.startswith("@") and a != "--data-raw":
                raise ValueError("reading the body from a file (@) is not supported; paste the body")
            data.append(v)
            if a == "--json":
                headers.setdefault("Content-Type", "application/json")
                headers.setdefault("Accept", "application/json")
        elif a in ("-u", "--user"):
            headers["Authorization"] = "Basic " + base64.b64encode(value().encode()).decode()
        elif a in ("-A", "--user-agent"):
            headers["User-Agent"] = value()
        elif a in ("-I", "--head"):
            method = "HEAD"
        elif a in ("-G", "--get"):
            as_query = True
        elif a == "--url":
            url = value()
        elif a in ignore:
            pass
        elif a.startswith("-"):
            raise ValueError(f"unsupported curl option {a}")
        elif url is None:
            url = a
        else:
            raise ValueError(f"unexpected argument {a!r}; check the quotes")
        i += 1
    if not url:
        raise ValueError("no URL found")
    if "://" not in url:
        url = "http://" + url  # same default as curl
    body = "&".join(data) if data else None
    if as_query and body:
        url += ("&" if "?" in url else "?") + body
        body = None
    req = Request(url, method or ("POST" if body is not None else "GET"), headers, body)
    if body is not None and not req.header("Content-Type"):
        req.headers["Content-Type"] = "application/x-www-form-urlencoded"  # same default as curl
    return req


def redact(req):
    """Description of the request that is safe to print or paste into a ticket."""
    p = urlsplit(req.url)
    query = urlencode([(k, "***" if SECRET_PARAM.search(k) else v) for k, v in parse_qsl(p.query, keep_blank_values=True)], safe="*")
    host = p.netloc.rpartition("@")[2]
    return {"method": req.method, "url": urlunsplit((p.scheme, host, p.path, query, "")),
            "headers": {k: "***" if SECRET_HEADER.search(k) else v for k, v in req.headers.items()}}


def _resolve(host, port, allow_private):
    """Resolve once and connect to that address, so the check cannot be bypassed by a second lookup."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    for *_, addr in infos:
        ip = ipaddress.ip_address(addr[0].split("%")[0])
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise PermissionError(f"{ip} is never allowed (cloud metadata and special addresses)")
        if not ip.is_global and not allow_private:
            raise PermissionError(f"{ip} is a private address; allow it explicitly to test a local API")
    return infos


def send(req, timeout=10.0, allow_unsafe=False, allow_private=False):
    """Send the request once. Redirects are reported, not followed."""
    if req.method not in SAFE_METHODS and not allow_unsafe:
        raise PermissionError(f"{req.method} can change data; it is only sent when you allow it")
    p = urlsplit(req.url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("only http and https URLs are supported")
    port = p.port or (443 if p.scheme == "https" else 80)
    start = time.monotonic()
    done = lambda **kw: Response(seconds=round(time.monotonic() - start, 3), **kw)
    conn = None
    try:
        addrs = _resolve(p.hostname, port, allow_private)
        sock = None
        for fam, kind, proto, _, addr in addrs:
            try:
                sock = socket.socket(fam, kind, proto)
                sock.settimeout(timeout)
                sock.connect(addr)
                break
            except OSError:
                sock.close()
                if addr == addrs[-1][4]:
                    raise
        if p.scheme == "https":
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=p.hostname)
        conn = http.client.HTTPConnection(p.hostname, port, timeout=timeout)
        conn.sock = sock
        headers = {"User-Agent": "api-issue-debugger/1.0", "Accept": "*/*", "Host": p.netloc.rpartition("@")[2], **req.headers}
        path = (p.path or "/") + ("?" + p.query if p.query else "")
        conn.request(req.method, path, body=req.body.encode() if req.body is not None else None, headers=headers)
        r = conn.getresponse()
        body = r.read(MAX_BODY).decode("utf-8", errors="replace")
        return done(status=r.status, headers={k.lower(): v for k, v in r.getheaders()}, body=body)
    except socket.gaierror as e:
        return done(error="dns", detail=str(e))
    except ssl.SSLError as e:
        return done(error="tls", detail=str(e))
    except ConnectionRefusedError as e:
        return done(error="refused", detail=str(e))
    except TimeoutError:
        return done(error="timeout", detail=f"no answer within {timeout:g} seconds")
    except PermissionError:
        raise
    except (OSError, http.client.HTTPException) as e:
        return done(error="network", detail=str(e) or type(e).__name__)
    finally:
        if conn:
            conn.close()
