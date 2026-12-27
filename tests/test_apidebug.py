import asyncio
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from apidebug.__main__ import main
from apidebug.diagnose import diagnose, json_error, render
from apidebug.request import parse_curl, redact, send

ROUTES = {
    "/ok": (200, {"Content-Type": "application/json"}, '{"ok": true}'),
    "/401": (401, {}, ""), "/403": (403, {}, "no scope"), "/404": (404, {}, ""),
    "/405": (405, {"Allow": "GET"}, ""), "/415": (415, {}, ""), "/422": (422, {}, "currency is required"),
    "/429": (429, {"Retry-After": "30"}, ""), "/500": (500, {"X-Request-Id": "abc-1"}, "boom"), "/418": (418, {}, "tea"),
    "/301": (301, {"Location": "https://new.example/v2?token=SECRET"}, ""),
    "/html": (200, {"Content-Type": "text/html"}, "<!DOCTYPE html><html></html>"),
    "/badjson": (200, {"Content-Type": "application/json"}, '{"a": 1,}'),
}


class Handler(BaseHTTPRequestHandler):
    def _go(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.server.hits.append((self.command, self.path, self.rfile.read(n).decode()))
        path = self.path.split("?")[0]
        if path == "/slow":
            time.sleep(1)
        status, headers, body = ROUTES.get(path, (200, {}, ""))
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body.encode())
    do_GET = do_POST = do_HEAD = do_PUT = _go

    def log_message(self, *a):
        pass


@pytest.fixture(scope="module")
def srv():
    s = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    s.hits = []
    threading.Thread(target=s.serve_forever, daemon=True).start()
    s.base = f"http://127.0.0.1:{s.server_port}"
    yield s
    s.shutdown()


def check(srv, path, opts="", **kw):
    req = parse_curl(f"curl {opts} {srv.base}{path}")
    return diagnose(req, send(req, allow_unsafe=True, allow_private=True, **kw))


@pytest.mark.parametrize("path,words", [
    ("/401", "Authentication"), ("/403", "refuses this action"), ("/404", "does not exist"), ("/405", "not allowed"),
    ("/415", "body format"), ("/422", "rejected the request data"), ("/429", "Too many"), ("/500", "failed internally"),
    ("/418", "request failed"), ("/301", "redirected"), ("/badjson", "invalid JSON")])
def test_status_diagnosis(srv, path, words):
    r = check(srv, path)
    assert words in r["findings"][0]["problem"], r
    assert r["findings"][0]["fix"] in render(r)


def test_healthy_request_has_no_findings(srv):
    assert check(srv, "/ok")["findings"] == []


def test_html_instead_of_json(srv):
    assert "web page" in check(srv, "/html", "-H 'Accept: application/json'")["findings"][0]["problem"]
    assert check(srv, "/html")["findings"] == []


def test_details_are_used(srv):
    assert "30" in check(srv, "/429")["findings"][0]["evidence"]
    assert check(srv, "/500")["response"]["request_id"] == "abc-1"
    assert "SECRET" not in json.dumps(check(srv, "/301"))


@pytest.mark.parametrize("header,words", [
    ("", "no Authorization"), ("-H 'Authorization: abc'", "no scheme"), ("-H 'Authorization: Bearer $TOKEN'", "placeholder"),
    ("-H 'Authorization:'", "empty"), ("-H 'X-Api-Key: k'", "X-Api-Key"), ("-u a:b", "Basic credential")])
def test_auth_hints(srv, header, words):
    assert words in check(srv, "/401", header)["findings"][0]["evidence"]


def test_network_errors(srv):
    assert check(srv, "/slow", timeout=0.2)["response"]["error"] == "timeout"
    refused = parse_curl("curl http://127.0.0.1:1/")
    assert send(refused, allow_private=True).error == "refused"
    assert send(parse_curl("curl http://nope.invalid/")).error == "dns"
    tls = parse_curl(f"curl {srv.base.replace('http', 'https')}/ok")
    assert send(tls, allow_private=True).error == "tls"


def test_post_is_not_sent_without_permission(srv):
    before = len(srv.hits)
    with pytest.raises(PermissionError):
        send(parse_curl(f"curl -d x=1 {srv.base}/ok"), allow_private=True)
    assert len(srv.hits) == before


@pytest.mark.parametrize("host", ["127.0.0.1", "10.0.0.1", "[::1]", "[::ffff:127.0.0.1]", "2130706433"])
def test_private_addresses_are_blocked(host):
    with pytest.raises(PermissionError):
        send(parse_curl(f"curl 'http://{host}/'"))


def test_metadata_address_is_always_blocked():
    with pytest.raises(PermissionError):
        send(parse_curl("curl http://169.254.169.254/latest"), allow_private=True)


def test_curl_parsing():
    r = parse_curl("""curl -sS -XPOST 'https://a.example/x' \\
      -H 'Content-Type: application/json' --data-raw '{"a": "it is"}'""")
    assert (r.method, r.url, r.body) == ("POST", "https://a.example/x", '{"a": "it is"}')
    assert parse_curl("curl a.example -d a=1 -d b=2").body == "a=1&b=2"
    assert parse_curl("curl -G a.example/x -d a=1").url == "http://a.example/x?a=1"
    assert parse_curl("curl --request=PUT a.example").method == "PUT"
    assert parse_curl("curl --json '{}' a.example").header("content-type") == "application/json"


@pytest.mark.parametrize("bad", ["wget x", "curl", "curl -F a=b x", "curl a b", "curl -H nocolon x", "curl -d @f x", "curl x -H", "curl 'x"])
def test_bad_curl_is_refused(bad):
    with pytest.raises(ValueError):
        parse_curl(bad)


def test_secrets_are_redacted():
    r = parse_curl("curl 'https://u:pw@a.example/x?api_key=S1&page=2' -H 'Authorization: Bearer S2' -H 'Cookie: S3' -H 'X-Auth-Token: S4'")
    text = json.dumps(redact(r))
    assert not any(s in text for s in ("S1", "S2", "S3", "S4", "pw")) and "page=2" in text


@pytest.mark.parametrize("text,hint", [("{'a': 1}", "double quotes"), ('{"a": 1,}', "comma"), ('{"a": True}', "true"), ('{"a": {"b": 1}', "closed")])
def test_json_hints(text, hint):
    assert hint in json_error(text)[1]


def test_request_only_checks():
    r = diagnose(parse_curl("""curl a.example -d '{"a": 1}'"""))
    assert "wrong Content-Type" in r["findings"][0]["problem"] and not r["sent"]


def test_command_line(srv, capsys):
    assert main([f"curl {srv.base}/ok", "--allow-private"]) == 0
    assert main([f"curl {srv.base}/404", "--allow-private", "--json"]) == 1
    assert main([f"curl {srv.base}/ok"]) == 2


def test_mcp_server_end_to_end(srv):
    pytest.importorskip("mcp")
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    async def go():
        params = StdioServerParameters(command=sys.executable, args=["-m", "apidebug.server", "--allow-private"])
        async with stdio_client(params) as (r, w), ClientSession(r, w) as s:
            await s.initialize()
            names = {t.name for t in (await s.list_tools()).tools}
            hit = await s.call_tool("debug_request", {"curl_command": f"curl {srv.base}/429"})
            post = await s.call_tool("debug_request", {"curl_command": f"curl -d a=1 {srv.base}/ok"})
            return names, hit.content[0].text, post.content[0].text
    names, hit, post = asyncio.run(go())
    assert names == {"debug_request", "check_json"}
    assert "Too many requests" in hit and "not_sent_because" in post
