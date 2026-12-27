# API Issue Debugger

Paste a failing `curl` command and get the cause, the evidence and a fix. It works on the command line and as an **MCP tool**, so AI agents such as Claude Code can use it while they investigate a problem.

The diagnosis comes from plain, tested rules and not from an AI model. The same input always gives the same answer, and an agent can rely on it as evidence.

## Example

A request with two mistakes: a placeholder in place of the token, and a stray comma in the JSON. This is what the tool prints when the server answers 401:

```text
POST https://api.shop.example/v1/orders?api_key=***
-> 401 in 0.21s, request ID req-83

1. The request body is not valid JSON [client, confirmed]
   Evidence: Illegal trailing comma before end of object at line 1 column 13, near: {"total": 20,}
   Fix: Remove the comma before the closing bracket.

2. Authentication failed [client, confirmed]
   Evidence: HTTP 401. The Authorization header still holds a placeholder
   Fix: Replace the placeholder with a real token.
```

Secrets are hidden, so the output can go straight into a support ticket.

## What it detects

| Area | Problems |
|---|---|
| Network | DNS failure, refused connection, timeout, TLS error, broken connection |
| Authentication | missing, empty or placeholder token, missing `Bearer`, rejected credential, missing permission |
| Request | invalid JSON with a repair hint, wrong Content-Type, wrong method, wrong path, rejected fields |
| Limits | 429 with `Retry-After`, body too large |
| Response | redirect that loses the POST body, web page instead of JSON, broken JSON, slow answer, 5xx with request ID |

Each finding says who has to act (client, server or network) and whether the data **confirms** the problem or only makes it **likely**.

## Use it on the command line

Python 3.10 or newer. The command line needs no packages.

```bash
python -m apidebug "curl https://api.github.com/not-a-page"
python -m apidebug --no-send "curl https://api.example.com -d '{\"a\": 1,}'"
python -m apidebug --json "curl https://api.github.com"
```

## Use it from Claude Code

```bash
pip install -r requirements.txt
claude mcp add api-debugger -- python -m apidebug.server
```

Run both from this folder. Then ask, for example: *"This call fails, find out why: curl ..."*

Tools: `debug_request` and `check_json`.

## Safety

- Only GET, HEAD and OPTIONS are sent by default. Calls that can change data need `--allow-unsafe`.
- Private addresses are blocked unless you pass `--allow-private`. Cloud metadata addresses are always blocked.
- The host is resolved once and that address is used, so the check cannot be bypassed by a second DNS answer.
- For the MCP server, only the person who starts it can set these options. The AI cannot.
- Each request is sent once and redirects are not followed.

## Limitations

- It supports common `curl` options and refuses the others with a message; file uploads (`-F`, `@file`) are not supported.
- It connects directly and ignores proxy settings.
- It knows HTTP, not the rules of a specific API. For a 400 or 422 it shows the server's own message.

## Tests

`pip install pytest -r requirements.txt && python -m pytest`

The tests start a local server that returns each error, and one test talks to the MCP server through a real client.

Built by Harish Miri with Claude as AI coding agent.
