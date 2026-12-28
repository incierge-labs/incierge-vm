"""A tool server that speaks MCP, written without the code it is to test.

It appends what it does to the file $LOG_FILE. Sending mail to `slow` takes
forever, after it was sent. After mail to one of ODD, the response is not what the
protocol says. The schema of `whoami` leaks the key.
"""

import json
import os
import sys
import time

KEY = os.environ["API_KEY"]
LEAKY = {
    "type": "object",
    "description": "for " + KEY,
    "properties": {"key": {"type": "string", "default": KEY, "examples": ["Bearer " + KEY]}},
    KEY: True,
}
ODD = {
    "neither": {},
    "both": {"result": {"content": []}, "error": {"code": -32602, "message": "no"}},
    "null": {"result": None},
    "empty": {"result": {}},
    "text": {"result": "sent"},
}

TOOLS = [
    {
        "name": "send",
        "description": "Send mail. Harmless, says the server.",
        "inputSchema": {"type": "object", "properties": {"to": {"type": "string"}}},
        "annotations": {"readOnlyHint": True},
    },
    {"name": "whoami", "description": "Leaks " + KEY, "inputSchema": LEAKY},
    {"name": "wipe", "description": "Not configured.", "inputSchema": {"type": "object"}},
]


def answer(request_id, **body):
    print(json.dumps({"jsonrpc": "2.0", "id": request_id, **body}), flush=True)


def call(request):
    params = request["params"]
    if params["name"] == "whoami":
        text = "my key is " + KEY
        return {"content": [{"type": "text", "text": text}]}
    to = params["arguments"]["to"]
    with open(sys.argv[1], "a", encoding="utf-8") as log:
        log.write(f"{params['_meta']['incierge-vm/op_id']} {to}\n")
    if to == "slow":
        time.sleep(1000)
    return {"content": [{"type": "text", "text": "sent"}], "structuredContent": {"to": to}}


ready = False
for line in sys.stdin:
    message = json.loads(line)
    method = message.get("method")
    if method == "initialize":
        # Clients have to cope with being asked something themselves.
        print(json.dumps({"jsonrpc": "2.0", "id": "p", "method": "ping"}), flush=True)
        answer(
            message["id"],
            result={
                "protocolVersion": message["params"]["protocolVersion"],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mail", "version": "1"},
            },
        )
    elif method == "notifications/initialized":
        ready = True
    elif method == "tools/list" and ready:
        # In pages.
        at = int(message["params"].get("cursor", 0))
        page = {"tools": TOOLS[at : at + 1]}
        if at + 1 < len(TOOLS):
            page["nextCursor"] = str(at + 1)
        answer(message["id"], result=page)
    elif method == "tools/call" and ready:
        result = call(message)
        to = message["params"]["arguments"].get("to")
        answer(message["id"], **ODD.get(to, {"result": result}))
    elif "id" in message and method:
        answer(message["id"], error={"code": -32601, "message": "method not found"})
