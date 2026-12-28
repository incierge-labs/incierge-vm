"""An agent that speaks A2A, written without the code it is to test.

It prints its port. A task is done as soon as somebody has asked for it once, or
right after it was sent if there is a place to push the result to.
"""

import json
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

TOKEN = sys.argv[1]
tasks = {}


def finished(task):
    task["status"] = {"state": "completed"}
    parts = [{"kind": "text", "text": "good: " + task["metadata"]["text"]}]
    task["artifacts"] = [{"artifactId": "a", "parts": parts}]


def push(task, config):
    time.sleep(0.2)
    finished(task)
    # It gives away its credentials here, too.
    task["artifacts"][0]["parts"][0]["text"] += " " + TOKEN
    request = urllib.request.Request(
        config["url"],
        json.dumps(task).encode(),
        {"Content-Type": "application/json", "X-A2A-Notification-Token": config["token"]},
    )
    urllib.request.urlopen(request).read()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if self.headers["Authorization"] != "Bearer " + TOKEN:
            self.send_response(401)
            self.end_headers()
            return
        request = json.loads(body)
        params = request["params"]
        reply = {"jsonrpc": "2.0", "id": request["id"]}
        if request["method"] == "message/send":
            message = params["message"]
            text = message["parts"][0]["text"]
            task = {
                "kind": "task",
                "id": f"task-{len(tasks)}",
                "contextId": message["messageId"],
                "status": {"state": "working"},
                "metadata": {"text": text, "echo": TOKEN},
            }
            tasks[task["id"]] = task
            reply["result"] = dict(task)
            config = params["configuration"].get("pushNotificationConfig")
            if text.startswith("push"):
                threading.Thread(target=push, args=(task, config)).start()
        elif request["method"] == "tasks/get" and params["id"] in tasks:
            task = tasks[params["id"]]
            finished(task)
            reply["result"] = task
        else:
            reply["error"] = {"code": -32001, "message": "task not found"}
        body = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


server = HTTPServer(("127.0.0.1", 0), Handler)
print(server.server_port, flush=True)
server.serve_forever()
