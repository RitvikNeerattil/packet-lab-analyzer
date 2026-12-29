"""Answers like an OpenAI-compatible API and prints what it was sent."""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    def reply(self, content: dict[str, object]) -> None:
        data = json.dumps(content).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        self.reply({})

    def do_POST(self) -> None:
        sent = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["messages"]
        print("REQUEST " + json.dumps(sent), flush=True)
        findings = json.loads(sent[1]["content"])["findings"]
        answer = {
            "summary": "The stand-in model looked at HOST_1.",
            "findings": [
                {
                    "id": finding["id"],
                    "plain_english": "Something concerns HOST_1.",
                    "troubleshooting_steps": ["Check HOST_1."],
                }
                for finding in findings
            ],
        }
        message = {"content": json.dumps(answer)}
        self.reply({"choices": [{"message": message, "finish_reason": "stop"}]})

    def log_message(self, format: str, *args: object) -> None:
        pass


ThreadingHTTPServer(("", 9000), Handler).serve_forever()
