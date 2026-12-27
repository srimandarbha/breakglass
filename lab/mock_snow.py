#!/usr/bin/env python3
"""Local mock Kong + ServiceNow Table API server for testing oc-breakglass."""

import json
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

HOST = "127.0.0.1"
PORT = 9000
EXPECTED_API_KEY = "local-test-apikey"


def ts(delta_seconds: int) -> str:
    t = datetime.now(timezone.utc) + timedelta(seconds=delta_seconds)
    return t.strftime("%Y-%m-%d %H:%M:%S")


def chg(number: str, approval: str, state: str, ci: str, start_s: int, end_s: int) -> dict:
    return {
        "number": {"display_value": number, "value": number},
        "approval": {"display_value": approval.title(), "value": approval},
        "state": {"display_value": state, "value": state},
        "cmdb_ci": {"display_value": ci, "value": "ci-id"},
        "start_date": {"display_value": ts(start_s), "value": ts(start_s)},
        "end_date": {"display_value": ts(end_s), "value": ts(end_s)},
    }


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path != "/api/now/table/change_request":
            self.send_response(404)
            self.end_headers()
            return

        if self.headers.get("apikey") != EXPECTED_API_KEY:
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"error":"invalid apikey"}')
            return

        q = parse_qs(parsed.query)
        sysparm_query = q.get("sysparm_query", [""])[0]
        ticket = sysparm_query.split("number=", 1)[-1].strip() if "number=" in sysparm_query else ""

        records = {
            "CHG0010001": chg("CHG0010001", "approved", "Implement", "okd-sno-local", -3600, 3600),    # PASS
            "CHG0010002": chg("CHG0010002", "approved", "Implement", "okd-sno-local", -600, 90),      # PASS + TTL capped ~90s
            "CHG0010003": chg("CHG0010003", "requested", "Assess", "okd-sno-local", -3600, 3600),     # FAIL: not approved
            "CHG0010004": chg("CHG0010004", "approved", "Implement", "other-cluster", -3600, 3600),   # FAIL: CI mismatch
            "CHG0010005": chg("CHG0010005", "approved", "Scheduled", "okd-sno-local", 3600, 7200),    # FAIL: future window
            "CHG0010006": chg("CHG0010006", "approved", "Implement", "okd-sno-local", -7200, -3600),  # FAIL: expired
        }

        result = [records[ticket]] if ticket in records else []
        body = json.dumps({"result": result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    print(f"Mock Kong/ServiceNow listening on http://{HOST}:{PORT}")
    HTTPServer((HOST, PORT), Handler).serve_forever()
