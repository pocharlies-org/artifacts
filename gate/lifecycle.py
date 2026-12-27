"""artifact-gate expiry rules: the one process that may write the bucket lifecycle.

It runs next to the gate, on 127.0.0.1 only, with its own S3 user. One operation,
`POST /ttl-rule` with `{"days": N}`: make sure the rule `ttl-Nd` exists. It only ever adds a
rule: every other element of the configuration is written back exactly as read.
"""

import base64
import hashlib
import json
import logging
import os
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, HTTPServer

from s3client import MinioClient

LOG = logging.getLogger("artifact-lifecycle")
DAYS_MAX = 3650
_END = b"</LifecycleConfiguration>"


def valid_days(days):
    return type(days) is int and 1 <= days <= DAYS_MAX      # not bool, not 1.5, not "30"


def _rules(xml):
    """[ID or None] of every rule; ValueError on anything that is not a configuration."""
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        raise ValueError("malformed lifecycle XML") from None
    if root.tag.rsplit("}", 1)[-1] != "LifecycleConfiguration":
        raise ValueError("not a lifecycle configuration")
    return [next((c.text for c in rule if c.tag.rsplit("}", 1)[-1] == "ID"), None)
            for rule in root if rule.tag.rsplit("}", 1)[-1] == "Rule"]


def _read(client):
    status, body, _ = client._call("GET", "", query="lifecycle")
    if status == 404 and b"NoSuchLifecycleConfiguration" in body:
        return b"<LifecycleConfiguration></LifecycleConfiguration>"
    if status != 200:
        raise ValueError(f"reading the lifecycle: HTTP {status}")
    return body


def ensure_ttl_rule(client, days):
    """Add `ttl-<days>d` unless it is there; re-read and fail if any rule is missing."""
    if not valid_days(days):
        raise ValueError(f"days must be a whole number from 1 to {DAYS_MAX}")
    rule_id = f"ttl-{days}d"
    xml = _read(client)
    before = _rules(xml)
    if rule_id in before:
        return
    end = xml.rfind(_END)
    if end < 0:
        raise ValueError("the lifecycle configuration has no closing tag to add before")
    rule = (f"<Rule><ID>{rule_id}</ID><Filter><Tag><Key>ttl</Key><Value>{days}</Value></Tag></Filter>"
            f"<Status>Enabled</Status><Expiration><Days>{days}</Days></Expiration></Rule>").encode()
    new = xml[:end] + rule + xml[end:]
    md5 = base64.b64encode(hashlib.md5(new).digest()).decode()
    status, _, _ = client._call("PUT", "", new, "application/xml", "lifecycle", {"content-md5": md5})
    if status != 200:
        raise ValueError(f"writing the lifecycle: HTTP {status}")
    after = _rules(_read(client))
    missing = [i for i in before + [rule_id] if i not in after]
    if missing or len(after) <= len(before):
        raise ValueError(f"rules missing after the write: {missing}")


class Handler(BaseHTTPRequestHandler):
    timeout = 30

    def log_message(self, fmt, *args):
        LOG.info(fmt, *args)

    def _reply(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):  # noqa: N802
        if self.path != "/ttl-rule":
            return self._reply(404, {"error": "not found"})
        try:
            length = int(self.headers.get("Content-Length") or "")
            days = json.loads(self.rfile.read(length))["days"] if 0 < length <= 100 else None
        except (ValueError, KeyError, TypeError):
            days = None
        if not valid_days(days):
            return self._reply(400, {"error": f"days must be a whole number from 1 to {DAYS_MAX}"})
        try:
            ensure_ttl_rule(self.server.s3, days)
        except (ValueError, ConnectionError) as e:
            LOG.error("ttl-%sd not ensured: %s", days, e)
            return self._reply(502, {"error": "the rule could not be ensured"})
        return self._reply(200, {"rule": f"ttl-{days}d"})


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    env = os.environ
    # one request at a time: two writes of the configuration cannot drop each other's rule
    server = HTTPServer(("127.0.0.1", int(env.get("LIFECYCLE_PORT", "8082"))), Handler)
    server.s3 = MinioClient(env["MINIO_ENDPOINT"], env["LIFECYCLE_ACCESS_KEY"],
                            env["LIFECYCLE_SECRET_KEY"], env.get("GATE_BUCKET", "artifacts"),
                            region=env.get("GATE_S3_REGION") or "us-east-1")
    LOG.info("listening on 127.0.0.1:%d", server.server_address[1])
    server.serve_forever()


if __name__ == "__main__":
    main()
