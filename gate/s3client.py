"""SigV4 signing and the small path-style S3 client of artifact-gate (stdlib only).

Kept apart from gate.py so that code without the gate's secrets (tests/ovh/probe.py) can import it.
"""

import hashlib
import hmac
import http.client
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone


def _q(value, encode_slash):
    return urllib.parse.quote(str(value), safe="-._~/" if not encode_slash else "-._~")


def sigv4_headers(method, host, path, query_pairs, extra_headers, payload, access_key, secret_key,
                  region="us-east-1", service="s3", amzdate=None):
    """Return the headers to sign a request SigV4-style (host, x-amz-date, x-amz-content-sha256,
    Authorization). `path` is the raw (unquoted) path; `query_pairs` a list of (k, v)."""
    if amzdate is None:
        amzdate = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    datestamp = amzdate[:8]
    payload_hash = hashlib.sha256(payload or b"").hexdigest()

    canon_path = "/".join(_q(seg, True) for seg in path.split("/")) or "/"
    if canon_path != "/" and not canon_path.startswith("/"):
        canon_path = "/" + canon_path
    enc = sorted((_q(k, True), _q(v, True)) for k, v in query_pairs)
    canon_query = "&".join(f"{k}={v}" for k, v in enc)

    headers = {"host": host, "x-amz-content-sha256": payload_hash, "x-amz-date": amzdate}
    headers.update({k.lower(): v for k, v in (extra_headers or {}).items()})
    signed = sorted(headers)
    canon_headers = "".join(f"{h}:{' '.join(headers[h].split())}\n" for h in signed)

    canon_request = "\n".join([method.upper(), canon_path, canon_query, canon_headers,
                               ";".join(signed), payload_hash])
    scope = f"{datestamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join(["AWS4-HMAC-SHA256", amzdate, scope,
                                hashlib.sha256(canon_request.encode()).hexdigest()])

    def h(key, msg):
        return hmac.new(key, msg.encode(), hashlib.sha256).digest()
    k = h(h(h(h(("AWS4" + secret_key).encode(), datestamp), region), service), "aws4_request")
    signature = hmac.new(k, string_to_sign.encode(), hashlib.sha256).hexdigest()
    headers["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, "
        f"SignedHeaders={';'.join(signed)}, Signature={signature}")
    return headers


def _lower_headers(headers):
    """Response headers as {lower-case name: value} (a repeated header keeps its last value)."""
    return {k.lower(): v for k, v in (headers.items() if headers else ())}


class MinioClient:
    """Tiny path-style S3 client: get/head/put/copy/delete/list, signed with the given user's keys."""

    def __init__(self, endpoint, access_key, secret_key, bucket, region="us-east-1"):
        self.endpoint = endpoint.rstrip("/")
        self.host = urllib.parse.urlsplit(endpoint).netloc
        self.ak, self.sk, self.bucket = access_key, secret_key, bucket
        self.region = region

    def _url(self, key, query=""):
        path = f"/{self.bucket}/{key}" if key else f"/{self.bucket}"
        # join with "/": the first segment is empty (path starts with "/"), which yields the
        # leading slash. Must match canon_path in sigv4_headers.
        u = self.endpoint + "/".join(_q(seg, True) for seg in path.split("/"))
        return u + (("?" + query) if query else "")

    def _request(self, method, key, body=None, ctype=None, query="", headers=None):
        path = f"/{self.bucket}/{key}" if key else f"/{self.bucket}"
        # keep_blank_values: a bare subresource (`?tagging`) must be signed as `tagging=`;
        # dropping it made every GetObjectTagging a 403 (SignatureDoesNotMatch) on real MinIO,
        # so the plugin authz never reported the ttl/expiry.
        qp = urllib.parse.parse_qsl(query, keep_blank_values=True)
        extra = {k.lower(): v for k, v in (headers or {}).items()}
        if ctype:
            extra["content-type"] = ctype
        signed = sigv4_headers(method, self.host, path, qp, extra or None,
                               body or b"", self.ak, self.sk, region=self.region)
        return urllib.request.Request(self._url(key, query), data=body, method=method, headers=signed)

    def open_object(self, key):
        """Streaming GET. The caller closes the response and handles upstream errors."""
        return urllib.request.urlopen(self._request("GET", key), timeout=10)

    def _call(self, method, key, body=None, ctype=None, query="", headers=None):
        """(status, body, response headers) of one signed request. `headers` are sent AND
        signed (If-Match, x-amz-tagging): the store refuses a signed request whose signed
        headers were changed. Response header names come back lower-case."""
        req = self._request(method, key, body, ctype, query, headers)
        try:
            try:
                with urllib.request.urlopen(req, timeout=10) as r:
                    return r.status, r.read(), _lower_headers(r.headers)
            except urllib.error.HTTPError as e:
                return e.code, e.read(), _lower_headers(e.headers)   # reading the body can fail too
        except OSError as e:
            raise ConnectionError(f"minio {method} {key}: {e}") from e
        except http.client.HTTPException as e:
            # A reply cut short or malformed (IncompleteRead, BadStatusLine, ...) is not an
            # OSError but is the same failure: the store could not be read. Only the class
            # name is kept: the exception's text can carry bytes of the store's reply.
            raise ConnectionError(f"minio {method} {key}: {type(e).__name__}") from e

    def get(self, key):
        status, body, _ = self._call("GET", key)
        return status, body

    def get_with_etag(self, key):
        """(status, body, ETag as sent by the store or None): the read half of a conditional
        write (put(..., if_match=etag))."""
        status, body, headers = self._call("GET", key)
        return status, body, headers.get("etag")

    def head(self, key):
        status, _, _ = self._call("HEAD", key)
        return status

    def head_full(self, key):
        """HEAD keeping the response headers (Last-Modified feeds the plugin authz expiry)."""
        path = f"/{self.bucket}/{key}"
        headers = sigv4_headers("HEAD", self.host, path, [], None, b"", self.ak, self.sk,
                                region=self.region)
        req = urllib.request.Request(self._url(key), method="HEAD", headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, dict(r.headers)
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers or {})
        except OSError as e:
            raise ConnectionError(f"minio HEAD {key}: {e}") from e

    def get_tags_checked(self, key):
        """GetObjectTagging as ({tag: value}, None), or (None, error) when the tag set could not
        be read: a write that must keep the tags fails closed on a read it cannot trust."""
        try:
            status, body, _ = self._call("GET", key, query="tagging")
        except ConnectionError as e:
            return None, str(e)
        if status != 200:
            return None, f"HTTP {status}"
        try:
            root = ET.fromstring(body)
        except ET.ParseError:
            return None, "malformed tagging XML"
        out = {}
        for tag in root.iter():
            if tag.tag.rsplit("}", 1)[-1] == "Tag":
                fields = {c.tag.rsplit("}", 1)[-1]: (c.text or "") for c in tag}
                if fields.get("Key"):
                    out[fields["Key"]] = fields.get("Value", "")
        return out, None

    def get_tags(self, key):
        """GetObjectTagging as {tag: value}. Best-effort: {} on any failure — expiry reporting
        must never change the allow/deny decision."""
        tags, err = self.get_tags_checked(key)
        return tags if err is None else {}

    def put(self, key, data, ctype="application/octet-stream", if_match=None, tagging=None,
            if_none_match=None):
        """PUT one object, returns the status. if_match: the ETag the caller read; the store
        then writes only if the object is still that version and answers 412 otherwise.
        tagging: the object's tag set in x-amz-tagging form (`ttl=7`); a PUT replaces the tag
        set, so an overwrite without it leaves the object untagged.
        if_none_match="*": write only if the key holds no object (412 otherwise)."""
        headers = {}
        if if_match:
            headers["if-match"] = if_match
        if if_none_match:
            headers["if-none-match"] = if_none_match
        if tagging:
            headers["x-amz-tagging"] = tagging
        status, _, _ = self._call("PUT", key, data, ctype, headers=headers)
        return status

    def head_meta(self, key):
        """(status, response headers with lower-case names) of a HEAD."""
        status, _, headers = self._call("HEAD", key)
        return status, headers

    def list(self, prefix):
        """Every object under `prefix` as [(key, LastModified as sent)], all pages. Raises
        ConnectionError when the listing cannot be read whole."""
        out, token = [], None
        while True:
            params = {"list-type": "2", "prefix": prefix}
            if token:
                params["continuation-token"] = token
            query = urllib.parse.urlencode(params, quote_via=urllib.parse.quote, safe="")
            status, body, _ = self._call("GET", "", query=query)
            if status != 200:
                raise ConnectionError(f"minio LIST {prefix}: HTTP {status}")
            try:
                root = ET.fromstring(body)
            except ET.ParseError:
                raise ConnectionError(f"minio LIST {prefix}: malformed XML") from None
            fields = {}
            for el in root:
                name = el.tag.rsplit("}", 1)[-1]
                if name == "Contents":
                    item = {c.tag.rsplit("}", 1)[-1]: c.text or "" for c in el}
                    out.append((item["Key"], item.get("LastModified", "")))
                else:
                    fields[name] = el.text
            if fields.get("IsTruncated") != "true":
                return out
            token = fields.get("NextContinuationToken")
            if not token:
                raise ConnectionError(f"minio LIST {prefix}: truncated without a token")

    def copy(self, source, dest, meta, tagging=None):
        """Server-side copy of `source` to `dest` (they may be the same key), returns the status.
        meta: the source's head_meta headers, written again because the metadata is replaced.
        tagging replaces the tag set; without it the store keeps the source's tags. A 200 whose
        body is not a CopyObjectResult is an error inside a 200 and comes back as 500."""
        headers = {"x-amz-copy-source": urllib.parse.quote(f"/{self.bucket}/{source}", safe="/-._~"),
                   "x-amz-metadata-directive": "REPLACE"}
        for name in ("content-disposition", "content-encoding", "cache-control"):
            if meta.get(name):
                headers[name] = meta[name]
        if tagging:
            headers["x-amz-tagging-directive"] = "REPLACE"
            headers["x-amz-tagging"] = tagging
        status, body, _ = self._call("PUT", dest, b"", meta.get("content-type") or
                                     "application/octet-stream", headers=headers)
        if status == 200:
            try:
                ok = ET.fromstring(body).tag.rsplit("}", 1)[-1] == "CopyObjectResult"
            except ET.ParseError:
                ok = False
            return 200 if ok else 500
        return status

    def delete(self, key):
        return self._call("DELETE", key)[0]

    def delete_tagging(self, key):
        return self._call("DELETE", key, query="tagging")[0]
