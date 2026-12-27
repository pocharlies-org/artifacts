#!/usr/bin/env python3
"""Probe of what the share panel assumes about the real S3 store (OVH). Run by hand:

    python3 -I tests/ovh/probe.py

Environment:
    PROBE_GATE_ACCESS_KEY / PROBE_GATE_SECRET_KEY            the gate's S3 user
    PROBE_LIFECYCLE_ACCESS_KEY / PROBE_LIFECYCLE_SECRET_KEY  the lifecycle-only S3 user
    PROBE_OTHER_BUCKET    an existing bucket neither user may touch
    PROBE_ENDPOINT, PROBE_REGION, PROBE_BUCKET               default: OVH sbg, artifacts

Objects go under u/_probe-<random>/ and every version of them is deleted at the end. The one thing it leaves is the
lifecycle rule `ttl-45d` (it only matches objects tagged ttl=45): the probe never removes a
rule. Prints PASS, FAIL or NOTE per capability and exits 1 on any FAIL.
"""

import base64
import hashlib
import os
import secrets
import sys
import time
import urllib.parse
import xml.etree.ElementTree as ET
from email.utils import parsedate_to_datetime

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "gate"))
from s3client import MinioClient  # noqa: E402

RULE_ID = "ttl-45d"
RULE = (f"<Rule><ID>{RULE_ID}</ID><Filter><Tag><Key>ttl</Key><Value>45</Value></Tag></Filter>"
        "<Status>Enabled</Status><Expiration><Days>45</Days></Expiration></Rule>")
failed = []


def note(name, detail):
    print(f"NOTE {name}: {detail}")


def check(name, ok, detail):
    print(f"{'PASS' if ok else 'FAIL'} {name}: {detail}")
    if not ok:
        failed.append(name)


def expect(name, got, *want):
    check(name, got in want, f"HTTP {got}, expected {' or '.join(map(str, want))}")


def rule_ids(xml):
    return [e.text for e in ET.fromstring(xml).iter() if e.tag.rsplit("}", 1)[-1] == "ID"]


def put_lifecycle(client, xml):
    md5 = base64.b64encode(hashlib.md5(xml).digest()).decode()
    return client._call("PUT", "", xml, "application/xml", "lifecycle", {"content-md5": md5})


def record_versions(client, versions):
    """Keep (key, version id) of every object write and delete: on a versioned bucket a plain
    DELETE only adds a delete marker, so the cleanup removes each version by its id."""
    call = client._call

    def recording(method, key, *args, **kwargs):
        status, body, headers = call(method, key, *args, **kwargs)
        if method in ("PUT", "DELETE") and not kwargs.get("query") and headers.get("x-amz-version-id"):
            versions.append((key, headers["x-amz-version-id"]))
        return status, body, headers

    client._call = recording


def object_checks(gate, prefix, created):
    def put(name, data=b"a", **headers):
        key = prefix + name
        created.add(key)
        return gate._call("PUT", key, data, "text/plain",
                          headers={k.replace("_", "-"): v for k, v in headers.items()})

    def head(name):
        return gate._call("HEAD", prefix + name)[2]

    status, _, headers = put("cas")
    etag = headers.get("etag", "")
    expect("put", status, 200)
    note("etag format", repr(etag))
    note("versioning (x-amz-version-id on PUT)", repr(headers.get("x-amz-version-id")))

    for label, sent in (("quoted", etag), ("unquoted", None)):
        if sent is None:
            sent = head("cas").get("etag", "").strip('"')
        expect(f"If-Match {label}, current ETag", put("cas", label.encode(), if_match=sent)[0], 200)
        expect(f"If-Match {label}, same ETag again",
               put("cas", b"stale " + label.encode(), if_match=sent)[0], 412)
    expect("If-None-Match * on a new key", put("new", if_none_match="*")[0], 200)
    expect("If-None-Match * on an existing key", put("new", if_none_match="*")[0], 412)

    expect("put with tags", put("copy", x_amz_tagging="ttl=45")[0], 200)
    tags = gate.get_tags_checked(prefix + "copy")
    check("tags set by PUT", tags[0] == {"ttl": "45"}, str(tags))

    source = f"/{gate.bucket}/" + urllib.parse.quote(prefix + "copy")

    def copy(tagging, **more):
        return put("copy", b"", x_amz_copy_source=source, x_amz_metadata_directive="REPLACE",
                   x_amz_tagging_directive="REPLACE", x_amz_tagging=tagging, **more)[0]

    for label, tagging, want in (("changes ttl", "ttl=30", {"ttl": "30"}), ("removes ttl", "", {})):
        before = head("copy").get("last-modified")
        time.sleep(1.1)   # Last-Modified has a resolution of one second
        expect(f"copy onto itself ({label})", copy(tagging), 200)
        after = head("copy")
        check(f"copy renews Last-Modified ({label})",
              bool(before and after.get("last-modified"))
              and parsedate_to_datetime(after["last-modified"]) > parsedate_to_datetime(before),
              f"{before} -> {after.get('last-modified')}")
        check(f"copy keeps Content-Type ({label})", after.get("content-type") == "text/plain",
              repr(after.get("content-type")))
        tags = gate.get_tags_checked(prefix + "copy")
        check(f"copy {label}", tags[0] == want, str(tags))
    # an empty x-amz-tagging may be ignored: the two other ways to drop the tag
    copy("ttl=30")
    put("copy", b"", x_amz_copy_source=source, x_amz_metadata_directive="REPLACE",
        x_amz_tagging_directive="REPLACE")
    tags = gate.get_tags_checked(prefix + "copy")
    check("copy with REPLACE and no x-amz-tagging removes ttl", tags[0] == {}, str(tags))
    copy("ttl=30")
    status = gate._call("DELETE", prefix + "copy", query="tagging")[0]
    tags = gate.get_tags_checked(prefix + "copy")
    check("DELETE ?tagging removes ttl", status in (200, 204) and tags[0] == {},
          f"HTTP {status}, then {tags}")
    expect("conditional copy, wrong source ETag",
           copy("ttl=30", x_amz_copy_source_if_match='"00000000000000000000000000000000"'), 412)
    expect("conditional copy, current source ETag",
           copy("ttl=30", x_amz_copy_source_if_match=head("copy").get("etag", "")), 200)

    query = urllib.parse.urlencode({"list-type": "2", "prefix": prefix},
                                   quote_via=urllib.parse.quote, safe="")
    status, body, _ = gate._call("GET", "", query=query)
    check("list by prefix", status == 200 and (prefix + "copy").encode() in body, f"HTTP {status}")

    expect("delete", gate._call("DELETE", prefix + "new")[0], 200, 204)
    expect("get after delete", gate.get(prefix + "new")[0], 404)
    expect("GET of a missing key under u/", gate.get(prefix + "missing")[0], 404)
    expect("HEAD of a missing key under u/", gate.head(prefix + "missing"), 404)


def rename_checks(gate, prefix, created):
    """What the panel's rename needs: a copy to another key, and reserving a name once used."""
    source, dest = prefix + "move-src", prefix + "move-dst"
    created.update((source, dest, prefix + "move-plain"))
    expect("put the source of a copy", gate.put(source, b"moved", "text/plain", tagging="ttl=45"), 200)
    status, meta = gate.head_meta(source)
    expect("copy to another key, with a tag", gate.copy(source, dest, meta, "ttl=30"), 200)
    status, copied = gate.head_meta(dest)
    check("the copy keeps length and Content-Type",
          status == 200 and copied.get("content-length") == "5" and copied.get("content-type") == "text/plain",
          f"HTTP {status} {copied.get('content-length')} {copied.get('content-type')}")
    tags = gate.get_tags_checked(dest)
    check("the copy has the new tag", tags[0] == {"ttl": "30"}, str(tags))
    plain = prefix + "move-plain"
    expect("copy to another key, without tagging", gate.copy(source, plain, meta), 200)
    note("tags of a copy sent without tagging", str(gate.get_tags_checked(plain)))
    status = gate.delete_tagging(plain)
    tags = gate.get_tags_checked(plain)
    check("delete_tagging on the copy", status in (200, 204) and tags[0] == {}, f"HTTP {status}, then {tags}")
    listed = [key for key, _ in gate.list(prefix + "move-")]
    check("list() returns the three", listed == sorted((source, dest, plain)), str(listed))
    expect("delete the current version", gate.delete(dest), 200, 204)
    expect("If-None-Match * over a delete marker", gate.put(dest, b"again", if_none_match="*"), 200)


def lifecycle_checks(gate, lifecycle):
    status, xml, _ = lifecycle._call("GET", "", query="lifecycle")
    if status == 404 and b"NoSuchLifecycleConfiguration" in xml:
        xml = b"<LifecycleConfiguration></LifecycleConfiguration>"
    else:
        expect("lifecycle user reads the rules", status, 200)
        if status != 200:
            return
    before = rule_ids(xml)
    note("lifecycle rules before", f"{len(before)}: {before}")
    if RULE_ID not in before:
        new = xml.replace(b"</LifecycleConfiguration>",
                          RULE.encode() + b"</LifecycleConfiguration>")
        status, body, _ = put_lifecycle(lifecycle, new)
        check("lifecycle user adds a rule", status == 200, f"HTTP {status} {body[:300]!r}")
        status, xml, _ = lifecycle._call("GET", "", query="lifecycle")
        expect("lifecycle user reads the rules back", status, 200)
        if status != 200:
            return
    after = rule_ids(xml)
    check("every earlier rule is still there", set(before) <= set(after), f"{after}")
    check(f"rule {RULE_ID} present", RULE_ID in after, f"{len(after)} rules")
    note("lifecycle rule limit", "not measured (it would leave rules behind); S3 documents 1000")

    expect("gate user may not read lifecycle", gate._call("GET", "", query="lifecycle")[0], 403)
    # the unchanged configuration: were it accepted, no rule would be lost
    expect("gate user may not write lifecycle", put_lifecycle(gate, xml)[0], 403)


def cleanup(gate, created, versions):
    versioned = {key for key, _ in versions}
    for key in sorted(created - versioned):
        status = gate._call("DELETE", key)[0]
        if status not in (200, 204):
            check(f"cleanup of {key}", False, f"HTTP {status}: delete it by hand")
    left = []
    for key, version in versions:
        query = urllib.parse.urlencode({"versionId": version}, quote_via=urllib.parse.quote, safe="")
        status = gate._call("DELETE", key, query=query)[0]
        if status not in (200, 204):
            left.append((key, version, status))
    check("cleanup of every version", not left,
          f"{len(versions) - len(left)} of {len(versions)} deleted" + (f", left {left}" if left else ""))


def main():
    endpoint = os.environ.get("PROBE_ENDPOINT", "https://s3.sbg.io.cloud.ovh.net")
    region = os.environ.get("PROBE_REGION", "sbg")
    bucket = os.environ.get("PROBE_BUCKET", "artifacts")
    env = os.environ

    def client(user, name=bucket):
        return MinioClient(endpoint, env[f"PROBE_{user}_ACCESS_KEY"],
                           env[f"PROBE_{user}_SECRET_KEY"], name, region=region)

    gate, lifecycle = client("GATE"), client("LIFECYCLE")
    other = client("GATE", env["PROBE_OTHER_BUCKET"])
    run = "_probe-" + secrets.token_hex(6)
    prefix = f"u/{run}/"
    created, versions = set(), []
    record_versions(gate, versions)
    try:
        object_checks(gate, prefix, created)
        rename_checks(gate, prefix, created)
        lifecycle_checks(gate, lifecycle)
        status, body, _ = gate._call("GET", "", query="versioning")
        note("GET ?versioning (gate user)", f"HTTP {status} {body[:300]!r}")
        status, body, _ = lifecycle._call("GET", "", query="versioning")
        note("GET ?versioning (lifecycle user)", f"HTTP {status} {body[:300]!r}")

        expect("gate user may not list another bucket",
               other._call("GET", "", query="list-type=2")[0], 403)
        status = other.put(prefix + "x", b"x")
        expect("gate user may not write another bucket", status, 403)
        if status == 200:
            other._call("DELETE", prefix + "x")
        for key in (f"lan/{run}", prefix + "by-lifecycle"):
            user, label = ((gate, "gate user may not write under lan/") if key.startswith("lan/")
                           else (lifecycle, "lifecycle user may not write objects"))
            status = user.put(key, b"x")
            expect(label, status, 403)
            if status == 200:
                created.add(key)
        expect("lifecycle user may not read objects", lifecycle.get(prefix + "cas")[0], 403)
    finally:
        cleanup(gate, created, list(versions))
    print(f"{len(failed)} FAIL" + (f": {failed}" if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
