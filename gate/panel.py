"""The share panel of artifact-gate: who opens an artifact, how long it lasts, its address.

Panel does the storage work, the functions below it render the server-side pages (no
JavaScript). Nothing here imports the gate: the S3 client and the gate's ACL rules are passed in.
"""

import html
import json
import re
import urllib.parse
from datetime import datetime, timedelta, timezone

NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,79}")
RESERVED = ("admin", "dex", "artifacts", "oauth2-artifacts")
DAYS_MAX = 3650
ACL = ".acl.json"
# CONTRACT: artifacts.legacy-index.v1
LEGACY_INDEX = "lan/index.json"


class PanelError(Exception):
    """A change that did not (wholly) happen. kind:
    not_found, taken, moving, unreadable, conflict (another write won, 412), store (nothing
    changed), unknown (it may or may not have been saved), partial (duration half applied;
    `shortening` says which date rules now), rename_partial."""

    def __init__(self, kind, detail="", shortening=False):
        super().__init__(f"{kind}: {detail}" if detail else kind)
        self.kind, self.shortening = kind, shortening


class Panel:
    def __init__(self, s3, ensure_rule, lock, address, parse_expires, malformed, forget, clock, short_path):
        """ensure_rule(days) adds the expiry rule; lock(acl_key) is the gate's ACL write lock;
        address, parse_expires, malformed and short_path are the gate's rules for an email, an
        `expires`, an unusable ACL and the short address of a key; forget(acl_key) drops the gate's cached copy."""
        self.s3, self.ensure_rule, self.lock, self.address = s3, ensure_rule, lock, address
        self.parse_expires, self.malformed, self.forget, self.clock = parse_expires, malformed, forget, clock
        self.short_path = short_path

    # -- reading -----------------------------------------------------------------------
    def _read(self, name):
        """(acl, etag, state) of one artifact's ACL; state: ok, missing or unreadable.
        PanelError("store") when the store does not answer."""
        try:
            status, body, etag = self.s3.get_with_etag(f"u/{name}/{ACL}")
        except ConnectionError as e:
            raise PanelError("store", str(e)) from None
        if status == 404:
            return None, None, "missing"
        if status != 200:
            raise PanelError("store", f"HTTP {status}")
        try:
            acl = json.loads(body)
        except (ValueError, RecursionError):
            return None, etag, "unreadable"
        if not isinstance(acl, dict) or self.malformed(acl):
            return None, etag, "unreadable"
        return acl, etag, "ok"

    def _list(self, prefix):
        try:
            return self.s3.list(prefix)
        except ConnectionError as e:
            raise PanelError("store", str(e)) from None

    def list(self):
        """Every artifact, last changed first. One with only its .acl.json does not exist,
        unless a rename is moving into it."""
        names = {}
        for key, modified in self._list("u/"):
            parts = key.split("/", 2)
            if len(parts) < 3 or not parts[1] or not parts[2]:
                continue
            item = names.setdefault(parts[1], {"name": parts[1], "files": 0, "changed": "", "acl": False, "keys": []})
            if parts[2] == ACL:
                item["changed"], item["acl"] = modified, True
            else:
                item["files"] += 1
                if not key.endswith("/" + ACL):
                    item["keys"].append(key)
        out = []
        for name, item in names.items():
            acl, _, state = self._read(name) if item["acl"] else (None, None, "missing")
            moving = (acl or {}).get("renaming_from")
            if not item["files"] and not moving:
                continue
            index = f"u/{name}/index.html"
            entry = index if index in item["keys"] else min(item["keys"], default=None)
            out.append({"name": name, "changed": item["changed"],
                        "path": self.short_path(entry) if entry else None,
                        "state": "ok" if state == "ok" else "unreadable",
                        "moving": moving, **self.describe(acl)})
        return sorted(out, key=lambda a: a["changed"], reverse=True)

    def get(self, name):
        """One artifact as list() has it, plus `moving_to` for the source of an unfinished
        rename; None when it does not exist."""
        items = self.list()
        item = next((a for a in items if a["name"] == name), None)
        target = next((a["name"] for a in items if a["moving"] == name), None)
        if target:
            item = item or {"name": name, "state": "ok", "moving": None, **self.describe(None)}
            item["moving_to"] = target
        return item

    def describe(self, acl):
        """Access and expiry as the pages show them."""
        acl = acl or {}
        users = list(dict.fromkeys(u.removeprefix("google:") for u in acl.get("users") or []
                                   if isinstance(u, str)))
        mode = "public" if acl.get("public") is True else "people" if users or acl.get("groups") else "private"
        exp = self.parse_expires(acl.get("expires"))
        left = None
        if exp is not None:
            day = lambda ts: datetime.fromtimestamp(ts, timezone.utc).date()
            left = (day(exp) - day(self.clock())).days
        return {"mode": mode, "users": users, "expires": exp, "days_left": left,
                "expired": exp is not None and self.clock() > exp}

    def legacy(self):
        """The older artifacts of lan/index.json that have not expired, newest first; None when
        the list cannot be loaded."""
        try:
            status, body = self.s3.get(LEGACY_INDEX)
            if status == 404:
                return []
            if status != 200:
                return None
            data = json.loads(body)
        except (ConnectionError, ValueError, RecursionError):
            return None
        entries = data.get("artifacts") if isinstance(data, dict) else data
        if not isinstance(entries, list):
            return None
        out = []
        for e in entries:
            url = e.get("url") if isinstance(e, dict) else None
            if not isinstance(url, str) or not url.startswith(("https://", "http://")):
                continue
            end = self.parse_expires(e.get("expiresAt"))
            if end is not None and self.clock() > end:
                continue
            published = self.parse_expires(e.get("publishedAt"))
            out.append({"url": url, "title": str(e.get("title") or url), "published": published})
        return sorted(out, key=lambda e: e["published"] or 0, reverse=True)

    # -- writing -----------------------------------------------------------------------
    def _editable(self, name):
        """(acl, etag) of an artifact that may be changed."""
        acl, etag, state = self._read(name)
        if state == "missing":
            raise PanelError("not_found")
        if state != "ok" or not etag:
            raise PanelError("unreadable")
        if acl.get("renaming_from"):
            raise PanelError("moving")
        return acl, etag

    def _write_acl(self, name, acl, etag, tagging):
        """Conditional write of an ACL (If-Match, or If-None-Match: * when etag is None).
        tagging is the tag set it keeps: a PUT replaces it."""
        key = f"u/{name}/{ACL}"
        try:
            status = self.s3.put(key, json.dumps(acl, indent=2).encode(), "application/json",
                                 if_match=etag, tagging=tagging, if_none_match=None if etag else "*")
        except ConnectionError as e:
            raise PanelError("unknown", str(e)) from None
        finally:
            self.forget(key)
        if status == 412:
            raise PanelError("conflict")
        if status >= 500:
            raise PanelError("unknown", f"HTTP {status}")
        if status not in (200, 204):
            raise PanelError("store", f"HTTP {status}")

    def _tagging(self, key):
        """The tag set of `key` in x-amz-tagging form, or None without tags."""
        tags, err = self.s3.get_tags_checked(key)
        if err:
            raise PanelError("store", f"tags unreadable: {err}")
        return urllib.parse.urlencode(sorted(tags.items())) or None

    def set_access(self, name, mode, emails):
        """mode private, people or public; emails: addresses already validated, lower case."""
        with self.lock(f"u/{name}/{ACL}"):
            acl, etag = self._editable(name)
            # one address may be listed twice, bare and google:, and those are two identities
            stored = {}
            for u in acl.get("users") or []:
                if isinstance(u, str):
                    stored.setdefault(u.removeprefix("google:").lower(), []).append(u)
            if mode == "private":
                acl["users"], acl["groups"] = [], []
            else:
                # entries already there are kept as written; a new one is a Google identity
                acl["users"] = [u for e in emails for u in stored.get(e, ["google:" + e])]
            acl["public"] = mode == "public"
            self._write_acl(name, acl, etag, self._tagging(f"u/{name}/{ACL}"))

    def _untag(self, key):
        try:
            status = self.s3.delete_tagging(key)
        except ConnectionError as e:
            raise PanelError("store", str(e)) from None
        tags, err = self.s3.get_tags_checked(key)
        if status not in (200, 204) or err or tags:
            raise PanelError("store", f"the ttl tag of {key} is still there: {err or status}")

    def _copy(self, source, dest, tagging):
        """Copy one object and check the copy is there with the same length; returns the
        source's ETag as copied."""
        try:
            status, meta = self.s3.head_meta(source)
            if status != 200:
                raise PanelError("store", f"HEAD {source}: HTTP {status}")
            status = self.s3.copy(source, dest, meta, tagging)
            if status != 200:
                raise PanelError("store", f"copy {source}: HTTP {status}")
            status, copied = self.s3.head_meta(dest)
        except ConnectionError as e:
            raise PanelError("store", str(e)) from None
        if status != 200 or copied.get("content-length") != meta.get("content-length"):
            raise PanelError("store", f"the copy {dest} does not match its source")
        return meta.get("etag")

    def set_expiry(self, name, days):
        """days from 1 to DAYS_MAX counted from now, or None for no end date."""
        acl_key = f"u/{name}/{ACL}"
        with self.lock(acl_key):
            acl, etag = self._editable(name)
            keys = [k for k, _ in self._list(f"u/{name}/") if k != acl_key]
            if not keys:
                raise PanelError("not_found")
            if days is None:
                untagged = False
                try:
                    for key in keys + [acl_key]:
                        self._untag(key)
                        untagged = True
                    acl["expires"] = None
                    self._write_acl(name, acl, etag, None)
                except PanelError as e:
                    if untagged and e.kind == "store":
                        raise PanelError("partial", str(e)) from None
                    raise
                return
            self.ensure_rule(days)
            old = self.parse_expires(acl.get("expires"))
            new = datetime.fromtimestamp(self.clock(), timezone.utc) + timedelta(days=days)
            acl["expires"] = new.date().isoformat()
            shortening = old is None or self.parse_expires(acl["expires"]) < old
            tagging = f"ttl={days}"
            written = False
            try:
                # the date that closes the artifact first when it gets shorter, last when longer
                if shortening:
                    self._write_acl(name, acl, etag, tagging)
                    written = True
                for key in keys:
                    self._copy(key, key, tagging)
                    written = True
                if not shortening:
                    self._write_acl(name, acl, etag, tagging)
            except PanelError as e:
                if written:
                    raise PanelError("partial", str(e), shortening) from None
                raise

    def rename(self, name, new):
        """Move the artifact to `new`. Safe to repeat after a failure: the target's ACL
        carries renaming_from until the old address is gone."""
        if not NAME_RE.fullmatch(new) or new in RESERVED or new == name:
            raise ValueError("bad new name")
        first, second = sorted((f"u/{name}/{ACL}", f"u/{new}/{ACL}"))
        with self.lock(first), self.lock(second):
            self._rename(name, new)

    def _rename(self, name, new):
        src_prefix, dst_prefix = f"u/{name}/", f"u/{new}/"
        acl, _, state = self._read(name)
        dest_acl, dest_etag, dest_state = self._read(new)
        resume = dest_state == "ok" and dest_acl.get("renaming_from") == name
        if not resume and (dest_state != "missing" or self._list(dst_prefix)):
            raise PanelError("taken")
        keys = [k for k, _ in self._list(src_prefix) if k != src_prefix + ACL]
        if state == "missing" and resume:
            # the old ACL is deleted last: only the mark is left
            self._unmark(new, dest_acl, dest_etag)
            return
        if state == "missing" or (not keys and not resume):
            raise PanelError("not_found")
        if state != "ok":
            raise PanelError("unreadable")
        if acl.get("renaming_from"):
            raise PanelError("moving")

        described = self.describe(acl)
        tagging = None
        try:
            if described["expires"] is not None:
                days = min(DAYS_MAX, max(1, described["days_left"]))
                self.ensure_rule(days)
                tagging = f"ttl={days}"
            self._write_acl(new, {**acl, "renaming_from": name}, dest_etag if resume else None, tagging)
        except PanelError as e:
            # nothing moved yet; a resumed move stays half done
            if resume:
                raise PanelError("rename_partial", str(e)) from None
            raise PanelError("taken") if e.kind == "conflict" else e
        try:
            copied = {}
            for key in keys:
                dest = dst_prefix + key[len(src_prefix):]
                copied[key] = self._copy(key, dest, tagging)
                if not tagging:
                    self._untag(dest)       # a copy without tagging keeps the source's
            for key, _ in self._list(src_prefix):
                if key == src_prefix + ACL:
                    continue
                status, meta = self.s3.head_meta(key)
                if key not in copied or status != 200 or meta.get("etag") != copied[key]:
                    raise PanelError("store", f"{key} changed while it was being moved")
            for key in keys + [src_prefix + ACL]:
                status = self.s3.delete(key)
                if status not in (200, 204):
                    raise PanelError("store", f"delete {key}: HTTP {status}")
            self.forget(src_prefix + ACL)
            dest_acl, dest_etag, dest_state = self._read(new)
            if dest_state != "ok":
                raise PanelError("store", "the new access settings cannot be read")
            self._unmark(new, dest_acl, dest_etag)
        except (PanelError, ConnectionError) as e:
            self.forget(src_prefix + ACL)
            raise PanelError("rename_partial", str(e)) from None

    def _unmark(self, name, acl, etag):
        acl = {k: v for k, v in acl.items() if k != "renaming_from"}
        self._write_acl(name, acl, etag, self._tagging(f"u/{name}/{ACL}"))


# -- pages -------------------------------------------------------------------------------
CSS = (
    ":root{--bg:#fff;--surface:#fff;--text:#1f1f1f;--muted:#666;--border:#d9d9d9;--accent:#1a73e8;"
    "--accent-2:#1558b0;--ok:#146c2e;--ok-bg:#e7f4ea;--warn:#7a4b00;--warn-bg:#fff4dc;"
    "--danger:#b3261e;--danger-bg:#fdeceb}*{box-sizing:border-box}body{margin:2rem auto}"
    "a{color:var(--accent-2)}h1{overflow-wrap:anywhere;line-height:1.25;margin-bottom:.25rem}"
    ".bar{display:flex;flex-wrap:wrap;gap:0 1.25rem;margin:0 0 1rem}"
    ".bar a,.act{display:inline-flex;align-items:center;min-height:44px}.now{margin:0 0 1.5rem}"
    ".box{border:1px solid var(--border);border-radius:8px;background:var(--surface);"
    "padding:1rem 1.25rem 1.25rem;margin:0 0 1.25rem}.box h2{font-size:1.15rem;margin:0 0 .75rem}"
    "fieldset{border:0;margin:0;padding:0;min-width:0}"
    ".opt{display:flex;gap:.75rem;align-items:flex-start;padding:.6rem 0;cursor:pointer}"
    ".opt input{width:20px;height:20px;margin:.15rem 0 0;flex:none;accent-color:var(--accent)}"
    ".opt small,.hint{display:block;color:var(--muted);font-size:.9rem}.sub{margin:0 0 .5rem 2rem}"
    ".lbl{display:block;font-weight:600;margin:.25rem 0}"
    ".in{font:inherit;color:var(--text);background:var(--surface);border:1px solid var(--muted);"
    "border-radius:6px;padding:.5rem .65rem;min-height:44px;max-width:100%}"
    "textarea.in,.in.full{display:block;width:100%}.in.num{width:6.5rem}"
    ".in[aria-invalid=true]{border:2px solid var(--danger)}"
    ".err{color:var(--danger);font-size:.95rem;margin:.35rem 0;overflow-wrap:anywhere}"
    ".addr{overflow-wrap:anywhere}button{min-height:44px;margin-top:.75rem}"
    "button:hover{background:var(--accent-2)}a:focus-visible,button:focus-visible,input:focus-visible,"
    "textarea:focus-visible,summary:focus-visible{outline:3px solid var(--accent-2);outline-offset:2px}"
    ".msg{border-left:4px solid;border-radius:6px;padding:.75rem 1rem;margin:0 0 1.25rem;"
    "overflow-wrap:anywhere}.msg p{margin:0;color:var(--text)}.msg p+p{margin-top:.4rem}"
    ".ok{border-color:var(--ok);background:var(--ok-bg)}.warn{border-color:var(--warn);background:var(--warn-bg)}"
    ".bad{border-color:var(--danger);background:var(--danger-bg)}.msg.ok .head{color:var(--ok)}"
    ".msg.warn .head{color:var(--warn)}.msg.bad .head{color:var(--danger)}"
    ".list{list-style:none;margin:0 0 2rem;padding:0;border-top:1px solid var(--border)}"
    ".list li{display:flex;flex-wrap:wrap;align-items:center;gap:0 1rem;padding:.15rem 0 .6rem;"
    "border-bottom:1px solid var(--border)}.list .what{flex:1 1 14rem;min-width:0;overflow-wrap:anywhere}"
    ".list .name{display:flex;align-items:center;min-height:44px;font-weight:600}"
    ".link{display:inline-block;padding:.4rem .6rem;user-select:all;-webkit-user-select:all;"
    "overflow-wrap:anywhere}.list .state{display:block;color:var(--muted);font-size:.9rem}"
    ".list .state.alert{color:var(--danger)}"
    "summary{cursor:pointer;min-height:44px;padding:.6rem 0;font-weight:600}")

e = html.escape


def date_text(ts):
    d = datetime.fromtimestamp(ts, timezone.utc)
    return f"{d.day} {d:%B %Y}"


def _who(a):
    if a["mode"] == "public":
        return "Public"
    if a["mode"] == "private":
        return "Only me"
    n = len(a["users"])
    return f"Shared with {n} {'person' if n == 1 else 'people'}" if n else "Shared with a group"


def _until(a):
    if a["expires"] is None:
        return "no end date"
    return f"{'expired' if a['expired'] else 'expires'} on {date_text(a['expires'])}"


def admin_link(url, a):
    """Append-only HTML, including for fragments. No forms, identities or tokens in the
    sandbox. Isolate styles from the artifact and ignore any <base href> or <base target>."""
    return (
        '<artifact-admin><template shadowrootmode="open"><style>'
        ':host{all:initial!important;position:fixed!important;top:10px!important;right:10px!important;'
        'z-index:2147483647!important;direction:ltr!important}'
        'a{display:flex;align-items:center;gap:12px;box-sizing:border-box;max-width:calc(100vw - 20px);'
        'min-height:44px;padding:6px 14px;background:white;color:#444;border:1px solid #d9d9d9;'
        'box-shadow:0 2px 8px #0002;border-radius:12px;text-decoration:none;font:13px/1.35 system-ui}'
        'b{color:#1558b0}a:hover b{text-decoration:underline}a:focus-visible{outline:3px solid #1558b0}'
        f'</style><a href="{e(url, quote=True)}" target="_self" lang="en">'
        f'<span>{_who(a)} &middot; {_until(a)}</span><b>Manage</b></a></template></artifact-admin>'
    ).encode("ascii", "xmlcharrefreplace")


def _state(a):
    """(text, alert) of a row of /admin."""
    if a["moving"]:
        return f"Moving from {a['moving']} · not finished", True
    if a["state"] != "ok":
        return "Access settings cannot be read · nobody can open it", True
    text = f"{_who(a)} · {_until(a)}"
    return (text + ", nobody can open it", True) if a["expired"] else (text, False)


def list_page(artifacts, legacy):
    rows = []
    for a in artifacts:
        n = e(a["name"], quote=True)
        text, alert = _state(a)
        link = urllib.parse.quote(a["name"])
        managed = NAME_RE.fullmatch(a["name"]) is not None
        if not managed:
            text, alert = f"{text} · cannot be managed here", True
        name = (f"<b class=name>{n}</b>" if alert or not a["path"] else
                f"<a class=name href=\"{e(a['path'], quote=True)}\">{n}</a>")
        manage = (f"<a class=act href=\"/{link}/admin\" aria-label=\"Manage {n}\">Manage</a>"
                  if managed else "")
        rows.append(f"<li><span class=what>{name}<span class=\"state{' alert' if alert else ''}\">{e(text)}"
                    f"</span></span>{manage}</li>")
    body = (f"<p class=muted>Last changed first.</p><ul class=list>{''.join(rows)}</ul>" if rows else
            "<p><b>No artifacts yet.</b></p><p class=muted>When the AI publishes one, it appears here, "
            "open only to you.</p>")
    if legacy is None:
        body += ("<div class=\"msg warn\" role=alert><p><b class=head>The older artifacts could not be loaded."
                 "</b></p><p>Their links still work. Reload to try again.</p></div>")
    elif legacy:
        items = "".join(
            f"<li><span class=what><a class=name href=\"{e(x['url'], quote=True)}\">{e(x['title'])}</a>"
            + (f"<span class=state>Published on {date_text(x['published'])}</span>" if x["published"] else "")
            + "</span></li>" for x in legacy)
        body += (f"<details><summary>Older artifacts ({len(legacy)})</summary><p class=hint>They open at their "
                 f"old address and cannot be managed here.</p><ul class=list>{items}</ul></details>")
    return body


def _msg(kind, head, rest=""):
    role = "status" if kind == "ok" else "alert"
    return f"<div class=\"msg {kind}\" role={role}><p><b class=head>{head}</b></p>{rest}</div>"


def _link(url):
    return f"<code class=link>{e(url)}</code>"


def saved_notice(saved, a, url):
    """The notice after a redirect: the code is fixed, the data is what is stored now."""
    if saved == "access":
        if a["mode"] == "private":
            return _msg("ok", "Access saved: only you can open it.",
                        "<p>The list of people is now empty. The change can take up to 30 seconds.</p>")
        if a["mode"] == "public":
            return _msg("ok", "Access saved: it is public.",
                        f"<p>Anyone with this link can open it without signing in:<br>{_link(url)}<br>"
                        "The change can take up to 30 seconds.</p>")
        n = len(a["users"])
        return _msg("ok", f"Access saved: you and {n} {'person' if n == 1 else 'people'} can open it.",
                    f"<p>No email is sent. Send them this link yourself:<br>{_link(url)}<br>"
                    "The change can take up to 30 seconds.</p>")
    if saved == "duration":
        text = ("It has no end date." if a["expires"] is None else
                f"It now expires on {date_text(a['expires'])}, in {a['days_left']} days.")
        return _msg("ok", "Duration saved.", f"<p>{text}</p>")
    if saved == "address":
        return _msg("ok", "Address changed.",
                    f"<p>It now opens at:<br>{_link(url)}<br>The old address no longer works.</p>")
    return ""


def moving_block(source, target, csrf):
    return ("<div class=\"msg warn\" role=alert><p><b class=head>The address change is not finished.</b></p>"
            f"<p>Moving from <b>{e(source)}</b> to <b>{e(target)}</b> stopped halfway. Either address may fail "
            "to open until you finish. Trying again is safe.</p>"
            f"<form method=POST action=\"/{urllib.parse.quote(source)}/admin\">{_hidden('csrf', csrf)}"
            f"{_hidden('action', 'rename')}{_hidden('new', target)}"
            f"<button type=submit>Finish moving to {e(target)}</button></form></div>")


def _hidden(name, value):
    return f"<input type=hidden name={name} value=\"{e(value, quote=True)}\">"


def error_notice(error, a, form, name, csrf):
    """The notice of a PanelError; `form` is what was submitted."""
    action = f"/{urllib.parse.quote(name)}/admin"
    if error.kind == "conflict":
        return _msg("bad", "Not saved: the artifact changed while this page was open.",
                    "<p>The summary below shows how it is now. What you typed is still in its block: check it "
                    "and save again.</p>")
    if error.kind == "unknown":
        return _msg("warn", "We could not confirm the change.",
                    "<p>It may or may not have been saved. Reload to see how it is now.</p>"
                    f"<p><a class=act href=\"{action}\">Reload this page</a></p>")
    if error.kind == "partial" and form.get("expires") == "never":
        return _msg("warn", "The new duration is only partly applied.",
                    "<p>Some files no longer have an end date; the artifact still shows the old one. Trying again "
                    f"is safe.</p><form method=POST action=\"{action}\">{_hidden('csrf', csrf)}"
                    f"{_hidden('action', 'expiry')}{_hidden('expires', 'never')}"
                    "<button type=submit>Finish: no end date</button></form>")
    if error.kind == "partial":
        days = form.get("days", "")
        rule = (f"The artifact already closes on {date_text(a['expires'])}, but some files would be deleted "
                "later than that." if error.shortening and a["expires"] is not None else
                "Some files are done. Until you finish, the artifact still "
                + ("has no end date." if a["expires"] is None else f"expires on {date_text(a['expires'])}."))
        return _msg("warn", "The new duration is only partly applied.",
                    f"<p>{rule} Trying again is safe.</p><form method=POST action=\"{action}\">"
                    f"{_hidden('csrf', csrf)}{_hidden('action', 'expiry')}{_hidden('expires', 'days')}"
                    f"{_hidden('days', days)}<button type=submit>Finish: {e(days)} days</button></form>")
    if error.kind == "store":
        return _msg("bad", "Not saved: the storage did not answer.",
                    "<p>Nothing changed. What you typed is still here: try again in a minute.</p>")
    if error.kind == "stale":
        return _msg("bad", "Not saved: this page was open for too long.",
                    "<p>What you typed is still here. Save again.</p>")
    return ""


def unreadable_block():
    return _msg("bad", "The access settings of this artifact cannot be read.",
                "<p>Nobody can open it and it cannot be managed here. Ask the AI to publish it again: it will "
                "get a new address, open only to you.</p>")


def artifact_page(a, url, csrf, form=None, errors=None, notice=""):
    """The body of /NAME/admin. form: what to repaint the sent block with; errors: {field:
    html message} for the fields emails, days and new."""
    form, errors = form or {}, errors or {}
    name = a["name"]
    action = f"/{urllib.parse.quote(name)}/admin"
    opens = a.get("path") or "/" + urllib.parse.quote(name)     # no path: a move not finished
    out = [f'<p class=bar><a href="{e(opens, quote=True)}">Open artifact</a>'
           "<a href=\"/admin\">All artifacts</a></p>"]
    if errors:
        field = next(iter(errors))
        out.append(_msg("bad", "Not saved. Check the field marked in red.",
                        f"<p><a class=act href=\"#{field}\">Go to the field</a></p>"))
    out.append(notice)
    if a.get("moving") or a.get("moving_to"):
        out.append(moving_block(a.get("moving") or name, name if a.get("moving") else a["moving_to"], csrf))
        return "".join(out)
    if a["state"] != "ok":
        out.append(unreadable_block())
        return "".join(out)
    if a["expired"]:
        out.append(_msg("warn", f"This artifact expired on {date_text(a['expires'])}.",
                        "<p>Nobody can open it, not even you. Its files can be deleted at any moment: save a new "
                        "duration now to bring it back.</p>"))
    out.append(f"<p class=now><b>{_who(a)}</b> · {_until(a)}<br>{_link(url)}<br>"
               "<span class=muted>Saving one block discards unsaved changes in the others.</span></p>")

    def box(title, act, ident, inner, button, extra=""):
        return (f"<form class=box method=POST action=\"{action}\">{_hidden('csrf', csrf)}"
                f"{_hidden('action', act)}{extra}<h2 id=\"{ident}\">{title}</h2>{inner}"
                f"<button type=submit>{button}</button></form>")

    def invalid(field, hint):
        if field not in errors:
            return "", f"aria-describedby=\"{hint}\""
        return (f"<p class=err id=\"{field}-e\">{errors[field]}</p>",
                f"aria-invalid=true aria-describedby=\"{field}-e {hint}\"")

    def radio(group, value, chosen, title, small):
        return (f"<label class=opt><input type=radio name={group} value={value}{' checked' if value == chosen else ''}>"
                f"<span>{title}<small>{small}</small></span></label>")

    mode = form.get("mode") if form.get("action") == "access" else a["mode"]
    emails = form.get("emails", "") if form.get("action") == "access" else "\n".join(a["users"])
    err, attrs = invalid("emails", "emails-h")
    out.append(box("Who can open it", "access", "h-a", (
        "<fieldset aria-labelledby=h-a>"
        + radio("mode", "private", mode, "Only me", "Saving this clears the list of people.")
        + radio("mode", "people", mode, "Me and the people on this list",
                "They sign in with the Google account of that email.")
        + f"<div class=sub><label class=lbl for=emails>Emails</label>{err}<textarea class=in id=emails name=emails "
          f"rows=4 autocapitalize=none spellcheck=false {attrs}>\n{e(emails)}</textarea><span class=hint id=emails-h>"
          "One per line, or separated by commas. To remove someone, delete their email. No email is sent: send "
          "them the link yourself.</span></div>"
        + radio("mode", "public", mode, "Public",
                "Anyone with the link, without signing in. The list is kept for later.")
        + "</fieldset>"), "Save access"))

    left = a["days_left"]
    stored = "" if left is None else "30" if a["expired"] else str(max(1, left))
    sent = form.get("action") == "expiry"
    choice = form.get("expires") if sent else ("never" if a["expires"] is None else "days")
    days = form.get("days", "") if sent else stored
    days_was = form.get("days_was", stored) if sent else stored
    now = ("no end date" if a["expires"] is None else _until(a) if a["expired"] else f"{_until(a)}, in {left} days")
    err, attrs = invalid("days", "days-h")
    out.append(box("How long it lasts", "expiry", "h-x", (
        f"<p class=hint>Now: {now}.</p><fieldset aria-labelledby=h-x>"
        + radio("expires", "days", choice, "Delete it after a number of days", "Counted from the moment you save.")
        + f"<div class=sub><label class=lbl for=days>Days</label>{err}<input class=\"in num\" id=days name=days "
          f"inputmode=numeric autocomplete=off value=\"{e(days, quote=True)}\" {attrs}>"
          f"<span class=hint id=days-h>From 1 to {DAYS_MAX}.</span></div>"
        + radio("expires", "never", choice, "Keep it with no end date", "It stays until you set a number of days.")
        + "</fieldset>"), "Save duration", _hidden("days_was", days_was)))

    new = form.get("new", "") if form.get("action") == "rename" else name
    err, attrs = invalid("new", "new-h")
    out.append(box("Address", "rename", "h-n", (
        f"<p class=\"hint addr\">Now: {e(name)}</p><label class=lbl for=new>New name</label>{err}"
        f"<input class=\"in full\" id=new name=new autocapitalize=none autocomplete=off spellcheck=false "
        f"value=\"{e(new, quote=True)}\" {attrs}><span class=hint id=new-h>Lowercase letters, numbers and hyphens, "
        "up to 80. The current address stops working at once: links you have already sent will not open.</span>"),
        "Change address"))
    return "".join(out)


_SEPARATORS = re.compile(r"[\s,;]+")


def submit(panel, name, form, stored):
    """Apply one form of /NAME/admin. Returns ({field: html error}, the name to show next);
    with errors nothing was written. PanelError for what the store did."""
    action = form.get("action")
    target = stored.get("moving_to")
    if target and not (action == "rename" and form.get("new") == target):
        raise PanelError("moving")          # only finishing the move is allowed
    if action == "access":
        mode = form.get("mode")
        emails = []
        for item in _SEPARATORS.split(form.get("emails", "")):
            if not item:
                continue
            address = panel.address(item)
            if address is None:
                return {"emails": f"Nothing was saved. <b>{e(item)}</b> is not a full email address."}, name
            if address not in emails:
                emails.append(address)
        if mode not in ("private", "people", "public"):
            return {"emails": "Nothing was saved. Choose who can open it."}, name
        if mode == "private" and not set(emails) <= {u.lower() for u in stored["users"]}:
            return {"emails": "Nothing was saved. You wrote an email but <b>Only me</b> is selected: choose "
                              "<b>Me and the people on this list</b>, or remove the email."}, name
        if mode == "people" and not emails:
            return {"emails": "Nothing was saved. Write at least one email, or choose Only me."}, name
        panel.set_access(name, mode, emails)
        return {}, name
    if action == "expiry":
        days = form.get("days", "").strip()
        if form.get("expires") == "never":
            if days and days != form.get("days_was", ""):
                return {"days": f"Nothing was saved. You wrote {e(days)} days but <b>Keep it with no end date</b> "
                                "is selected: choose <b>Delete it after a number of days</b>, or clear the "
                                "days."}, name
            panel.set_expiry(name, None)
            return {}, name
        if (form.get("expires") != "days" or not re.fullmatch(r"[0-9]{1,4}", days)
                or not 1 <= int(days) <= DAYS_MAX):
            return {"days": f"Nothing was saved. Write a whole number from 1 to {DAYS_MAX}."}, name
        panel.set_expiry(name, int(days))
        return {}, name
    new = form.get("new", "").strip()
    if new == name:
        return {"new": "That is already its name."}, name
    if new in RESERVED:
        return {"new": f"Nothing was changed. {e(new)} is reserved: choose another name."}, name
    if not NAME_RE.fullmatch(new):
        return {"new": "Nothing was changed. Use only lowercase letters, numbers and hyphens, starting with a "
                       "letter or a number."}, name
    try:
        panel.rename(name, new)
    except PanelError as error:
        if error.kind == "taken":
            return {"new": f"Nothing was changed. <b>{e(new)}</b> is already in use: choose another name."}, name
        raise
    return {}, new
