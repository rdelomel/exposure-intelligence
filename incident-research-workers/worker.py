#!/usr/bin/env python3
"""Purpose-gated incident research worker for open web, Telegram and registered HTTPS endpoints.

Only source metadata is submitted to the control plane. Page/message bodies, credentials,
attachments and raw personal data are never persisted or submitted.
"""
from __future__ import annotations
import hashlib, json, os, random, re, signal, sys, time, urllib.error, urllib.parse, urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

API_BASE = os.environ.get("EI_CONTROL_PLANE_URL", "").rstrip("/")
TOKEN = os.environ.get("EI_INCIDENT_RESEARCH_TOKEN", "")
OTX_API_KEY = os.environ.get("OTX_API_KEY", "").strip()
GITHUB_SECURITY_TOKEN = os.environ.get("GITHUB_SECURITY_TOKEN", "").strip()
CHANNEL = os.environ.get("EI_WORKER_CHANNEL", "")
WORKER_ID = os.environ.get("EI_WORKER_ID", f"{CHANNEL}-{os.uname().nodename}")
POLL_SECONDS = max(10, min(int(os.environ.get("EI_POLL_SECONDS", "30")), 300))
MAX_RESPONSE_BYTES = 1_000_000
MAX_TASK_SECONDS = 90
MAX_TASK_REQUESTS = 25
MAX_TASK_RETRIES = 2
TASK_DEADLINE = None
TASK_REQUESTS = 0
STOP = False
STOPWORDS = {"about","after","against","amid","among","and","are","australia","company","data",
             "from","has","have","into","its","more","over","that","the","their","this","was","were","with","year"}

class WorkerError(Exception):
    pass

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

OPENER = urllib.request.build_opener(NoRedirect())

def now_iso():
    return datetime.now(timezone.utc).isoformat()

def request(url, method="GET", payload=None, headers=None, timeout=20):
    """Bound every outbound request; retry only transient transport/server failures."""
    global TASK_REQUESTS
    body = json.dumps(payload).encode() if payload is not None else None
    h = {"Accept":"application/json, application/rss+xml, application/atom+xml, application/xml",
         "User-Agent":"ExposureIntelligence-TelegramWorker/1.0"}
    if body is not None: h["Content-Type"] = "application/json"
    if headers: h.update(headers)
    for attempt in range(MAX_TASK_RETRIES + 1):
        if TASK_DEADLINE is not None:
            remaining = TASK_DEADLINE - time.monotonic()
            if remaining <= 0:
                raise WorkerError("task_deadline_exceeded")
            if TASK_REQUESTS >= MAX_TASK_REQUESTS:
                raise WorkerError("task_request_budget_exceeded")
            effective_timeout = max(0.1, min(float(timeout), remaining, 10.0))
            TASK_REQUESTS += 1
        else:
            effective_timeout = min(float(timeout), 20.0)
        req = urllib.request.Request(url, data=body, headers=h, method=method)
        try:
            with OPENER.open(req, timeout=effective_timeout) as response:
                if getattr(response, "status", 200) != 200:
                    raise WorkerError("http_status_error")
                raw = response.read(MAX_RESPONSE_BYTES + 1)
                if len(raw) > MAX_RESPONSE_BYTES:
                    raise WorkerError("response_too_large")
                return raw, response.headers.get("Content-Type", "")
        except urllib.error.HTTPError as exc:
            if 300 <= exc.code < 400:
                raise WorkerError("redirect_rejected") from None
            retryable = method == "GET" and (exc.code == 429 or exc.code in (500, 502, 503, 504))
            error = WorkerError(f"http_status_{exc.code}")
        except (urllib.error.URLError, TimeoutError, OSError):
            retryable = method == "GET"
            error = WorkerError("network_error")
        if not retryable or attempt >= MAX_TASK_RETRIES:
            raise error
        delay = min(2.0, 0.25 * (2 ** attempt)) + random.uniform(0.0, 0.15)
        if TASK_DEADLINE is not None:
            remaining = TASK_DEADLINE - time.monotonic()
            if remaining <= delay:
                raise WorkerError("task_deadline_exceeded")
        time.sleep(delay)
    raise WorkerError("network_error")

def api(method, path, payload=None):
    if not API_BASE.startswith("https://") or len(TOKEN) < 32:
        raise WorkerError("control_plane_not_configured")
    raw, _ = request(API_BASE + path, method, payload,
                     {"Authorization": "Bearer " + TOKEN})
    try: result = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WorkerError("invalid_control_plane_response") from exc
    if not isinstance(result, dict): raise WorkerError("invalid_control_plane_response")
    return result

def safe_registered_url(value):
    try:
        parsed = urllib.parse.urlsplit(value)
        port = parsed.port
    except ValueError as exc:
        raise WorkerError("source_url_not_allowed") from exc
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
        or parsed.query or parsed.fragment or port not in (None,443)
        or parsed.hostname.endswith((".localhost",".local",".internal",".test",".onion"))):
        raise WorkerError("source_url_not_allowed")
    try:
        import ipaddress
        ipaddress.ip_address(parsed.hostname)
    except ValueError: pass
    else: raise WorkerError("ip_literal_source_rejected")
    return parsed

def same_origin(candidate, registered):
    try:
        a,b = urllib.parse.urlsplit(candidate), urllib.parse.urlsplit(registered)
        return (a.scheme == b.scheme == "https" and a.hostname and b.hostname
                and a.hostname.casefold() == b.hostname.casefold()
                and a.port in (None,443) and b.port in (None,443)
                and not a.username and not a.password and not a.query and not a.fragment)
    except ValueError: return False

def local_name(tag):
    return tag.rsplit("}",1)[-1].split(":")[-1].casefold()

def child_text(element, names):
    for child in list(element):
        if local_name(child.tag) in names:
            value = (child.text or "").strip()
            if value: return value
    return None

def rss_items(payload, registered):
    if b"<!DOCTYPE" in payload.upper() or b"<!ENTITY" in payload.upper():
        raise WorkerError("xml_entities_rejected")
    try: root = ET.fromstring(payload)
    except ET.ParseError as exc: raise WorkerError("feed_parse_error") from exc
    items = []
    for element in root.iter():
        if local_name(element.tag) not in {"item","entry"}: continue
        title = child_text(element, {"title"})
        link = None
        for child in list(element):
            if local_name(child.tag) == "link":
                link = child.attrib.get("href") or child.text
                if link: break
        published = child_text(element, {"pubdate","published","updated","date"})
        if title and link:
            url = urllib.parse.urljoin(registered, link.strip())
            if same_origin(url, registered):
                items.append({"title":title[:300],"url":url,"published":(published or "")[:80],"incident_date":None})
        if len(items) >= 100: break
    return items

def json_items(payload, registered):
    try: data = json.loads(payload)
    except (UnicodeDecodeError,json.JSONDecodeError) as exc: raise WorkerError("json_feed_parse_error") from exc
    rows = data.get("items",data.get("results",data.get("entries",[]))) if isinstance(data,dict) else data
    if not isinstance(rows,list): raise WorkerError("json_feed_shape_not_supported")
    items = []
    for row in rows[:100]:
        if not isinstance(row,dict): continue
        title,link = row.get("title") or row.get("name"),row.get("url") or row.get("link")
        if not isinstance(title,str) or not isinstance(link,str): continue
        url = urllib.parse.urljoin(registered,link)
        if same_origin(url,registered):
            published = row.get("published_at") or row.get("published") or row.get("date") or ""
            items.append({"title":title[:300],"url":url,"published":str(published)[:80],
                          "incident_date":str(row.get("incident_date") or "")[:10]})
    return items

def ransomware_live_items(payload, registered):
    """Extract only public victim-claim metadata from the Ransomware.live v2 API.

    Never follows victim URLs or consumes descriptions, screenshots, press links,
    infostealer counts, ransom notes, IOCs or other potentially sensitive payloads.
    """
    parsed = safe_registered_url(registered)
    if parsed.hostname.casefold() != "api.ransomware.live" or parsed.path.rstrip("/") != "/v2/recentvictims":
        raise WorkerError("ransomware_live_endpoint_not_allowed")
    try:
        rows = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WorkerError("ransomware_live_json_invalid") from exc
    if isinstance(rows, dict):
        rows = rows.get("victims")
    if not isinstance(rows, list):
        raise WorkerError("ransomware_live_response_shape_invalid")
    items = []
    for row in rows[:100]:
        if not isinstance(row, dict):
            continue
        victim, group = row.get("victim"), row.get("group")
        if not isinstance(victim, str) or not isinstance(group, str):
            continue
        victim = " ".join(victim.split()).strip()
        group = " ".join(group.split()).strip()
        if not victim or len(victim) > 200 or not group or len(group) > 120:
            continue
        country = row.get("country", "")
        if country is None:
            country = ""
        if not isinstance(country, str) or len(country) > 3 or (country and not re.fullmatch(r"[A-Za-z]{2,3}", country)):
            country = ""
        discovered = row.get("discovered", "")
        if discovered is not None and not isinstance(discovered, str):
            discovered = ""
        discovered = discovered[:40] if discovered else ""
        material = json.dumps({"victim":victim.casefold(),"group":group.casefold(),
                               "discovered":discovered},sort_keys=True,separators=(",",":"))
        reference = "ransomware-live:"+hashlib.sha256(material.encode()).hexdigest()
        label = f"Ransomware victim claim: {victim} (claimed group: {group}"
        if country:
            label += f"; country: {country.upper()}"
        label += ")"
        if discovered:
            label += f" [discovered {discovered}]"
        items.append({"title":label[:300],"url":registered,"published":discovered,
                      "incident_date":None,"reference":reference,
                      "reported_status":"unverified_claim"})
    return items




def discourse_topic_items(payload, registered):
    """Extract public Discourse topic-title metadata only; never inspect posts or replies."""
    parsed = safe_registered_url(registered)
    if parsed.path.rstrip("/") not in {"/latest.json", "/search.json"}:
        raise WorkerError("discourse_endpoint_not_allowed")
    try:
        data = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WorkerError("discourse_json_invalid") from exc
    topics = data.get("topic_list", {}).get("topics") if isinstance(data, dict) else None
    if not isinstance(topics, list) and isinstance(data, dict):
        topics = data.get("topics")
    if not isinstance(topics, list):
        raise WorkerError("discourse_response_shape_invalid")
    origin = f"{parsed.scheme}://{parsed.netloc}"
    items = []
    for row in topics[:100]:
        if not isinstance(row, dict):
            continue
        topic_id = row.get("id")
        slug = row.get("slug")
        title = row.get("title")
        if (not isinstance(topic_id, int) or topic_id < 1
            or not isinstance(slug, str)
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,160}", slug)
            or not isinstance(title, str)):
            continue
        title = " ".join(title.split()).strip()
        if not title or len(title) > 240:
            continue
        created = row.get("created_at") or row.get("last_posted_at") or ""
        if not isinstance(created, str):
            created = ""
        created = created[:40]
        items.append({
            "title": "Public Discourse forum topic: " + title,
            "url": f"{origin}/t/{slug}/{topic_id}",
            "published": created,
            "incident_date": None,
            "reference": f"discourse-topic:{topic_id}",
            "reported_status": "unverified_claim",
            "evidence_type": "other",
            "confidence": 20,
        })
    return items



def flarum_discussion_items(payload, registered):
    """Extract public Flarum discussion titles and timestamps only."""
    parsed = safe_registered_url(registered)
    if parsed.path.rstrip("/") != "/api/discussions":
        raise WorkerError("flarum_endpoint_not_allowed")
    try:
        data = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WorkerError("flarum_json_invalid") from exc
    rows = data.get("data") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        raise WorkerError("flarum_response_shape_invalid")
    origin = f"{parsed.scheme}://{parsed.netloc}"
    items = []
    for row in rows[:100]:
        if not isinstance(row, dict):
            continue
        discussion_id = row.get("id")
        attrs = row.get("attributes")
        if not isinstance(discussion_id, str) or not re.fullmatch(r"[1-9][0-9]{0,11}", discussion_id):
            continue
        if not isinstance(attrs, dict):
            continue
        title = attrs.get("title")
        slug = attrs.get("slug")
        if not isinstance(title, str) or not isinstance(slug, str):
            continue
        title = " ".join(title.split()).strip()
        slug = " ".join(slug.split()).strip()
        if not title or len(title) > 240 or not re.fullmatch(r"[A-Za-z0-9_-]{1,160}", slug):
            continue
        created = attrs.get("createdAt") or attrs.get("lastPostedAt") or ""
        if not isinstance(created, str):
            created = ""
        items.append({
            "title": "Public Flarum forum topic: " + title,
            "url": f"{origin}/d/{discussion_id}-{slug}",
            "published": created[:40],
            "incident_date": None,
            "reference": f"flarum-discussion:{discussion_id}",
            "reported_status": "unverified_claim",
            "evidence_type": "other",
            "confidence": 20,
        })
    return items



def nodebb_topic_items(payload, registered):
    """Extract public NodeBB topic metadata only; never inspect posts or user records."""
    parsed = safe_registered_url(registered)
    if parsed.path.rstrip("/") != "/api/recent":
        raise WorkerError("nodebb_endpoint_not_allowed")
    try:
        data = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WorkerError("nodebb_json_invalid") from exc
    topics = data.get("topics") if isinstance(data, dict) else None
    if not isinstance(topics, list):
        raise WorkerError("nodebb_response_shape_invalid")
    origin = f"{parsed.scheme}://{parsed.netloc}"
    items = []
    for row in topics[:100]:
        if not isinstance(row, dict):
            continue
        topic_id = row.get("tid")
        if isinstance(topic_id, int):
            topic_id = str(topic_id)
        slug = row.get("slug")
        title = row.get("title")
        if (
            not isinstance(topic_id, str)
            or not re.fullmatch(r"[1-9][0-9]{0,11}", topic_id)
            or not isinstance(slug, str)
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,160}", slug)
            or not isinstance(title, str)
        ):
            continue
        title = " ".join(title.split()).strip()
        if not title or len(title) > 240:
            continue
        published = row.get("timestampISO") or row.get("lastposttimeISO") or ""
        if not isinstance(published, str):
            published = ""
        items.append({
            "title": "Public NodeBB forum topic: " + title,
            "url": f"{origin}/topic/{topic_id}/{slug}",
            "published": published[:40],
            "incident_date": None,
            "reference": f"nodebb-topic:{topic_id}",
            "reported_status": "unverified_claim",
            "evidence_type": "other",
            "confidence": 20,
        })
    return items


def otx_pulse_items(payload, registered):
    """Extract pulse-level OTX metadata only; never read descriptions or indicators."""
    parsed = safe_registered_url(registered)
    if (parsed.hostname.casefold() != "otx.alienvault.com"
        or parsed.path.rstrip("/") != "/api/v1/pulses/subscribed"):
        raise WorkerError("otx_endpoint_not_allowed")
    try:
        data = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WorkerError("otx_json_invalid") from exc
    rows = data.get("results") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        raise WorkerError("otx_response_shape_invalid")
    items = []
    for row in rows[:50]:
        if not isinstance(row, dict):
            continue
        pulse_id = row.get("id")
        name = row.get("name")
        if not isinstance(pulse_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", pulse_id):
            continue
        if not isinstance(name, str):
            continue
        name = " ".join(name.split()).strip()
        if not name or len(name) > 240:
            continue
        author = row.get("author")
        author_name = author.get("username") if isinstance(author, dict) else ""
        if not isinstance(author_name, str):
            author_name = ""
        author_name = " ".join(author_name.split()).strip()[:80]
        modified = row.get("modified") or row.get("created") or ""
        if not isinstance(modified, str):
            modified = ""
        modified = modified[:40]
        title = "OTX threat-intelligence pulse: " + name
        if author_name:
            title += " (publisher: " + author_name + ")"
        items.append({
            "title": title[:300],
            "url": registered,
            "published": modified,
            "incident_date": None,
            "reference": "otx-pulse:" + pulse_id,
            "reported_status": "unverified_claim",
            "evidence_type": "other",
            "confidence": 25,
        })
    return items


def misp_manifest_items(payload, registered):
    """Read MISP manifest metadata only; never fetch event JSON or attributes."""
    parsed = safe_registered_url(registered)
    if parsed.path.rstrip("/").split("/")[-1] != "manifest.json":
        raise WorkerError("misp_manifest_endpoint_not_allowed")
    if parsed.hostname.casefold() not in {"www.circl.lu", "www.botvrij.eu"}:
        raise WorkerError("misp_manifest_host_not_allowed")
    try:
        manifest = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WorkerError("misp_manifest_json_invalid") from exc
    if not isinstance(manifest, dict):
        raise WorkerError("misp_manifest_shape_invalid")
    items = []
    for event_uuid, metadata in list(manifest.items())[:100]:
        if not isinstance(event_uuid, str) or not re.fullmatch(
            r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
            event_uuid
        ) or not isinstance(metadata, dict):
            continue
        info = metadata.get("info")
        if not isinstance(info, str):
            continue
        info = " ".join(info.split()).strip()
        if not info or len(info) > 240:
            continue
        org = metadata.get("Orgc")
        org_name = org.get("name") if isinstance(org, dict) else ""
        if not isinstance(org_name, str):
            org_name = ""
        org_name = " ".join(org_name.split()).strip()[:100]
        event_date = metadata.get("date")
        if not isinstance(event_date, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", event_date):
            event_date = ""
        timestamp = metadata.get("timestamp")
        if not isinstance(timestamp, (str, int)) or not str(timestamp).isdigit():
            timestamp = ""
        label = f"MISP OSINT event: {info}"
        if org_name:
            label += f" (publisher: {org_name})"
        if event_date:
            label += f" [event date: {event_date}]"
        items.append({
            "title": label[:300],
            "url": registered,
            "published": str(timestamp)[:20],
            "incident_date": None,
            "reference": "misp-event:" + event_uuid.casefold(),
            "reported_status": "unverified_claim",
            "evidence_type": "other",
            "confidence": 30,
        })
    return items



def github_advisory_items(payload, registered):
    """Extract public GitHub Advisory Database metadata; never retain descriptions or package ranges."""
    parsed = safe_registered_url(registered)
    if parsed.hostname.casefold() != "api.github.com" or parsed.path.rstrip("/") != "/advisories":
        raise WorkerError("github_advisory_endpoint_not_allowed")
    try:
        rows = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WorkerError("github_advisory_json_invalid") from exc
    if not isinstance(rows, list):
        raise WorkerError("github_advisory_response_shape_invalid")
    items = []
    for row in rows[:100]:
        if not isinstance(row, dict):
            continue
        ghsa = row.get("ghsa_id")
        if not isinstance(ghsa, str) or not re.fullmatch(r"GHSA-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}", ghsa):
            continue
        summary = row.get("summary")
        if not isinstance(summary, str):
            continue
        summary = " ".join(summary.split()).strip()
        if not summary or len(summary) > 220:
            continue
        cve = row.get("cve_id")
        if not isinstance(cve, str) or not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
            cve = ""
        severity = row.get("severity")
        if not isinstance(severity, str) or severity.casefold() not in {"unknown", "low", "medium", "high", "critical"}:
            severity = "unknown"
        published = row.get("published_at")
        if not isinstance(published, str):
            published = ""
        published = published[:40]
        title = f"GitHub security advisory {ghsa}"
        if cve:
            title += f" ({cve})"
        title += f": {summary} [severity: {severity.casefold()}]"
        items.append({
            "title": title[:300],
            "url": "https://github.com/advisories/" + ghsa,
            "published": published,
            "incident_date": None,
            "reference": "github-ghsa:" + ghsa,
            "evidence_type": "other",
            "confidence": 30,
        })
    return items


def github_secret_scanning_alert_items(payload, registered):
    """Extract alert metadata only from one owner-authorised GitHub repository."""
    parsed = safe_registered_url(registered)
    if parsed.hostname.casefold() != "api.github.com":
        raise WorkerError("github_secret_alert_host_not_allowed")
    match = re.fullmatch(r"/repos/([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100})/secret-scanning/alerts", parsed.path.rstrip("/"))
    if not match or match.group(1) in {".", ".."} or match.group(2) in {".", ".."}:
        raise WorkerError("github_secret_alert_endpoint_not_allowed")
    owner, repository = match.groups()
    try:
        rows = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WorkerError("github_secret_alert_json_invalid") from exc
    if not isinstance(rows, list):
        raise WorkerError("github_secret_alert_response_shape_invalid")
    items = []
    for row in rows[:100]:
        if not isinstance(row, dict):
            continue
        number = row.get("number")
        if not isinstance(number, int) or isinstance(number, bool) or number < 1:
            continue
        secret_type = row.get("secret_type")
        if not isinstance(secret_type, str) or not re.fullmatch(r"[a-z0-9_-]{1,80}", secret_type.casefold()):
            continue
        display = row.get("secret_type_display_name")
        if not isinstance(display, str):
            display = secret_type.replace("_", " ")
        display = " ".join(display.split()).strip()[:100]
        state = row.get("state")
        if state not in {"open", "resolved"}:
            state = "unknown"
        validity = row.get("validity")
        if validity not in {"active", "inactive", "unknown"}:
            validity = "unknown"
        created = row.get("created_at")
        updated = row.get("updated_at")
        if not isinstance(created, str) or len(created) > 40:
            created = ""
        if not isinstance(updated, str) or len(updated) > 40:
            updated = ""
        label = f"GitHub secret-scanning alert in {owner}/{repository}: {display} (alert #{number}; state {state}; validity {validity})"
        items.append({
            "title": label[:300],
            "url": f"https://github.com/{owner}/{repository}/security/secret-scanning/{number}",
            "published": created or updated,
            "incident_date": None,
            "reference": f"github-secret-alert:{owner.casefold()}/{repository.casefold()}:{number}",
            "reported_status": "unverified_claim",
            "evidence_type": "other",
            "confidence": 45,
        })
    return items


def github_repository_release_items(payload, registered):
    """Extract release metadata from one explicitly registered public GitHub repository."""
    parsed = safe_registered_url(registered)
    if parsed.hostname.casefold() != "api.github.com":
        raise WorkerError("github_repository_host_not_allowed")
    match = re.fullmatch(r"/repos/([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100})/releases", parsed.path.rstrip("/"))
    if not match or match.group(1) in {".", ".."} or match.group(2) in {".", ".."}:
        raise WorkerError("github_repository_endpoint_not_allowed")
    owner, repository = match.groups()
    try:
        rows = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WorkerError("github_repository_json_invalid") from exc
    if not isinstance(rows, list):
        raise WorkerError("github_repository_response_shape_invalid")
    items = []
    for row in rows[:50]:
        if not isinstance(row, dict) or row.get("draft") is True:
            continue
        tag = row.get("tag_name")
        if not isinstance(tag, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/+~-]{0,99}", tag):
            continue
        name = row.get("name")
        if not isinstance(name, str):
            name = ""
        name = " ".join(name.split()).strip()[:160]
        author = row.get("author")
        author_login = author.get("login") if isinstance(author, dict) else ""
        if not isinstance(author_login, str) or not re.fullmatch(r"[A-Za-z0-9-]{1,39}", author_login):
            author_login = ""
        published = row.get("published_at")
        if not isinstance(published, str) or len(published) > 40:
            published = ""
        label = f"GitHub release in {owner}/{repository}: {name or tag} (tag {tag})"
        if author_login:
            label += f" [publisher: {author_login}]"
        items.append({
            "title": label[:300],
            "url": registered,
            "published": published,
            "incident_date": None,
            "reference": f"github-release:{owner.casefold()}/{repository.casefold()}:{tag}",
            "reported_status": "unverified_claim",
            "evidence_type": "other",
            "confidence": 20,
        })
    return items



def public_gist_items(payload, registered):
    """Extract public Gist discovery metadata; never retain descriptions or file names."""
    parsed = safe_registered_url(registered)
    if parsed.hostname.casefold() != "api.github.com" or parsed.path.rstrip("/") != "/gists/public":
        raise WorkerError("github_gist_endpoint_not_allowed")
    try:
        rows = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WorkerError("github_gist_json_invalid") from exc
    if not isinstance(rows, list):
        raise WorkerError("github_gist_response_shape_invalid")
    items = []
    for row in rows[:100]:
        if not isinstance(row, dict) or row.get("public") is not True:
            continue
        gist_id = row.get("id")
        if not isinstance(gist_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", gist_id):
            continue
        description = row.get("description")
        if not isinstance(description, str):
            description = ""
        # Descriptions and file names are transient match inputs only. They are
        # deliberately excluded from the returned observation and all logs.
        description = description[:2000]
        files = row.get("files")
        filenames = []
        if isinstance(files, dict):
            for filename in list(files.keys())[:50]:
                if isinstance(filename, str):
                    filenames.append(filename[:200])
        updated = row.get("updated_at")
        if not isinstance(updated, str) or len(updated) > 40:
            updated = ""
        items.append({
            "title": "Public GitHub Gist metadata matched incident search terms",
            "url": "https://gist.github.com/" + gist_id,
            "published": updated,
            "incident_date": None,
            "reference": "github-gist:" + gist_id,
            "reported_status": "unverified_claim",
            "evidence_type": "other",
            "confidence": 15,
            "match_text": " ".join([description, *filenames])[:12000],
        })
    return items

def cisa_kev_items(payload, registered):
    """Extract selected CISA KEV catalogue metadata only; never retain descriptions or actions."""
    parsed = safe_registered_url(registered)
    if (parsed.hostname.casefold() != "www.cisa.gov"
        or parsed.path.rstrip("/") != "/sites/default/files/feeds/known_exploited_vulnerabilities.json"):
        raise WorkerError("cisa_kev_endpoint_not_allowed")
    try:
        data = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WorkerError("cisa_kev_json_invalid") from exc
    rows = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        raise WorkerError("cisa_kev_response_shape_invalid")
    items = []
    for row in rows[:100]:
        if not isinstance(row, dict):
            continue
        cve = row.get("cveID")
        if not isinstance(cve, str) or not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
            continue
        selected = {}
        for key, limit in (("vendorProject", 100), ("product", 100), ("vulnerabilityName", 180)):
            value = row.get(key)
            if not isinstance(value, str):
                value = ""
            selected[key] = " ".join(value.split()).strip()[:limit]
        date_added = row.get("dateAdded")
        due_date = row.get("dueDate")
        if not isinstance(date_added, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date_added):
            date_added = ""
        if not isinstance(due_date, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", due_date):
            due_date = ""
        ransomware_use = row.get("knownRansomwareCampaignUse")
        if ransomware_use not in {"Known", "Unknown"}:
            ransomware_use = "Unknown"
        label = f"CISA KEV {cve}"
        if selected["vendorProject"] and selected["product"]:
            label += f": {selected['vendorProject']} {selected['product']}"
        if selected["vulnerabilityName"]:
            label += f" — {selected['vulnerabilityName']}"
        if date_added:
            label += f" [added: {date_added}]"
        if due_date:
            label += f" [due: {due_date}]"
        label += f" [ransomware use: {ransomware_use.casefold()}]"
        items.append({
            "title": label[:300], "url": registered, "published": date_added,
            "incident_date": None, "reference": "cisa-kev:" + cve,
            "reported_status": "unverified_claim", "evidence_type": "other", "confidence": 35,
        })
    return items

def osv_vulnerability_items(payload, registered, requested_id):
    """Extract identifier and lifecycle metadata only from a single OSV record."""
    parsed = safe_registered_url(registered)
    if parsed.hostname.casefold() != "api.osv.dev" or parsed.path.rstrip("/") != "/v1/vulns":
        raise WorkerError("osv_endpoint_not_allowed")
    if not isinstance(requested_id, str) or not re.fullmatch(r"(?:CVE-\d{4}-\d{4,}|GHSA-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4})", requested_id):
        raise WorkerError("osv_identifier_not_allowed")
    try:
        data = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WorkerError("osv_json_invalid") from exc
    if not isinstance(data, dict):
        raise WorkerError("osv_response_shape_invalid")
    record_id = data.get("id")
    if not isinstance(record_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,79}", record_id):
        raise WorkerError("osv_record_id_invalid")
    aliases = data.get("aliases", [])
    if not isinstance(aliases, list):
        aliases = []
    aliases = [value for value in aliases[:50] if isinstance(value, str) and re.fullmatch(r"(?:CVE-\d{4}-\d{4,}|GHSA-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4})", value)]
    if record_id != requested_id and requested_id not in aliases:
        return []
    published = data.get("published")
    modified = data.get("modified")
    withdrawn = data.get("withdrawn")
    for name, value in (("published", published), ("modified", modified), ("withdrawn", withdrawn)):
        if not isinstance(value, str) or len(value) > 40:
            if name == "published": published = ""
            elif name == "modified": modified = ""
            else: withdrawn = ""
    label = f"OSV vulnerability record: {requested_id} (record {record_id})"
    if withdrawn:
        label += " [withdrawn]"
    elif modified:
        label += f" [modified: {modified[:10]}]"
    elif published:
        label += f" [published: {published[:10]}]"
    return [{
        "title": label[:300],
        "url": "https://osv.dev/vulnerability/" + urllib.parse.quote(record_id, safe=""),
        "published": published,
        "incident_date": None,
        "reference": "osv:" + record_id,
        "reported_status": "unverified_claim",
        "evidence_type": "other",
        "confidence": 25,
    }]

def osv_identifiers_for(task):
    bundle = task.get("query_bundle") or {}
    values = [bundle.get("incident_title", ""), bundle.get("organisation", "")]
    values.extend(bundle.get("search_terms") or [])
    found = []
    pattern = re.compile(r"(?i)\b(?:CVE-\d{4}-\d{4,}|GHSA-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4})\b")
    for value in values:
        if isinstance(value, str):
            for match in pattern.findall(value):
                identifier = match.upper()
                if identifier not in found:
                    found.append(identifier)
                if len(found) >= 5:
                    return found
    return found

def terms_for(task):
    bundle = task.get("query_bundle") or {}
    values = [bundle.get("incident_title",""),bundle.get("organisation","")]
    values.extend(bundle.get("search_terms") or [])
    terms = set()
    for value in values:
        if isinstance(value,str):
            terms.update(x for x in re.findall(r"[a-z0-9]{3,}",value.casefold()) if x not in STOPWORDS)
    return terms

def matches(title, terms):
    words = set(re.findall(r"[a-z0-9]{3,}",title.casefold()))
    if not words or not terms: return False
    if any(len(term) >= 8 and term in title.casefold() for term in terms): return True
    overlap = words & terms
    return len(overlap) >= 2 or (len(terms) == 1 and len(overlap) == 1)

def date_only(value):
    if not value: return None
    try: return datetime.fromisoformat(value.replace("Z","+00:00")).date().isoformat()
    except ValueError: return None

def observation(source,item,channel):
    url = item["url"]
    is_ransomware_claim = item.get("reported_status") == "unverified_claim"
    return {"source_id":source["source_id"],
            "source_reference":item.get("reference") or "url:"+hashlib.sha256(url.encode()).hexdigest(),
            "source_url":url,"title":" ".join(item["title"].split())[:300],
            "evidence_type":item.get("evidence_type") or ("media_report" if channel=="open_web" else "other"),
            "reported_status":"unverified_claim" if is_ransomware_claim else "reported",
            "incident_date":None if is_ransomware_claim else date_only(item.get("incident_date","")),
            "data_categories":["unknown"],"confidence":item.get("confidence",20 if is_ransomware_claim else 40),"observed_at":now_iso()}

def targeted_source_request_url(source, registered):
    """Build a bounded query URL for an explicitly configured public JSON/RSS source.

    Query configuration is source-owned and reviewed, not inferred from customer
    identifiers. Only conventional query parameter names are allowed.
    """
    profile = source.get("query_profile")
    if profile is None:
        return registered
    if not isinstance(profile, dict):
        raise WorkerError("source_query_profile_invalid")
    parameter = profile.get("parameter")
    if parameter not in {"q", "query", "search", "term", "keywords"}:
        raise WorkerError("source_query_parameter_not_allowed")
    terms = profile.get("terms")
    if (not isinstance(terms, list) or not 1 <= len(terms) <= 8
        or any(not isinstance(term, str) for term in terms)):
        raise WorkerError("source_query_terms_invalid")
    clean = []
    for term in terms:
        value = " ".join(term.split()).strip()
        if (not value or len(value) > 100 or "@" in value
            or re.search(r"\b\+?\d[\d ()-]{7,}\d\b", value)
            or any(ch in value for ch in ("\r", "\n", "\x00"))):
            raise WorkerError("source_query_terms_invalid")
        if value.casefold() not in {item.casefold() for item in clean}:
            clean.append(value)
    if not clean:
        raise WorkerError("source_query_terms_invalid")
    operator = profile.get("operator", "OR")
    if operator not in {"OR", "AND"}:
        raise WorkerError("source_query_operator_invalid")
    expression = (" " + operator + " ").join('"' + term.replace('"', '\\"') + '"' for term in clean)
    query_url = registered + "?" + urllib.parse.urlencode({parameter: expression})
    if len(query_url) > 1800:
        raise WorkerError("source_query_url_too_long")
    parsed = urllib.parse.urlsplit(query_url)
    if parsed.scheme != "https" or parsed.hostname != urllib.parse.urlsplit(registered).hostname:
        raise WorkerError("source_query_url_not_allowed")
    return query_url


def collect_feed(task,channel):
    evidence,terms = [],terms_for(task)
    for source in task.get("sources",[]):
        registered = source.get("source_url","")
        safe_registered_url(registered)
        parsed = urllib.parse.urlsplit(registered)
        if parsed.hostname and parsed.hostname.casefold() == "otx.alienvault.com":
            if parsed.path.rstrip("/") != "/api/v1/pulses/subscribed":
                raise WorkerError("otx_endpoint_not_allowed")
            if not OTX_API_KEY:
                raise WorkerError("otx_api_key_not_configured")
            query_url = registered + "?page=1&limit=50"
            raw,ctype = request(query_url,timeout=10,headers={"X-OTX-API-KEY":OTX_API_KEY})
            items = otx_pulse_items(raw,registered)
        elif parsed.hostname and parsed.hostname.casefold() == "api.github.com":
            if parsed.path.rstrip("/") == "/advisories":
                query_url = registered + "?type=reviewed&per_page=100&sort=updated&direction=desc"
                raw,ctype = request(query_url,timeout=10,headers={
                    "Accept":"application/vnd.github+json",
                    "X-GitHub-Api-Version":"2026-03-10"
                })
                items = github_advisory_items(raw,registered)
            elif re.fullmatch(r"/repos/[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}/secret-scanning/alerts", parsed.path.rstrip("/")):
                if len(GITHUB_SECURITY_TOKEN) < 20:
                    raise WorkerError("github_security_token_not_configured")
                query_url = registered + "?state=open&per_page=100"
                raw,ctype = request(query_url,timeout=10,headers={
                    "Accept":"application/vnd.github+json",
                    "X-GitHub-Api-Version":"2026-03-10",
                    "Authorization":"Bearer " + GITHUB_SECURITY_TOKEN
                })
                items = github_secret_scanning_alert_items(raw,registered)
            elif re.fullmatch(r"/repos/[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}/releases", parsed.path.rstrip("/")):
                query_url = registered + "?per_page=50"
                raw,ctype = request(query_url,timeout=10,headers={
                    "Accept":"application/vnd.github+json",
                    "X-GitHub-Api-Version":"2026-03-10"
                })
                items = github_repository_release_items(raw,registered)
            elif parsed.path.rstrip("/") == "/gists/public":
                query_url = registered + "?per_page=100"
                raw,ctype = request(query_url,timeout=10,headers={
                    "Accept":"application/vnd.github+json",
                    "X-GitHub-Api-Version":"2026-03-10"
                })
                items = public_gist_items(raw,registered)
            else:
                raise WorkerError("github_endpoint_not_allowed")
        elif parsed.hostname and parsed.hostname.casefold() == "www.cisa.gov":
            if parsed.path.rstrip("/") != "/sites/default/files/feeds/known_exploited_vulnerabilities.json":
                raise WorkerError("cisa_kev_endpoint_not_allowed")
            raw,ctype = request(registered,timeout=10)
            items = cisa_kev_items(raw,registered)
        elif parsed.hostname and parsed.hostname.casefold() == "api.osv.dev":
            if parsed.path.rstrip("/") != "/v1/vulns":
                raise WorkerError("osv_endpoint_not_allowed")
            items = []
            for identifier in osv_identifiers_for(task):
                lookup_url = registered.rstrip("/") + "/" + urllib.parse.quote(identifier, safe="")
                try:
                    raw,ctype = request(lookup_url,timeout=10)
                except WorkerError as exc:
                    if str(exc) == "http_status_404":
                        continue
                    raise
                items.extend(osv_vulnerability_items(raw,registered,identifier))
                if len(items) >= 20:
                    break
        else:
            query_url = targeted_source_request_url(source, registered) if channel == "deep_web" else registered
            raw,ctype = request(query_url,timeout=10)
            if parsed.path.rstrip("/") in {"/latest.json", "/search.json"}:
                items = discourse_topic_items(raw,registered)
            elif parsed.path.rstrip("/") == "/api/recent":
                items = nodebb_topic_items(raw,registered)
            elif parsed.path.rstrip("/") == "/api/discussions":
                items = flarum_discussion_items(raw,registered)
            elif parsed.hostname and parsed.hostname.casefold() == "api.ransomware.live":
                items = ransomware_live_items(raw,registered)
            elif parsed.path.rstrip("/").endswith("/manifest.json"):
                items = misp_manifest_items(raw,registered)
            else:
                items = json_items(raw,registered) if "json" in ctype.casefold() or raw.lstrip().startswith((b"{",b"[")) else rss_items(raw,registered)
        for item in items:
            if matches(item.get("match_text") or item["title"],terms):
                evidence.append(observation(source,item,channel))
                if len(evidence)>=20: return evidence
    return evidence

def telegram_state_path():
    return Path(os.environ.get("EI_TELEGRAM_STATE_FILE","/data/telegram-offset.json"))

def telegram_offset():
    try: return max(0,int(json.loads(telegram_state_path().read_text()).get("offset",0)))
    except FileNotFoundError: return 0
    except (OSError,ValueError,json.JSONDecodeError) as exc: raise WorkerError("telegram_offset_state_invalid") from exc

def save_telegram_offset(offset):
    path=telegram_state_path(); path.parent.mkdir(parents=True,exist_ok=True)
    temp=path.with_suffix(".tmp"); temp.write_text(json.dumps({"offset":offset})); os.replace(temp,path)

def telegram_updates():
    bot_token=os.environ.get("TELEGRAM_BOT_TOKEN","")
    if not bot_token or ":" not in bot_token: raise WorkerError("telegram_bot_not_configured")
    query=urllib.parse.urlencode({"offset":telegram_offset(),"timeout":0,
                                 "allowed_updates":json.dumps(["channel_post"])})
    raw,_=request(f"https://api.telegram.org/bot{bot_token}/getUpdates?{query}",timeout=15)
    try: response=json.loads(raw)
    except json.JSONDecodeError as exc: raise WorkerError("telegram_response_invalid") from exc
    if not response.get("ok") or not isinstance(response.get("result"),list): raise WorkerError("telegram_api_error")
    updates=response["result"]
    return [x for x in updates if isinstance(x,dict) and isinstance(x.get("channel_post"),dict)]

def collect_telegram(task,updates):
    terms=terms_for(task); allowed={}
    for source in task.get("sources",[]):
        parsed=safe_registered_url(source.get("source_url",""))
        if parsed.hostname.casefold()!="t.me": continue
        path_parts=[part for part in parsed.path.split("/") if part]
        handle=path_parts[1] if len(path_parts)>1 and path_parts[0]=="s" else (path_parts[0] if path_parts else "")
        if handle: allowed[handle.casefold()]=source
    evidence=[]
    for update in updates:
        post=update["channel_post"]; chat=post.get("chat") or {}
        handle=str(chat.get("username") or "").casefold()
        message=str(post.get("text") or post.get("caption") or "")
        message_id=post.get("message_id"); source=allowed.get(handle)
        if not source or not isinstance(message_id,int) or not matches(message,terms): continue
        evidence.append({"source_id":source["source_id"],"source_reference":f"{handle}/{message_id}",
            "source_url":f"https://t.me/{handle}/{message_id}",
            "title":"Public Telegram channel post matched incident search terms",
            "evidence_type":"media_report","reported_status":"unverified_claim",
            "incident_date":None,"data_categories":["unknown"],"confidence":20,"observed_at":now_iso()})
        if len(evidence)>=20: break
    return evidence

def process_task(task,updates=None):
    global TASK_DEADLINE, TASK_REQUESTS
    task_id=task["task_id"]
    claimed=api("POST",f"/internal/v1/incident-investigations/tasks/{task_id}/claim",{"worker_id":WORKER_ID})
    if claimed.get("status")!="claimed": return
    allowed=set(claimed.get("allowed_source_ids", []))
    task["sources"]=[source for source in task.get("sources", []) if source.get("source_id") in allowed]
    if not task["sources"]:
        raise WorkerError("no_sources_within_runtime_limits")
    TASK_DEADLINE = time.monotonic() + MAX_TASK_SECONDS
    TASK_REQUESTS = 0
    try:
        if len(task.get("sources", [])) > 20:
            raise WorkerError("task_source_limit_exceeded")
        if CHANNEL=="open_web": observations=collect_feed(task,"open_web")
        elif CHANNEL=="deep_web": observations=collect_feed(task,"deep_web")
        elif CHANNEL=="public_telegram": observations=collect_telegram(task,updates or [])
        else: raise WorkerError("unsupported_channel")
        payload={"worker_id":WORKER_ID,"status":"completed","observations":observations[:20]}
    except WorkerError as exc:
        payload={"worker_id":WORKER_ID,"status":"failed","observations":[],"error_code":str(exc)}
    finally:
        TASK_DEADLINE = None
        TASK_REQUESTS = 0
    api("POST",f"/internal/v1/incident-investigations/tasks/{task_id}/results",payload)

def run_once():
    response=api("GET",f"/internal/v1/incident-investigations/tasks?channel={CHANNEL}&status=queued&limit=3")
    tasks=response.get("tasks",[])
    updates=telegram_updates() if CHANNEL=="public_telegram" and tasks else []
    for task in tasks:
        try: process_task(task,updates)
        except WorkerError as exc: print(f"task_error:{exc}",file=sys.stderr,flush=True)
    # Advance the Bot API offset only after task processing has completed. A crash
    # before this point safely replays updates rather than silently dropping them.
    if updates:
        # Keep the same update batch available to later incident tasks. Only advance
        # the offset after the channel queue has drained, otherwise a post matching
        # two concurrent incidents could be consumed by the first task only.
        remaining = api("GET",f"/internal/v1/incident-investigations/tasks?channel={CHANNEL}&status=queued&limit=1")
        all_updates = [x for x in updates if isinstance(x.get("update_id"),int)]
        if not remaining.get("tasks") and all_updates:
            save_telegram_offset(max(x["update_id"] for x in all_updates)+1)
    return len(tasks)

def stop(_signum,_frame):
    global STOP
    STOP=True

def main():
    if CHANNEL not in {"open_web","public_telegram","deep_web"}:
        print("EI_WORKER_CHANNEL must be open_web, public_telegram or deep_web",file=sys.stderr); return 2
    if not API_BASE.startswith("https://") or len(TOKEN)<32:
        print("Control-plane URL/token configuration is invalid",file=sys.stderr); return 2
    if CHANNEL=="public_telegram" and not os.environ.get("TELEGRAM_BOT_TOKEN"):
        print("TELEGRAM_BOT_TOKEN is required for Telegram worker",file=sys.stderr); return 2
    signal.signal(signal.SIGTERM,stop); signal.signal(signal.SIGINT,stop)
    print(f"worker_started channel={CHANNEL} worker_id={WORKER_ID}",flush=True)
    while not STOP:
        try: run_once()
        except WorkerError as exc: print(f"poll_error:{exc}",file=sys.stderr,flush=True)
        for _ in range(POLL_SECONDS):
            if STOP: break
            time.sleep(1)
    print(f"worker_stopped channel={CHANNEL}",flush=True)
    return 0

if __name__=="__main__": raise SystemExit(main())
