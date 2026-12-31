from __future__ import annotations

import importlib.util
import io
import json
import time
import urllib.error
import urllib.parse
from unittest import mock
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[3]
WORKER_PATH = ROOT / "incident-research-workers" / "worker.py"
spec = importlib.util.spec_from_file_location("ei_incident_worker", WORKER_PATH)
worker = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(worker)
QUALITY_PATH = ROOT / "incident-research-workers" / "source_quality.py"
quality_spec = importlib.util.spec_from_file_location("ei_source_quality", QUALITY_PATH)
source_quality = importlib.util.module_from_spec(quality_spec)
assert quality_spec and quality_spec.loader
quality_spec.loader.exec_module(source_quality)


class IncidentResearchWorkerTests(unittest.TestCase):
    def test_rss_parser_extracts_only_title_link_and_date(self):
        payload = b"""<?xml version="1.0"?><rss><channel><item>
          <title>Example Organisation confirms security incident</title>
          <link>https://publisher.example/news/incident-1</link>
          <pubDate>2026-12-16T00:00:00Z</pubDate>
          <description>BODY MUST NOT BE RETURNED</description>
        </item></channel></rss>"""
        records = worker.rss_items(payload, "https://publisher.example/feed.xml")
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["title"], "Example Organisation confirms security incident")
        self.assertNotIn("description", records[0])
        self.assertNotIn("BODY MUST NOT BE RETURNED", str(records))

    def test_rss_parser_rejects_cross_origin_links(self):
        payload = b"""<rss><channel><item><title>Incident</title>
          <link>https://other.example/leak</link></item></channel></rss>"""
        self.assertEqual(worker.rss_items(payload, "https://publisher.example/feed.xml"), [])

    def test_rss_parser_rejects_xml_entities(self):
        with self.assertRaises(worker.WorkerError):
            worker.rss_items(b"<!DOCTYPE x [<!ENTITY e SYSTEM 'file:///etc/passwd'>]><rss/>",
                             "https://publisher.example/feed.xml")

    def test_json_parser_accepts_only_same_origin_metadata(self):
        payload = b'{"items":[{"title":"Incident notice","url":"/notices/1","body":"do not retain"},{"title":"Other","url":"https://other.example/x"}]}'
        records = worker.json_items(payload, "https://portal.example/api/feed")
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["url"], "https://portal.example/notices/1")
        self.assertNotIn("body", records[0])


    def test_ransomware_live_adapter_emits_minimised_unverified_claim_metadata(self):
        payload = b"""[
          {"victim":"Example Australian Group","group":"test-actor","country":"AU",
           "discovered":"2026-12-15T10:00:00Z","website":"victim.example",
           "description":"DO NOT RETAIN","press":["https://press.example/story"],
           "infostealer":{"users":99}}
        ]"""
        endpoint = "https://api.ransomware.live/v2/recentvictims"
        records = worker.ransomware_live_items(payload, endpoint)
        self.assertEqual(len(records), 1)
        self.assertIn("Example Australian Group", records[0]["title"])
        self.assertIn("test-actor", records[0]["title"])
        self.assertEqual(records[0]["reported_status"], "unverified_claim")
        self.assertIsNone(records[0]["incident_date"])
        self.assertNotIn("description", str(records))
        self.assertNotIn("victim.example", str(records))
        self.assertNotIn("infostealer", str(records))
        self.assertTrue(records[0]["reference"].startswith("ransomware-live:"))

    def test_ransomware_live_adapter_rejects_unapproved_endpoint(self):
        with self.assertRaises(worker.WorkerError):
            worker.ransomware_live_items(
                b'[]', "https://attacker.example/v2/recentvictims"
            )

    def test_ransomware_live_observation_remains_unverified_and_not_media_report(self):
        item = {"title":"Ransomware victim claim: Example (claimed group: actor)",
                "url":"https://api.ransomware.live/v2/recentvictims",
                "reference":"ransomware-live:abc123","reported_status":"unverified_claim",
                "incident_date":"2026-12-15"}
        result = worker.observation({"source_id":"ransomware-live"},item,"deep_web")
        self.assertEqual(result["reported_status"],"unverified_claim")
        self.assertEqual(result["evidence_type"],"other")
        self.assertIsNone(result["incident_date"])
        self.assertEqual(result["source_reference"],"ransomware-live:abc123")

    def test_misp_manifest_extracts_only_event_metadata(self):
        payload = json.dumps({
            "12345678-1234-4234-8234-123456789abc": {
                "info": "Synthetic threat intelligence event",
                "Orgc": {"name": "Example CERT"},
                "date": "2026-12-16",
                "timestamp": "1797408000",
                "threat_level_id": "2",
                "Attribute": [{"type": "email-src", "value": "person@example.com"}],
                "Object": [{"name": "leaked-user-data"}],
            }
        }).encode()
        endpoint = "https://www.circl.lu/doc/misp/feed-osint/manifest.json"
        records = worker.misp_manifest_items(payload, endpoint)
        self.assertEqual(len(records), 1)
        self.assertIn("Synthetic threat intelligence event", records[0]["title"])
        self.assertIn("Example CERT", records[0]["title"])
        self.assertEqual(records[0]["reported_status"], "unverified_claim")
        self.assertIsNone(records[0]["incident_date"])
        self.assertEqual(records[0]["reference"], "misp-event:12345678-1234-4234-8234-123456789abc")
        self.assertNotIn("person@example.com", str(records))
        self.assertNotIn("Attribute", str(records))
        self.assertNotIn("Object", str(records))

    def test_misp_manifest_rejects_unapproved_host_and_non_manifest_path(self):
        with self.assertRaises(worker.WorkerError):
            worker.misp_manifest_items(b'{}', "https://attacker.example/manifest.json")
        with self.assertRaises(worker.WorkerError):
            worker.misp_manifest_items(b'{}', "https://www.circl.lu/doc/misp/feed-osint/")

    def test_misp_observation_is_low_confidence_and_not_a_personal_exposure(self):
        item = {"title":"MISP OSINT event: Synthetic event","url":"https://www.circl.lu/doc/misp/feed-osint/manifest.json",
                "reference":"misp-event:12345678-1234-4234-8234-123456789abc",
                "reported_status":"unverified_claim","evidence_type":"other","confidence":30,"incident_date":"2026-12-16"}
        result = worker.observation({"source_id":"misp-circl-osint"},item,"open_web")
        self.assertEqual(result["reported_status"],"unverified_claim")
        self.assertEqual(result["evidence_type"],"other")
        self.assertEqual(result["confidence"],30)
        self.assertIsNone(result["incident_date"])


    def test_otx_adapter_extracts_only_pulse_metadata(self):
        payload = json.dumps({
            "results": [{
                "id": "0123456789abcdef01234567",
                "name": "Synthetic Australian ransomware campaign",
                "author": {"username": "example-researcher"},
                "modified": "2026-12-16T10:00:00Z",
                "description": "DO NOT RETAIN",
                "indicators": [{"type": "email", "indicator": "person@example.com"}],
                "malware_samples": ["DO NOT FETCH"],
            }]
        }).encode()
        endpoint = "https://otx.alienvault.com/api/v1/pulses/subscribed"
        records = worker.otx_pulse_items(payload, endpoint)
        self.assertEqual(len(records), 1)
        self.assertIn("Synthetic Australian ransomware campaign", records[0]["title"])
        self.assertIn("example-researcher", records[0]["title"])
        self.assertEqual(records[0]["reference"], "otx-pulse:0123456789abcdef01234567")
        self.assertEqual(records[0]["reported_status"], "unverified_claim")
        self.assertEqual(records[0]["evidence_type"], "other")
        self.assertEqual(records[0]["confidence"], 25)
        self.assertIsNone(records[0]["incident_date"])
        self.assertNotIn("description", str(records))
        self.assertNotIn("person@example.com", str(records))
        self.assertNotIn("malware_samples", str(records))

    def test_otx_adapter_rejects_unapproved_host_and_path(self):
        with self.assertRaises(worker.WorkerError):
            worker.otx_pulse_items(b'{"results":[]}', "https://attacker.example/api/v1/pulses/subscribed")
        with self.assertRaises(worker.WorkerError):
            worker.otx_pulse_items(b'{"results":[]}', "https://otx.alienvault.com/api/v1/pulses/my")

    def test_otx_observation_is_low_confidence_unverified_metadata(self):
        item = {"title":"OTX threat-intelligence pulse: Synthetic campaign",
                "url":"https://otx.alienvault.com/api/v1/pulses/subscribed",
                "reference":"otx-pulse:0123456789abcdef01234567",
                "reported_status":"unverified_claim","evidence_type":"other",
                "confidence":25,"incident_date":"2026-12-16"}
        result = worker.observation({"source_id":"alienvault-otx-subscribed-pulses"},item,"open_web")
        self.assertEqual(result["reported_status"],"unverified_claim")
        self.assertEqual(result["evidence_type"],"other")
        self.assertEqual(result["confidence"],25)
        self.assertIsNone(result["incident_date"])


    def test_github_advisory_adapter_extracts_only_public_advisory_metadata(self):
        payload = json.dumps([{
            "ghsa_id": "GHSA-abcd-1234-efgh",
            "cve_id": "CVE-2026-12345",
            "summary": "Synthetic package vulnerability affecting request parsing",
            "severity": "high",
            "published_at": "2026-12-16T10:00:00Z",
            "description": "DO NOT RETAIN detailed exploit narrative",
            "references": ["https://attacker.example/payload"],
            "vulnerabilities": [{
                "package": {"ecosystem": "npm", "name": "example"},
                "vulnerable_version_range": "< 9.9.9",
                "vulnerable_functions": ["dangerous_function"]
            }]
        }]).encode()
        endpoint = "https://api.github.com/advisories"
        records = worker.github_advisory_items(payload, endpoint)
        self.assertEqual(len(records), 1)
        self.assertIn("GHSA-abcd-1234-efgh", records[0]["title"])
        self.assertIn("CVE-2026-12345", records[0]["title"])
        self.assertIn("severity: high", records[0]["title"])
        self.assertEqual(records[0]["url"], "https://github.com/advisories/GHSA-abcd-1234-efgh")
        self.assertEqual(records[0]["reference"], "github-ghsa:GHSA-abcd-1234-efgh")
        self.assertEqual(records[0]["evidence_type"], "other")
        self.assertEqual(records[0]["confidence"], 30)
        self.assertIsNone(records[0]["incident_date"])
        self.assertNotIn("DO NOT RETAIN", str(records))
        self.assertNotIn("attacker.example", str(records))
        self.assertNotIn("vulnerable_version_range", str(records))
        self.assertNotIn("dangerous_function", str(records))

    def test_github_advisory_adapter_rejects_unapproved_host_and_path(self):
        with self.assertRaises(worker.WorkerError):
            worker.github_advisory_items(b'[]', "https://attacker.example/advisories")
        with self.assertRaises(worker.WorkerError):
            worker.github_advisory_items(b'[]', "https://api.github.com/repos/org/repo/advisories")

    def test_github_advisory_adapter_rejects_malformed_identifiers_and_shape(self):
        payload = json.dumps([
            {"ghsa_id": "not-a-ghsa", "summary": "Synthetic summary"},
            {"ghsa_id": "GHSA-abcd-1234-efgh", "summary": "   "}
        ]).encode()
        self.assertEqual(worker.github_advisory_items(payload, "https://api.github.com/advisories"), [])
        with self.assertRaises(worker.WorkerError):
            worker.github_advisory_items(b'{"results":[]}', "https://api.github.com/advisories")

    def test_github_repository_release_adapter_extracts_metadata_only(self):
        payload = json.dumps([{
            "tag_name": "v2.4.0",
            "name": "Synthetic security update",
            "published_at": "2026-12-16T12:00:00Z",
            "draft": False,
            "prerelease": False,
            "author": {"login": "example-maintainer"},
            "body": "DO NOT RETAIN release notes or secrets",
            "assets": [{"name": "private-build.zip", "browser_download_url": "https://attacker.example/file"}]
        }]).encode()
        endpoint = "https://api.github.com/repos/example-org/example-app/releases"
        records = worker.github_repository_release_items(payload, endpoint)
        self.assertEqual(len(records), 1)
        self.assertIn("example-org/example-app", records[0]["title"])
        self.assertIn("v2.4.0", records[0]["title"])
        self.assertIn("example-maintainer", records[0]["title"])
        self.assertEqual(records[0]["reference"], "github-release:example-org/example-app:v2.4.0")
        self.assertEqual(records[0]["reported_status"], "unverified_claim")
        self.assertEqual(records[0]["evidence_type"], "other")
        self.assertEqual(records[0]["confidence"], 20)
        self.assertIsNone(records[0]["incident_date"])
        self.assertNotIn("DO NOT RETAIN", str(records))
        self.assertNotIn("private-build.zip", str(records))
        self.assertNotIn("attacker.example", str(records))

    def test_github_repository_release_adapter_skips_drafts_and_rejects_bad_endpoint(self):
        endpoint = "https://api.github.com/repos/example-org/example-app/releases"
        self.assertEqual(worker.github_repository_release_items(
            b'[{"tag_name":"v1","draft":true}]', endpoint), [])
        for invalid in (
            "https://attacker.example/repos/example-org/example-app/releases",
            "https://api.github.com/repos/example-org/example-app/contents",
            "https://api.github.com/repos/../example-app/releases",
        ):
            with self.assertRaises(worker.WorkerError):
                worker.github_repository_release_items(b'[]', invalid)

    def test_github_repository_release_observation_is_unverified_context(self):
        item = {"title":"GitHub release in example-org/example-app: security fix (tag v2)",
                "url":"https://api.github.com/repos/example-org/example-app/releases",
                "reference":"github-release:example-org/example-app:v2",
                "reported_status":"unverified_claim","evidence_type":"other","confidence":20,
                "incident_date":"2026-12-16"}
        result = worker.observation({"source_id":"github-example-repository-releases"},item,"open_web")
        self.assertEqual(result["reported_status"], "unverified_claim")
        self.assertEqual(result["evidence_type"], "other")
        self.assertEqual(result["confidence"], 20)
        self.assertIsNone(result["incident_date"])

    def test_cisa_kev_adapter_extracts_only_catalogue_metadata(self):
        payload = json.dumps({
            "title": "Known Exploited Vulnerabilities Catalog",
            "vulnerabilities": [{
                "cveID": "CVE-2026-12345",
                "vendorProject": "Example Vendor",
                "product": "Example Product",
                "vulnerabilityName": "Synthetic authentication bypass",
                "dateAdded": "2026-12-16",
                "dueDate": "2026-12-30",
                "knownRansomwareCampaignUse": "Known",
                "shortDescription": "DO NOT RETAIN",
                "requiredAction": "DO NOT RETAIN",
                "notes": "https://attacker.example/payload"
            }]
        }).encode()
        endpoint = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        records = worker.cisa_kev_items(payload, endpoint)
        self.assertEqual(len(records), 1)
        self.assertIn("CVE-2026-12345", records[0]["title"])
        self.assertIn("Example Vendor Example Product", records[0]["title"])
        self.assertIn("Synthetic authentication bypass", records[0]["title"])
        self.assertIn("ransomware use: known", records[0]["title"])
        self.assertEqual(records[0]["reference"], "cisa-kev:CVE-2026-12345")
        self.assertEqual(records[0]["reported_status"], "unverified_claim")
        self.assertEqual(records[0]["evidence_type"], "other")
        self.assertEqual(records[0]["confidence"], 35)
        self.assertIsNone(records[0]["incident_date"])
        self.assertNotIn("DO NOT RETAIN", str(records))
        self.assertNotIn("attacker.example", str(records))
        self.assertNotIn("requiredAction", str(records))

    def test_cisa_kev_adapter_rejects_unapproved_host_and_path(self):
        with self.assertRaises(worker.WorkerError):
            worker.cisa_kev_items(b'{"vulnerabilities":[]}', "https://attacker.example/known_exploited_vulnerabilities.json")
        with self.assertRaises(worker.WorkerError):
            worker.cisa_kev_items(b'{"vulnerabilities":[]}', "https://www.cisa.gov/other.json")

    def test_cisa_kev_adapter_rejects_malformed_cve_and_response_shape(self):
        payload = json.dumps({"vulnerabilities": [
            {"cveID": "not-a-cve", "vendorProject": "Example"},
            {"cveID": "CVE-2026-12345", "vendorProject": "Example"}
        ]}).encode()
        endpoint = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        self.assertEqual(len(worker.cisa_kev_items(payload, endpoint)), 1)
        with self.assertRaises(worker.WorkerError):
            worker.cisa_kev_items(b'[]', endpoint)

    def test_cisa_kev_observation_is_unverified_vulnerability_context(self):
        item = {"title":"CISA KEV CVE-2026-12345: Example Vendor Example Product",
                "url":"https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                "reference":"cisa-kev:CVE-2026-12345","reported_status":"unverified_claim",
                "evidence_type":"other","confidence":35,"incident_date":"2026-12-16"}
        result = worker.observation({"source_id":"cisa-known-exploited-vulnerabilities"},item,"open_web")
        self.assertEqual(result["reported_status"], "unverified_claim")
        self.assertEqual(result["evidence_type"], "other")
        self.assertEqual(result["confidence"], 35)
        self.assertIsNone(result["incident_date"])
    def test_osv_adapter_extracts_only_identifier_and_lifecycle_metadata(self):
        payload = json.dumps({
            "id": "GHSA-abcd-1234-efgh",
            "aliases": ["CVE-2026-12345"],
            "published": "2026-12-01T00:00:00Z",
            "modified": "2026-12-16T10:00:00Z",
            "summary": "DO NOT RETAIN summary",
            "details": "DO NOT RETAIN detailed vulnerability text",
            "affected": [{"package": {"name": "secret-package", "ecosystem": "npm"}, "versions": ["1.2.3"]}],
            "references": [{"url": "https://attacker.example/exploit"}],
            "severity": [{"score": "9.8"}]
        }).encode()
        endpoint = "https://api.osv.dev/v1/vulns"
        records = worker.osv_vulnerability_items(payload, endpoint, "CVE-2026-12345")
        self.assertEqual(len(records), 1)
        self.assertIn("CVE-2026-12345", records[0]["title"])
        self.assertIn("GHSA-abcd-1234-efgh", records[0]["title"])
        self.assertEqual(records[0]["url"], "https://osv.dev/vulnerability/GHSA-abcd-1234-efgh")
        self.assertEqual(records[0]["reference"], "osv:GHSA-abcd-1234-efgh")
        self.assertEqual(records[0]["reported_status"], "unverified_claim")
        self.assertEqual(records[0]["evidence_type"], "other")
        self.assertEqual(records[0]["confidence"], 25)
        self.assertIsNone(records[0]["incident_date"])
        self.assertNotIn("DO NOT RETAIN", str(records))
        self.assertNotIn("secret-package", str(records))
        self.assertNotIn("attacker.example", str(records))

    def test_osv_adapter_requires_requested_identifier_alias_match(self):
        payload = json.dumps({"id": "GHSA-abcd-1234-efgh", "aliases": ["CVE-2026-11111"]}).encode()
        self.assertEqual(worker.osv_vulnerability_items(payload, "https://api.osv.dev/v1/vulns", "CVE-2026-22222"), [])

    def test_osv_adapter_rejects_wrong_endpoint_and_invalid_identifier(self):
        with self.assertRaises(worker.WorkerError):
            worker.osv_vulnerability_items(b'{}', "https://attacker.example/v1/vulns", "CVE-2026-12345")
        with self.assertRaises(worker.WorkerError):
            worker.osv_vulnerability_items(b'{}', "https://api.osv.dev/v1/vulns", "../../etc/passwd")

    def test_osv_identifier_extraction_is_bounded_and_deduplicated(self):
        task = {"query_bundle": {"incident_title": "CVE-2026-12345 incident",
                                 "search_terms": ["CVE-2026-12345", "GHSA-abcd-1234-efgh"]}}
        self.assertEqual(worker.osv_identifiers_for(task), ["CVE-2026-12345", "GHSA-ABCD-1234-EFGH"])

    def test_osv_observation_is_unverified_and_not_an_incident_date(self):
        item = {"title":"OSV vulnerability record: CVE-2026-12345 (record GHSA-abcd-1234-efgh)",
                "url":"https://osv.dev/vulnerability/GHSA-abcd-1234-efgh",
                "reference":"osv:GHSA-abcd-1234-efgh","reported_status":"unverified_claim",
                "evidence_type":"other","confidence":25,"incident_date":"2026-12-16"}
        result = worker.observation({"source_id":"osv-vulnerability-records"},item,"open_web")
        self.assertEqual(result["reported_status"], "unverified_claim")
        self.assertEqual(result["evidence_type"], "other")
        self.assertEqual(result["confidence"], 25)
        self.assertIsNone(result["incident_date"])
    def test_incident_matching_requires_distinctive_overlap(self):
        terms = {"example", "organisation", "security", "incident"}
        self.assertTrue(worker.matches("Example Organisation security incident notice", terms))
        self.assertFalse(worker.matches("Weather forecast for tomorrow", terms))

    def test_registered_source_rejects_private_hosts_and_query_strings(self):
        with self.assertRaises(worker.WorkerError):
            worker.safe_registered_url("https://127.0.0.1/feed")
        with self.assertRaises(worker.WorkerError):
            worker.safe_registered_url("https://publisher.example/feed?token=x")

    def test_telegram_result_contains_permalink_but_not_message_body(self):
        task = {"sources":[{"source_id":"telegram-test","source_url":"https://t.me/example_channel"}],
                "query_bundle":{"incident_title":"Example Organisation security incident",
                                "search_terms":["Example Organisation","security incident"]}}
        updates = [{"channel_post":{"chat":{"username":"example_channel"},"message_id":42,
                    "text":"Example Organisation confirms a security incident and is investigating."}}]
        records = worker.collect_telegram(task, updates)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["source_url"], "https://t.me/example_channel/42")
        self.assertEqual(records[0]["source_reference"], "example_channel/42")
        self.assertNotIn("confirms a security incident", str(records))
        self.assertEqual(records[0]["reported_status"], "unverified_claim")



    def test_github_secret_scanning_adapter_extracts_alert_metadata_only(self):
        payload = json.dumps([{
            "number": 17,
            "secret_type": "github_personal_access_token",
            "secret_type_display_name": "GitHub Personal Access Token",
            "state": "open",
            "validity": "active",
            "created_at": "2026-12-17T01:00:00Z",
            "updated_at": "2026-12-17T01:05:00Z",
            "secret": "NEVER RETAIN THIS SECRET",
            "locations": [{"details": {"path": "private/config.env", "start_line": 4}}],
            "resolution_comment": "DO NOT RETAIN"
        }]).encode()
        endpoint = "https://api.github.com/repos/example-org/example-repo/secret-scanning/alerts"
        records = worker.github_secret_scanning_alert_items(payload, endpoint)
        self.assertEqual(len(records), 1)
        self.assertIn("example-org/example-repo", records[0]["title"])
        self.assertIn("GitHub Personal Access Token", records[0]["title"])
        self.assertIn("alert #17", records[0]["title"])
        self.assertEqual(records[0]["url"], "https://github.com/example-org/example-repo/security/secret-scanning/17")
        self.assertEqual(records[0]["reference"], "github-secret-alert:example-org/example-repo:17")
        self.assertEqual(records[0]["reported_status"], "unverified_claim")
        self.assertEqual(records[0]["confidence"], 45)
        self.assertIsNone(records[0]["incident_date"])
        self.assertNotIn("NEVER RETAIN", str(records))
        self.assertNotIn("private/config.env", str(records))
        self.assertNotIn("resolution_comment", str(records))

    def test_github_secret_scanning_adapter_rejects_wrong_scope_and_invalid_rows(self):
        with self.assertRaises(worker.WorkerError):
            worker.github_secret_scanning_alert_items(b'[]', "https://attacker.example/repos/org/repo/secret-scanning/alerts")
        with self.assertRaises(worker.WorkerError):
            worker.github_secret_scanning_alert_items(b'[]', "https://api.github.com/repos/org/repo/contents/secret-scanning/alerts")
        payload = json.dumps([{"number": 0, "secret_type": "token"}, {"number": 2, "secret_type": "../../token"}]).encode()
        self.assertEqual(worker.github_secret_scanning_alert_items(payload, "https://api.github.com/repos/org/repo/secret-scanning/alerts"), [])

    def test_github_secret_alert_observation_is_unverified_and_not_an_incident_date(self):
        item = {"title":"GitHub secret-scanning alert in example-org/example-repo: token (alert #17)",
                "url":"https://github.com/example-org/example-repo/security/secret-scanning/17",
                "reference":"github-secret-alert:example-org/example-repo:17",
                "reported_status":"unverified_claim","evidence_type":"other","confidence":45,"incident_date":"2026-12-17"}
        result = worker.observation({"source_id":"github-secret-scanning-alerts"},item,"open_web")
        self.assertEqual(result["reported_status"],"unverified_claim")
        self.assertEqual(result["evidence_type"],"other")
        self.assertEqual(result["confidence"],45)
        self.assertIsNone(result["incident_date"])


    def test_public_gist_adapter_emits_only_neutral_metadata_signal(self):
        payload = json.dumps([{
            "id": "abcdef0123456789abcdef01",
            "public": True,
            "description": "Example organisation incident report",
            "updated_at": "2026-12-17T08:00:00Z",
            "html_url": "https://gist.github.com/abcdef0123456789abcdef01",
            "files": {
                "config.env": {
                    "filename": "config.env",
                    "content": "NEVER RETAIN THIS SECRET",
                    "raw_url": "https://gist.githubusercontent.com/raw-secret"
                }
            },
            "owner": {"login": "example-user"}
        }]).encode()
        endpoint = "https://api.github.com/gists/public"
        records = worker.public_gist_items(payload, endpoint)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["title"], "Public GitHub Gist metadata matched incident search terms")
        self.assertEqual(records[0]["url"], "https://gist.github.com/abcdef0123456789abcdef01")
        self.assertEqual(records[0]["reference"], "github-gist:abcdef0123456789abcdef01")
        self.assertEqual(records[0]["reported_status"], "unverified_claim")
        self.assertEqual(records[0]["evidence_type"], "other")
        self.assertEqual(records[0]["confidence"], 15)
        self.assertIsNone(records[0]["incident_date"])
        self.assertNotIn("NEVER RETAIN", str(records))
        self.assertNotIn("gist.githubusercontent.com", str(records))
        self.assertNotIn("example-user", str(records))
        self.assertIn("Example organisation incident report", records[0]["match_text"])
        self.assertIn("config.env", records[0]["match_text"])
        self.assertNotIn("Example organisation", records[0]["title"])

    def test_public_gist_adapter_skips_private_and_malformed_records(self):
        payload = json.dumps([
            {"id": "private1", "public": False, "description": "incident"},
            {"id": "../bad", "public": True, "description": "incident"},
            {"id": "valid123", "public": True, "description": "incident"}
        ]).encode()
        records = worker.public_gist_items(payload, "https://api.github.com/gists/public")
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["reference"], "github-gist:valid123")

    def test_public_gist_adapter_rejects_wrong_endpoint_and_shape(self):
        with self.assertRaises(worker.WorkerError):
            worker.public_gist_items(b'[]', "https://attacker.example/gists/public")
        with self.assertRaises(worker.WorkerError):
            worker.public_gist_items(b'[]', "https://api.github.com/gists/123")
        with self.assertRaises(worker.WorkerError):
            worker.public_gist_items(b'{"items":[]}', "https://api.github.com/gists/public")

    def test_public_gist_observation_contains_no_match_metadata_or_incident_date(self):
        item = {
            "title": "Public GitHub Gist metadata matched incident search terms",
            "url": "https://gist.github.com/abcdef0123456789abcdef01",
            "reference": "github-gist:abcdef0123456789abcdef01",
            "reported_status": "unverified_claim",
            "evidence_type": "other",
            "confidence": 15,
            "incident_date": "2026-12-17",
            "match_text": "private transient description"
        }
        result = worker.observation({"source_id": "github-public-gists"}, item, "open_web")
        self.assertEqual(result["reported_status"], "unverified_claim")
        self.assertEqual(result["evidence_type"], "other")
        self.assertEqual(result["confidence"], 15)
        self.assertIsNone(result["incident_date"])
        self.assertNotIn("match_text", result)
        self.assertNotIn("private transient description", str(result))


    def test_remote_request_retries_only_transient_server_errors(self):
        class Response:
            status = 200
            headers = {"Content-Type": "application/json"}
            def __enter__(self): return self
            def __exit__(self, *_args): return False
            def read(self, size): return b'{"ok":true}'

        class Opener:
            def __init__(self): self.calls = 0
            def open(self, _request, timeout):
                self.calls += 1
                if self.calls == 1:
                    raise urllib.error.HTTPError("https://publisher.example/feed", 503,
                                                 "unavailable", {}, io.BytesIO())
                return Response()

        opener = Opener()
        old = (worker.OPENER, worker.TASK_DEADLINE, worker.TASK_REQUESTS)
        worker.OPENER = opener
        worker.TASK_DEADLINE = time.monotonic() + 10
        worker.TASK_REQUESTS = 0
        try:
            with mock.patch.object(worker.time, "sleep"), mock.patch.object(worker.random, "uniform", return_value=0):
                raw, _ = worker.request("https://publisher.example/feed", timeout=5)
            self.assertEqual(raw, b'{"ok":true}')
            self.assertEqual(opener.calls, 2)
            self.assertEqual(worker.TASK_REQUESTS, 2)
        finally:
            worker.OPENER, worker.TASK_DEADLINE, worker.TASK_REQUESTS = old

    def test_remote_request_does_not_retry_auth_or_not_found_errors(self):
        class Opener:
            def __init__(self): self.calls = 0
            def open(self, _request, timeout):
                self.calls += 1
                raise urllib.error.HTTPError("https://publisher.example/feed", 404,
                                             "missing", {}, io.BytesIO())

        opener = Opener()
        old = (worker.OPENER, worker.TASK_DEADLINE, worker.TASK_REQUESTS)
        worker.OPENER = opener
        worker.TASK_DEADLINE = time.monotonic() + 10
        worker.TASK_REQUESTS = 0
        try:
            with self.assertRaisesRegex(worker.WorkerError, "http_status_404"):
                worker.request("https://publisher.example/feed", timeout=5)
            self.assertEqual(opener.calls, 1)
        finally:
            worker.OPENER, worker.TASK_DEADLINE, worker.TASK_REQUESTS = old

    def test_remote_request_enforces_response_size_and_task_request_budget(self):
        class Response:
            status = 200
            headers = {"Content-Type": "application/json"}
            def __enter__(self): return self
            def __exit__(self, *_args): return False
            def read(self, size): return b"x" * size

        class Opener:
            def open(self, _request, timeout): return Response()

        old = (worker.OPENER, worker.TASK_DEADLINE, worker.TASK_REQUESTS)
        worker.OPENER = Opener()
        worker.TASK_DEADLINE = time.monotonic() + 10
        worker.TASK_REQUESTS = 0
        try:
            with self.assertRaisesRegex(worker.WorkerError, "response_too_large"):
                worker.request("https://publisher.example/feed", timeout=5)
            worker.TASK_REQUESTS = worker.MAX_TASK_REQUESTS
            with self.assertRaisesRegex(worker.WorkerError, "task_request_budget_exceeded"):
                worker.request("https://publisher.example/feed", timeout=5)
        finally:
            worker.OPENER, worker.TASK_DEADLINE, worker.TASK_REQUESTS = old

    def test_task_deadline_fails_closed_before_remote_request(self):
        class Opener:
            def open(self, *_args, **_kwargs):
                raise AssertionError("network request must not start after deadline")
        old = (worker.OPENER, worker.TASK_DEADLINE, worker.TASK_REQUESTS)
        worker.OPENER = Opener()
        worker.TASK_DEADLINE = time.monotonic() - 1
        worker.TASK_REQUESTS = 0
        try:
            with self.assertRaisesRegex(worker.WorkerError, "task_deadline_exceeded"):
                worker.request("https://publisher.example/feed")
        finally:
            worker.OPENER, worker.TASK_DEADLINE, worker.TASK_REQUESTS = old



    def test_discourse_adapter_extracts_public_topic_titles_only(self):
        payload = json.dumps({
            "topic_list": {"topics": [{
                "id": 42, "slug": "example-incident-report",
                "title": "Australian organisation reports ransomware incident",
                "created_at": "2026-12-20T10:00:00Z",
                "posts_count": 8,
                "posters": [{"user": {"username": "private-user"}}],
                "excerpt": "DO NOT RETAIN THIS POST BODY",
                "highest_post_number": 8
            }]}
        }).encode()
        endpoint = "https://forum.example/latest.json"
        records = worker.discourse_topic_items(payload, endpoint)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["url"], "https://forum.example/t/example-incident-report/42")
        self.assertEqual(records[0]["reference"], "discourse-topic:42")
        self.assertIn("ransomware incident", records[0]["title"])
        self.assertEqual(records[0]["reported_status"], "unverified_claim")
        self.assertEqual(records[0]["confidence"], 20)
        self.assertIsNone(records[0]["incident_date"])
        self.assertNotIn("DO NOT RETAIN", str(records))
        self.assertNotIn("private-user", str(records))
        self.assertNotIn("excerpt", str(records))

    def test_discourse_adapter_accepts_search_topics_and_rejects_wrong_scope(self):
        payload = json.dumps({"topics": [
            {"id": 9, "slug": "security-notice", "title": "Security incident notice"},
            {"id": "10", "slug": "bad-id", "title": "Ignored"},
            {"id": 11, "slug": "../bad", "title": "Ignored"},
        ]}).encode()
        records = worker.discourse_topic_items(payload, "https://forum.example/search.json")
        self.assertEqual([x["reference"] for x in records], ["discourse-topic:9"])
        with self.assertRaises(worker.WorkerError):
            worker.discourse_topic_items(payload, "https://attacker.example/t/123")
        with self.assertRaises(worker.WorkerError):
            worker.discourse_topic_items(b"[]", "https://forum.example/latest.json")



    def test_flarum_adapter_extracts_public_discussion_metadata_only(self):
        payload = json.dumps({"data": [{
            "type": "discussions", "id": "73",
            "attributes": {
                "title": "Australian organisation reports a security incident",
                "slug": "australian-security-incident",
                "createdAt": "2026-12-28T09:00:00Z",
                "lastPostedAt": "2026-12-29T10:00:00Z",
                "commentCount": 17,
                "isLocked": False,
                "content": "DO NOT RETAIN POST CONTENT",
            },
            "relationships": {"user": {"data": {"id": "private-user"}}},
        }]}).encode()
        records = worker.flarum_discussion_items(payload, "https://forum.example/api/discussions")
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["url"], "https://forum.example/d/73-australian-security-incident")
        self.assertEqual(records[0]["reference"], "flarum-discussion:73")
        self.assertIn("security incident", records[0]["title"])
        self.assertEqual(records[0]["reported_status"], "unverified_claim")
        self.assertEqual(records[0]["confidence"], 20)
        self.assertIsNone(records[0]["incident_date"])
        self.assertNotIn("DO NOT RETAIN", str(records))
        self.assertNotIn("private-user", str(records))
        self.assertNotIn("relationships", str(records))

    def test_flarum_adapter_rejects_invalid_rows_and_wrong_endpoint(self):
        payload = json.dumps({"data": [
            {"id": "1", "attributes": {"title": "Valid notice", "slug": "valid-notice"}},
            {"id": "0", "attributes": {"title": "Invalid ID", "slug": "invalid"}},
            {"id": "2", "attributes": {"title": "Bad slug", "slug": "../bad"}},
        ]}).encode()
        records = worker.flarum_discussion_items(payload, "https://forum.example/api/discussions")
        self.assertEqual([item["reference"] for item in records], ["flarum-discussion:1"])
        with self.assertRaises(worker.WorkerError):
            worker.flarum_discussion_items(payload, "https://forum.example/api/users")
        with self.assertRaises(worker.WorkerError):
            worker.flarum_discussion_items(b"[]", "https://forum.example/api/discussions")


    def test_targeted_deep_web_query_profile_builds_bounded_provider_query(self):
        source = {
            "source_id": "targeted-public-forum",
            "source_url": "https://forum.example/public/search.json",
            "query_profile": {
                "parameter": "q",
                "operator": "AND",
                "terms": ["Australian organisation", "ransomware notice"]
            }
        }
        result = worker.targeted_source_request_url(source, source["source_url"])
        parsed = urllib.parse.urlsplit(result)
        self.assertEqual(parsed.scheme, "https")
        self.assertEqual(parsed.hostname, "forum.example")
        self.assertEqual(parsed.path, "/public/search.json")
        query = urllib.parse.parse_qs(parsed.query)["q"][0]
        self.assertEqual(query, '"Australian organisation" AND "ransomware notice"')

    def test_targeted_deep_web_query_profile_deduplicates_terms_and_defaults_to_or(self):
        source = {
            "query_profile": {
                "parameter": "keywords",
                "terms": ["Australian breach", "Australian breach", "incident notice"]
            }
        }
        result = worker.targeted_source_request_url(source, "https://forum.example/api/search")
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(result).query)["keywords"][0]
        self.assertEqual(query, '"Australian breach" OR "incident notice"')

    def test_targeted_deep_web_query_profile_rejects_unsafe_or_unbounded_queries(self):
        base = "https://forum.example/api/search"
        invalid_profiles = [
            {"parameter": "url", "terms": ["incident"]},
            {"parameter": "q", "terms": []},
            {"parameter": "q", "terms": ["person@example.com"]},
            {"parameter": "q", "terms": ["+61 412 345 678"]},
            {"parameter": "q", "terms": ["x" * 101]},
            {"parameter": "q", "terms": ["incident"], "operator": "NOT"},
        ]
        for profile in invalid_profiles:
            with self.subTest(profile=profile):
                with self.assertRaises(worker.WorkerError):
                    worker.targeted_source_request_url({"query_profile": profile}, base)

    def test_targeted_deep_web_query_profile_is_optional_for_plain_feeds(self):
        url = "https://publisher.example/security/feed.xml"
        self.assertEqual(worker.targeted_source_request_url({}, url), url)

    def test_nodebb_adapter_extracts_public_topic_metadata_only(self):
        payload = json.dumps({
            "topics": [{
                "tid": 314,
                "slug": "australian-security-incident",
                "title": "Australian organisation reports a ransomware incident",
                "timestampISO": "2026-12-29T10:00:00.000Z",
                "postcount": 14,
                "teaser": "DO NOT RETAIN POST CONTENT",
                "users": [{"username": "private-user"}],
            }]
        }).encode()
        endpoint = "https://forum.example/api/recent"
        records = worker.nodebb_topic_items(payload, endpoint)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["url"], "https://forum.example/topic/314/australian-security-incident")
        self.assertEqual(records[0]["reference"], "nodebb-topic:314")
        self.assertIn("ransomware incident", records[0]["title"])
        self.assertEqual(records[0]["reported_status"], "unverified_claim")
        self.assertEqual(records[0]["confidence"], 20)
        self.assertIsNone(records[0]["incident_date"])
        self.assertNotIn("DO NOT RETAIN", str(records))
        self.assertNotIn("private-user", str(records))
        self.assertNotIn("teaser", str(records))

    def test_nodebb_adapter_rejects_invalid_rows_and_wrong_endpoint(self):
        payload = json.dumps({"topics": [
            {"tid": 1, "slug": "valid-topic", "title": "Valid public notice"},
            {"tid": "0", "slug": "zero", "title": "Invalid ID"},
            {"tid": 2, "slug": "../bad", "title": "Invalid slug"},
            {"tid": 3, "slug": "bad-title", "title": "x" * 241},
        ]}).encode()
        records = worker.nodebb_topic_items(payload, "https://forum.example/api/recent")
        self.assertEqual([item["reference"] for item in records], ["nodebb-topic:1"])
        with self.assertRaises(worker.WorkerError):
            worker.nodebb_topic_items(payload, "https://forum.example/api/users")
        with self.assertRaises(worker.WorkerError):
            worker.nodebb_topic_items(b"[]", "https://forum.example/api/recent")



    def test_source_usefulness_scores_explicit_au_freshness_and_provenance(self):
        assess_source_usefulness = source_quality.assess_source_usefulness
        result = assess_source_usefulness(
            [{
                "source_id": "source-a",
                "source_reference": "incident-123",
                "source_url": "https://publisher.example/incidents/123",
                "title": "Example Ltd reports ransomware incident",
                "country_code": "AU",
                "published": "2026-12-29T10:00:00Z",
                "incident_key": "example-ltd:2026-12-29:ransomware",
            }],
            now="2026-12-30T00:00:00Z",
        )
        item = result["items"][0]
        self.assertEqual(item["australian_relevance"], "explicit_au")
        self.assertEqual(item["freshness"], "fresh")
        self.assertEqual(item["reference_quality"], "strong")
        self.assertEqual(item["corroboration"], "single_source")
        self.assertGreaterEqual(item["score"], 50)

    def test_source_usefulness_does_not_infer_australian_relevance_from_name(self):
        assess_source_usefulness = source_quality.assess_source_usefulness
        result = assess_source_usefulness(
            [{
                "source_id": "source-a",
                "source_reference": "incident-123",
                "source_url": "https://publisher.example/incidents/123",
                "title": "Australian Example Ltd reports incident",
                "published": "2026-12-29T10:00:00Z",
            }],
            now="2026-12-30T00:00:00Z",
        )
        self.assertEqual(result["items"][0]["australian_relevance"], "unconfirmed")
        self.assertNotEqual(result["items"][0]["australian_relevance"], "explicit_au")

    def test_source_usefulness_identifies_independent_corroboration_and_duplicates(self):
        assess_source_usefulness = source_quality.assess_source_usefulness
        base = {
            "source_reference": "incident-123",
            "source_url": "https://publisher.example/incidents/123",
            "title": "Example Ltd reports ransomware incident",
            "country_code": "AU",
            "published": "2026-12-29T10:00:00Z",
            "incident_key": "example-ltd:2026-12-29:ransomware",
        }
        result = assess_source_usefulness(
            [{**base, "source_id": "source-a"},
             {**base, "source_id": "source-b"},
             {**base, "source_id": "source-a"}],
            now="2026-12-30T00:00:00Z",
        )
        self.assertEqual(result["items"][0]["corroboration"], "multi_source")
        self.assertEqual(result["items"][1]["corroboration"], "multi_source")
        self.assertTrue(result["items"][2]["duplicate"])
        self.assertEqual(result["summary"]["independently_corroborated"], 2)
        self.assertEqual(result["summary"]["duplicates"], 1)

    def test_source_usefulness_handles_stale_missing_and_future_dates(self):
        assess_source_usefulness = source_quality.assess_source_usefulness
        observations = [
            {"source_id": "old", "published": "2026-10-01T00:00:00Z"},
            {"source_id": "missing"},
            {"source_id": "future", "published": "2027-01-10T00:00:00Z"},
        ]
        result = assess_source_usefulness(observations, now="2026-12-30T00:00:00Z")
        self.assertEqual([x["freshness"] for x in result["items"]],
                         ["stale", "unknown", "unknown"])

    def test_source_usefulness_rejects_invalid_input_without_crashing(self):
        assess_source_usefulness = source_quality.assess_source_usefulness
        result = assess_source_usefulness(
            [None, {"source_id": "", "source_url": "javascript:alert(1)"}],
            now="2026-12-30T00:00:00Z",
        )
        self.assertEqual(len(result["items"]), 2)
        self.assertEqual(result["items"][0]["reference_quality"], "weak")
        self.assertEqual(result["items"][1]["reference_quality"], "weak")


    def test_source_usefulness_synthetic_dataset_regression(self):
        fixture_path = ROOT / "apps" / "cloudflare" / "tests" / "fixtures" / "source_usefulness_synthetic.json"
        fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
        expected = fixture["expected"]
        result = source_quality.assess_source_usefulness(
            fixture["observations"], now=fixture["now"]
        )
        self.assertEqual(result["summary"]["observations"], expected["observations"])
        self.assertEqual(result["summary"]["explicit_au"], expected["explicit_au"])
        self.assertEqual(result["summary"]["fresh"], expected["fresh"])
        self.assertEqual(
            result["summary"]["independently_corroborated"],
            expected["independently_corroborated"],
        )
        self.assertEqual(result["summary"]["duplicates"], expected["duplicates"])
        items = result["items"]
        self.assertEqual(items[0]["corroboration"], expected["first_two_corroboration"])
        self.assertEqual(items[1]["corroboration"], expected["first_two_corroboration"])
        self.assertEqual(items[2]["duplicate"], expected["third_duplicate"])
        self.assertEqual(items[3]["australian_relevance"], expected["forum_au_relevance"])
        self.assertEqual(items[4]["freshness"], expected["old_freshness"])
        self.assertEqual(items[5]["freshness"], expected["future_freshness"])
        self.assertEqual(items[6]["reference_quality"], expected["unreferenced_reference_quality"])
        self.assertEqual(items[7]["australian_relevance"], expected["international_au_relevance"])


if __name__ == "__main__":
    unittest.main()
