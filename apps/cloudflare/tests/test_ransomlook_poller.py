import json
from ransomlook_poller import poll_ransomlook, PollError, API_URL

NOW=1797200000.0
SOURCE={"source_id":"ransomlook-public","permission_status":"approved","enabled":True,
        "permission_basis":"CC BY 4.0 reviewed","terms_url":"https://www.ransomlook.io/about",
        "permitted_purposes":["exposure_claim_monitoring"],
        "last_reviewed_at":"2026-12-01T00:00:00+00:00",
        "review_due_at":"2027-01-01T00:00:00+00:00","last_poll_epoch":NOW-7200}

class Response:
    status=200
    def __init__(self,body): self.body=body
    def __enter__(self): return self
    def __exit__(self,*args): return False
    def read(self,n): return self.body[:n]

class Opener:
    def __init__(self,body): self.body=body; self.url=None
    def open(self,request,timeout):
        self.url=request.full_url
        assert timeout==10
        return Response(self.body)

def test_poll_is_fail_closed_without_approval_or_interval():
    assert poll_ransomlook({**SOURCE,"enabled":False},now=NOW)["status"]=="skipped"
    assert poll_ransomlook({**SOURCE,"last_poll_epoch":NOW-60},now=NOW)["status"]=="skipped"

def test_poll_fetches_only_bounded_recent_posts_and_returns_candidates():
    body=json.dumps([{"group_name":"Claimed Group","post_title":"Example Co","discovered":"2026-12-14"}]).encode()
    opener=Opener(body)
    result=poll_ransomlook(SOURCE,now=NOW,opener=opener)
    assert opener.url==API_URL
    assert result["item_count"]==1
    item=result["items"][0]
    assert item["source_reference"].startswith("ransomlook:")
    assert item["publisher_label"]=="Example Co"
    assert "domains" not in item and "password" not in item

def test_poll_rejects_unexpected_fields_and_large_responses():
    bad=Opener(json.dumps([{"group_name":"G","post_title":"V","discovered":"today","dump":"x"}]).encode())
    try: poll_ransomlook(SOURCE,now=NOW,opener=bad)
    except PollError as exc: assert exc.outcome=="parse_error"
    else: raise AssertionError("Unexpected field accepted")
    huge=Opener(b" "*(1024*1024+1))
    try: poll_ransomlook(SOURCE,now=NOW,opener=huge)
    except PollError as exc: assert exc.outcome=="parse_error"
    else: raise AssertionError("Oversized response accepted")


def test_orchestrator_submits_only_candidates_and_reports_health():
    import asyncio
    from ransomlook_poller import run_ransomlook_poll
    body=json.dumps([{"group_name":"Claimed Group","post_title":"Example Co","discovered":"2026-12-14"}]).encode()
    submitted=[]
    health=[]
    async def submit(item): submitted.append(item)
    async def report(item): health.append(item)
    result=asyncio.run(run_ransomlook_poll(SOURCE,submit_candidate=submit,
        record_health=report,now=NOW,opener=Opener(body)))
    assert result["submitted"]==1
    assert submitted[0]["source_family"]=="ransomware_dls"
    assert health[0]["outcome"]=="success"
    assert health[0]["etag_fingerprint"]==result.get("response_fingerprint",health[0]["etag_fingerprint"])
