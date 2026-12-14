from datetime import datetime, timedelta, timezone

TOKEN="review-token-"+"x"*40

def auth(worker):
    worker.env.EI_EXPOSURE_REVIEW_TOKEN=TOKEN
    return {"Authorization":f"Bearer {TOKEN}"}

def candidate():
    return {"source_id":"ransomlook-public","source_family":"ransomware_dls",
            "source_reference":"ransomlook:"+"a"*64,
            "source_url":"https://www.ransomlook.io/",
            "publisher_label":"Example Manufacturing","publisher_actor":"Claimed Group",
            "published_at":"2026-12-14T01:00:00+11:00","submitted_by":"ransomlook-poller","consent_confirmed":False}

def test_candidate_intake_is_not_a_claim_and_requires_review(worker):
    headers=auth(worker)
    response=worker.client.post("/internal/v1/exposure-review/candidates",json=candidate(),headers=headers)
    assert response.status_code==200,response.text
    assert response.json()["review_status"]=="pending"
    assert worker.db.scalar("SELECT COUNT(*) FROM exposure_claims")==0
    listed=worker.client.get("/internal/v1/exposure-review/candidates",headers=headers)
    assert listed.status_code==200 and listed.json()["count"]==1

def test_candidate_rejects_raw_fields_and_non_https_urls(worker):
    headers=auth(worker)
    bad={**candidate(),"raw_log":"not allowed"}
    assert worker.client.post("/internal/v1/exposure-review/candidates",json=bad,headers=headers).status_code==422
    bad={**candidate(),"source_url":"http://example.com"}
    assert worker.client.post("/internal/v1/exposure-review/candidates",json=bad,headers=headers).status_code==422

def test_approval_requires_human_mapped_domain_and_does_not_create_claim(worker):
    headers=auth(worker)
    created=worker.client.post("/internal/v1/exposure-review/candidates",json=candidate(),headers=headers).json()
    path=f"/internal/v1/exposure-review/candidates/{created['candidate_id']}/decision"
    bad={"decision":"approved","reviewer_id":"analyst","reviewer_note":"Verified","organisation":"Example Manufacturing","domains":[]}
    assert worker.client.post(path,json=bad,headers=headers).status_code==422
    good={**bad,"domains":["EXAMPLE.com"]}
    response=worker.client.post(path,json=good,headers=headers)
    assert response.status_code==200,response.text
    assert response.json()["claim_created"] is False
    row=worker.db.conn.execute("SELECT organisation,reviewed_domains_json FROM exposure_review_candidates").fetchone()
    assert row[0]=="Example Manufacturing" and row[1]=='["example.com"]'
    assert worker.db.scalar("SELECT COUNT(*) FROM exposure_claims")==0

def test_review_decision_is_one_way(worker):
    headers=auth(worker)
    created=worker.client.post("/internal/v1/exposure-review/candidates",json=candidate(),headers=headers).json()
    path=f"/internal/v1/exposure-review/candidates/{created['candidate_id']}/decision"
    decision={"decision":"rejected","reviewer_id":"analyst","reviewer_note":"Unsubstantiated","organisation":None,"domains":[]}
    assert worker.client.post(path,json=decision,headers=headers).status_code==200
    # Repeating the same decision must still conflict; it is not an idempotent update.
    assert worker.client.post(path,json=decision,headers=headers).status_code==409
    # A different decision must not be able to overwrite the original review.
    changed={**decision,"decision":"approved","organisation":"Example Manufacturing","domains":["example.com"]}
    assert worker.client.post(path,json=changed,headers=headers).status_code==409
    row=worker.db.conn.execute(
        "SELECT review_status FROM exposure_review_candidates WHERE candidate_id=?",
        (created["candidate_id"],)
    ).fetchone()
    assert row[0]=="rejected"

def test_telegram_reference_requires_explicit_user_consent_and_public_permalink(worker):
    headers=auth(worker)
    payload={**candidate(),"source_id":"telegram-user-reference","source_family":"public_telegram",
             "source_reference":"telegram:channel:123","source_url":"https://t.me/example/123",
             "submitted_by":"user-submission"}
    assert worker.client.post("/internal/v1/exposure-review/candidates",json=payload,headers=headers).status_code==422
    payload["consent_confirmed"]=True
    accepted=worker.client.post("/internal/v1/exposure-review/candidates",json=payload,headers=headers)
    assert accepted.status_code==200,accepted.text
    row=worker.db.conn.execute("SELECT consent_confirmed FROM exposure_review_candidates WHERE source_id=?",
                               ("telegram-user-reference",)).fetchone()
    assert row[0]==1

def test_review_queue_filters_and_paginates_stably(worker):
    headers=auth(worker)
    first={**candidate(),"source_reference":"ransomlook:first"}
    second={**candidate(),"source_reference":"ransomlook:second"}
    other={**candidate(),"source_id":"another-source","source_reference":"other:third"}
    for payload in (first,second,other):
        response=worker.client.post("/internal/v1/exposure-review/candidates",json=payload,headers=headers)
        assert response.status_code==200,response.text

    page1=worker.client.get(
        "/internal/v1/exposure-review/candidates?status=all&source_id=ransomlook-public&limit=1&offset=0",
        headers=headers,
    )
    assert page1.status_code==200,page1.text
    data1=page1.json()
    assert data1["count"]==1 and data1["total"]==2 and data1["has_more"] is True
    page2=worker.client.get(
        "/internal/v1/exposure-review/candidates?status=all&source_id=ransomlook-public&limit=1&offset=1",
        headers=headers,
    )
    assert page2.status_code==200,page2.text
    data2=page2.json()
    assert data2["count"]==1 and data2["total"]==2 and data2["has_more"] is False
    assert data1["candidates"][0]["candidate_id"] != data2["candidates"][0]["candidate_id"]

    pending=worker.client.get(
        "/internal/v1/exposure-review/candidates?status=pending&limit=10",
        headers=headers,
    )
    assert pending.json()["total"]==3
    invalid=worker.client.get(
        "/internal/v1/exposure-review/candidates?source_id=Bad%20ID",
        headers=headers,
    )
    assert invalid.status_code==422
