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
