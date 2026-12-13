"""Deterministic risk interpretation for exposure findings.

Pure functions, no I/O and no Cloudflare imports, so the rules are unit-testable.

Input: findings that already passed adapter validation (source, breach date, confidence,
and the *classes* of data exposed, never the data itself).
Output: compound risks, a prioritised action plan with Australian guidance, and an
account map. Every output item names the rule and the evidence that triggered it.

No AI decides anything here. Rules are explicit, ordered and traceable. Guidance text
and links are reviewed content; re-review when `GUIDANCE_REVIEWED` is stale.
"""
from datetime import date, datetime, timezone

GUIDANCE_REVIEWED = "2026-12-13"
METHODOLOGY = (
    "Rules combine the data classes exposed across all matched sources. Findings below "
    f"{70}% match confidence are listed as possible and never drive a risk or an action. "
    "A risk describes what an attacker could do with the exposed data, not proof that "
    "anything has happened to you."
)
MIN_CONFIDENCE = 70
RECENT_DAYS = 365
MAX_CLASSES = 30

# Controlled vocabulary. Adapters map provider labels onto these; unknown labels are dropped.
DATA_CLASSES = frozenset({
    "email_address", "password", "username", "phone_number", "full_name",
    "date_of_birth", "physical_address", "government_id", "drivers_licence",
    "passport", "medicare_number", "tax_file_number", "bank_account",
    "payment_card", "security_questions", "ip_address", "employment",
    "family_details", "health", "session_token", "device_info",
})
GOV_ID_CLASSES = ("government_id", "drivers_licence", "passport", "medicare_number", "tax_file_number")
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

LINKS = {
    "idcare": {"label": "IDCARE (free identity and cyber support)", "url": "https://www.idcare.org"},
    "acsc": {"label": "Australian Cyber Security Centre, including ReportCyber", "url": "https://www.cyber.gov.au"},
    "equifax": {"label": "Equifax Australia", "url": "https://www.equifax.com.au"},
    "experian": {"label": "Experian Australia", "url": "https://www.experian.com.au"},
    "illion": {"label": "illion", "url": "https://www.illion.com.au"},
    "services_au": {"label": "Services Australia (Medicare)", "url": "https://www.servicesaustralia.gov.au"},
    "mygov": {"label": "myGov", "url": "https://my.gov.au"},
    "passports": {"label": "Australian Passport Office", "url": "https://www.passports.gov.au"},
    "ato": {"label": "Australian Taxation Office", "url": "https://www.ato.gov.au"},
}
CREDIT_BUREAUS = ["equifax", "experian", "illion"]


def normalise_data_classes(values) -> list[str]:
    """Keep only known classes, de-duplicated and sorted. Never raises."""
    if not isinstance(values, (list, tuple)):
        return []
    return sorted({v for v in values if isinstance(v, str) and v in DATA_CLASSES})[:MAX_CLASSES]


def _parse_date(value):
    if not value:
        return None
    try:
        return date.fromisoformat(str(value)[:10])
    except ValueError:
        return None


class _Breach:
    """One matched source record, reduced to what the rules need."""

    def __init__(self, finding: dict, today: date):
        self.name = finding.get("source_name") or "Unknown source"
        self.reference = finding.get("source_reference") or ""
        self.confidence = int(finding.get("confidence") or 0)
        self.classes = set(normalise_data_classes(finding.get("data_classes")))
        self.date = _parse_date(finding.get("breach_date"))
        self.synthetic = finding.get("source_type") == "synthetic"
        self.recent = bool(self.date and (today - self.date).days <= RECENT_DAYS)
        self.eligible = self.confidence >= MIN_CONFIDENCE

    @property
    def key(self):
        return (self.name, self.reference)


def _risk(rule_id, title, severity, explanation, basis, breaches, extra=None):
    contributing = [b for b in breaches if b.classes & set(basis)]
    risk = {
        "id": rule_id, "title": title, "severity": severity,
        "explanation": explanation, "basis": sorted(basis),
        "sources": sorted({b.name for b in contributing}),
        "synthetic": bool(contributing) and all(b.synthetic for b in contributing),
    }
    if extra:
        risk.update(extra)
    return risk


def _risks(breaches, classes):
    risks = []
    password_breaches = {b.key for b in breaches if "password" in b.classes}
    any_recent_password = any(b.recent for b in breaches if "password" in b.classes)
    gov = [c for c in GOV_ID_CLASSES if c in classes]

    if classes & {"session_token", "device_info"}:
        risks.append(_risk(
            "device_or_session_compromise", "Device or session compromise signal", "critical",
            "A source reports session or device data. This is the pattern left by "
            "information-stealing malware, which can let someone sign in as you without your "
            "password. It is a signal to act on, not proof that a device is infected today.",
            classes & {"session_token", "device_info"}, breaches))
    if {"full_name", "date_of_birth", "physical_address"} <= classes:
        risks.append(_risk(
            "identity_fraud_kit", "Enough details together to attempt identity fraud",
            "critical" if gov else "high",
            "Your name, date of birth and address appear across the sources"
            + (", together with a government identifier" if gov else "")
            + ". That combination is what many applications and account-recovery checks ask for.",
            {"full_name", "date_of_birth", "physical_address"} | set(gov), breaches))
    if gov:
        risks.append(_risk(
            "government_id_exposed", "Government identifier exposed", "high",
            "A document or identifier number can be reused for fraud until it is replaced or "
            "monitored. Which steps apply depends on the document.",
            set(gov), breaches))
    if "phone_number" in classes and "date_of_birth" in classes and classes & {"email_address", "full_name"}:
        risks.append(_risk(
            "sim_swap_takeover", "Phone number plus personal details: SIM-swap and recovery-scam risk",
            "high",
            "Your phone number appears alongside details a carrier or service may use to verify "
            "you. Attackers use that mix to take over a phone number and then reset passwords.",
            {"phone_number", "date_of_birth", "email_address", "full_name"} & classes, breaches))
    if len(password_breaches) >= 2:
        risks.append(_risk(
            "password_reuse_likely", "Passwords exposed in more than one source", "high",
            "Passwords (possibly stored as hashes) were exposed in at least two separate sources. "
            "If you reused a password, one exposure can open other accounts.",
            {"password"}, breaches, {"recent": any_recent_password}))
    elif password_breaches:
        risks.append(_risk(
            "password_exposed", "Password exposed", "high" if any_recent_password else "medium",
            "A password (possibly stored as a hash) was exposed. Treat it as known to others, "
            "and as a risk to any account where you used the same one.",
            {"password"}, breaches, {"recent": any_recent_password}))
    if classes & {"payment_card", "bank_account"}:
        risks.append(_risk(
            "financial_details_exposed", "Payment or bank details exposed", "high",
            "Card or bank details were exposed. Misuse is usually caught fastest by your "
            "bank, which can replace cards and watch the account.",
            classes & {"payment_card", "bank_account"}, breaches))
    if ("physical_address" in classes and classes & {"family_details", "employment"}) or (
        {"phone_number", "email_address", "full_name"} <= classes
    ):
        risks.append(_risk(
            "targeted_scam", "Detail rich enough for convincing scams and impersonation", "medium",
            "Scammers use real details to sound legitimate. Expect more believable calls, texts "
            "and emails, including ones that appear to come from services you actually use.",
            classes & {"physical_address", "family_details", "employment", "phone_number",
                       "email_address", "full_name"}, breaches))
    if "health" in classes:
        risks.append(_risk(
            "sensitive_health_data", "Health information exposed", "medium",
            "Health information cannot be replaced like a password. The main risks are "
            "targeted scams and unwanted disclosure.", {"health"}, breaches))
    return risks


def _action(action_id, priority, title, why, steps, link_keys, triggered_by, synthetic):
    return {
        "id": action_id, "priority": priority, "title": title, "why": why, "steps": steps,
        "links": [LINKS[k] for k in link_keys], "triggered_by": sorted(set(triggered_by)),
        "synthetic": synthetic,
    }


# risk id -> list of (action id, priority fn, title, why, steps, link keys)
def _actions(risks):
    by_id = {r["id"]: r for r in risks}
    acts = {}

    def add(action_id, priority, title, why, steps, links, risk_id):
        syn = by_id[risk_id]["synthetic"]
        if action_id in acts:
            a = acts[action_id]
            a["priority"] = min(a["priority"], priority)
            a["triggered_by"] = sorted(set(a["triggered_by"]) | {risk_id})
            a["synthetic"] = a["synthetic"] and syn
            return
        acts[action_id] = _action(action_id, priority, title, why, steps, links, [risk_id], syn)

    if "device_or_session_compromise" in by_id:
        add("secure_device", 1, "Clean your device, then sign out everywhere",
            "Stolen sessions and passwords keep working until you end them, and changing a "
            "password on an infected device can hand the new one over.",
            ["Run a full security scan on the device you use most, or reset it if you are unsure.",
             "From a clean device, change the password on your email first, then banking and other important accounts.",
             "In each account's security settings, sign out all sessions and remove devices you do not recognise."],
            ["acsc"], "device_or_session_compromise")
    if "sim_swap_takeover" in by_id:
        add("lock_phone_number", 1, "Lock down your mobile number",
            "If someone moves your number to their SIM they receive your login codes.",
            ["Contact your mobile provider and ask for a port-out or SIM-change lock and an account PIN.",
             "Where a service offers it, use a passkey or authenticator app instead of SMS codes.",
             "Treat any unexpected loss of mobile signal as urgent and call your provider from another phone."],
            [], "sim_swap_takeover")
    if "identity_fraud_kit" in by_id:
        add("credit_ban", 1, "Place a credit ban and consider IDCARE",
            "A credit ban stops lenders from accessing your credit report, which makes new credit "
            "in your name harder to obtain.",
            ["Ask each credit reporting body for a ban. It is free and lasts 21 days, and can be extended.",
             "Do not forget to extend it if the risk continues.",
             "IDCARE can walk you through next steps at no cost."],
            CREDIT_BUREAUS + ["idcare"], "identity_fraud_kit")
    if "government_id_exposed" in by_id:
        classes = set(by_id["government_id_exposed"]["basis"])
        if classes & {"drivers_licence"}:
            add("replace_licence", 1, "Ask about replacing your driver licence",
                "A licence number and card can be used as proof of identity until replaced.",
                ["Contact your state or territory driver licensing agency and explain the exposure.",
                 "Ask whether the licence and card numbers can be replaced."],
                [], "government_id_exposed")
        if classes & {"passport"}:
            add("replace_passport", 1, "Report and replace an exposed passport",
                "An exposed passport can be used to impersonate you.",
                ["Contact the Australian Passport Office to report it and ask about cancelling and replacing it."],
                ["passports"], "government_id_exposed")
        if classes & {"medicare_number"}:
            add("replace_medicare", 1, "Contact Services Australia about your Medicare card",
                "Medicare details can be used for fraud and to build a convincing identity.",
                ["Sign in to myGov or contact Services Australia and ask about replacing the card.",
                 "Turn on multi-factor authentication for your myGov account."],
                ["services_au", "mygov"], "government_id_exposed")
        if classes & {"tax_file_number"}:
            add("protect_tfn", 1, "Contact the ATO about your tax file number",
                "A tax file number can be used to lodge false returns or open accounts.",
                ["Contact the ATO to report the exposure and ask about extra protection on your record.",
                 "Check your myGov linked services for anything you do not recognise."],
                ["ato", "mygov"], "government_id_exposed")
        if classes & {"government_id"}:
            add("identify_government_id", 2, "Find out which identity document was exposed",
                "The source reports a government identifier without saying which.",
                ["Check the source's own breach notice for the document type.",
                 "Then follow the steps for that document: contact the issuing agency."],
                ["idcare"], "government_id_exposed")
    if "financial_details_exposed" in by_id:
        add("contact_bank", 1, "Tell your bank and watch your accounts",
            "Banks can block and replace cards and are best placed to spot misuse.",
            ["Call the number on the back of your card, or use your bank's app, rather than a link in a message.",
             "Turn on transaction alerts and review recent activity."],
            [], "financial_details_exposed")
    if "password_reuse_likely" in by_id:
        add("change_reused_passwords", 1, "Change reused passwords, starting with email",
            "A reused password turns one exposure into many.",
            ["Change the password on your email account first, because it resets everything else.",
             "Then change it anywhere you used the same or a similar password.",
             "Use a password manager so every account has a unique one."],
            ["acsc"], "password_reuse_likely")
    if "password_exposed" in by_id:
        recent = by_id["password_exposed"].get("recent")
        add("change_exposed_password", 1 if recent else 2, "Change the exposed password",
            "Exposed passwords are tried against other services.",
            ["Change it on the affected service and anywhere you reused it.",
             "Turn on multi-factor authentication, preferably a passkey."],
            ["acsc"], "password_exposed")
    if "targeted_scam" in by_id:
        add("scam_vigilance", 2, "Expect convincing scams and verify before acting",
            "Real details make scam messages believable.",
            ["Do not act on a call, text or email that creates urgency. Contact the organisation using a number you already trust.",
             "Report scams and cybercrime to ReportCyber, and call IDCARE if you have shared details."],
            ["acsc", "idcare"], "targeted_scam")
    if "sensitive_health_data" in by_id:
        add("health_data_care", 3, "Be cautious about messages mentioning your health",
            "Health details are used in targeted scams.",
            ["Be wary of unexpected contact about treatments, results or insurance.",
             "Ask the provider named in the source what they are doing about the exposure."],
            [], "sensitive_health_data")
    return sorted(acts.values(), key=lambda a: (a["priority"], a["id"]))


def _accounts(all_breaches):
    rows = []
    for b in all_breaches:
        rows.append({
            "service": b.name, "breach_date": b.date.isoformat() if b.date else None,
            "data_classes": sorted(b.classes), "confidence": b.confidence,
            "status": "matched" if b.eligible else "possible",
            "synthetic": b.synthetic,
            "next_step": ("Change the password and turn on multi-factor authentication "
                          "or a passkey for this service." if b.eligible else
                          "Low confidence: verify before acting. Does not affect your risk summary."),
        })
    rows.sort(key=lambda r: (r["breach_date"] is None, -(date.fromisoformat(r["breach_date"]).toordinal()
                                                         if r["breach_date"] else 0), r["service"]))
    return rows


def interpret(findings, today: date | None = None) -> dict:
    today = today or datetime.now(timezone.utc).date()
    all_breaches = [_Breach(f, today) for f in findings or []]
    eligible = [b for b in all_breaches if b.eligible]
    classes = set().union(*(b.classes for b in eligible)) if eligible else set()
    risks = sorted(_risks(eligible, classes), key=lambda r: (SEVERITY_ORDER[r["severity"]], r["id"]))
    return {
        "version": 1,
        "methodology": METHODOLOGY,
        "guidance_reviewed": GUIDANCE_REVIEWED,
        "overall": risks[0]["severity"] if risks else "none",
        "risks": risks,
        "actions": _actions(risks),
        "accounts": _accounts(all_breaches),
        "sources_considered": len(eligible),
        "possible_matches_excluded": len(all_breaches) - len(eligible),
    }
