
import re
import ipaddress
import urllib.parse


URGENT = [
    "urgent", "immediately", "within 24 hours", "account blocked",
    "blocked today", "account suspended", "suspended", "verify now",
    "last warning", "act now", "expires today", "final notice",
    "will be blocked", "will be suspended", "limited time"
]

CREDENTIALS = [
    "otp", "password", "upi pin", "cvv", "card number",
    "login details", "bank details", "verification code",
    "one time password", "security code"
]

PAYMENT = [
    "send money", "pay now", "collect request", "upi request",
    "refund fee", "processing fee", "deposit", "transfer money",
    "registration fee", "pay", "payment", "transaction"
]

IMPERSONATION = [
    "customer care", "bank officer", "police", "income tax",
    "courier", "electricity department", "kyc", "sbi",
    "bank account", "rbi", "government", "official account"
]

PRIZE = [
    "won", "winner", "congratulations", "lottery",
    "lucky draw", "cash prize", "reward", "gift",
    "prize money", "selected as winner", "claim your prize"
]

ADVANCE_FEE = [
    "processing fee", "claim fee", "release fee",
    "delivery fee", "activation fee", "pay to receive",
    "fee to claim", "advance payment", "pay registration fee"
]

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl",
    "is.gd", "cutt.ly", "rb.gy"
}

SUSPICIOUS_TLDS = {
    ".top", ".xyz", ".click", ".work",
    ".buzz", ".support", ".loan"
}


def contains_any(text, words):
    return [word for word in words if word in text]


def analyze_text(text: str):
    t = text.lower()
    findings = []
    score = 0

    groups = [
        (URGENT, 18, "Urgency or pressure tactics", "medium"),
        (CREDENTIALS, 28, "Request for sensitive credentials", "high"),
        (PAYMENT, 18, "Unusual payment or money request", "high"),
        (IMPERSONATION, 18, "Possible brand or authority impersonation", "medium"),
        (PRIZE, 20, "Prize or lottery scam indicators", "high"),
        (ADVANCE_FEE, 25, "Advance-fee fraud indicators", "high")
    ]

    for words, points, label, severity in groups:
        hits = contains_any(t, words)

        if hits:
            score += points + min(8, 2 * (len(hits) - 1))

            findings.append({
                "title": label,
                "detail": "Matched indicators: " + ", ".join(hits[:5]),
                "severity": severity
            })

    # Detect URLs in messages
    urls = re.findall(
        r"(?:https?://|www\.)[^\s<>\]\[()]+",
        text,
        re.I
    )

    if urls:
        score += 12

        findings.append({
            "title": "Link included in message",
            "detail": f"Found {len(urls)} URL(s). Verify each destination independently.",
            "severity": "medium"
        })

    # Detect numeric codes near OTP or sharing language
    if re.search(r"\b\d{4,8}\b", text) and any(
        x in t for x in ["otp", "code", "share", "verification"]
    ):
        score += 15

        findings.append({
            "title": "Possible one-time code exposure",
            "detail": "A numeric code appears near language about sharing or verification.",
            "severity": "high"
        })

    # Detect large monetary amounts
    if re.search(r"(₹|rs\.?|inr)\s?[\d,]+", t):
        if any(x in t for x in ["won", "prize", "reward", "lottery", "claim"]):
            score += 10

            findings.append({
                "title": "Monetary reward claim",
                "detail": "A money amount appears alongside prize or reward language.",
                "severity": "medium"
            })

    if not findings:
        findings.append({
            "title": "No strong scam indicators detected",
            "detail": "This heuristic scan did not find common warning phrases. This does not prove the content is safe.",
            "severity": "info"
        })

    return build_result(
        score,
        findings,
        "Never share OTPs, UPI PINs, passwords or CVV. Verify requests using an official app or phone number you find independently."
    )


def analyze_url(value: str):
    raw = value.strip()

    if not re.match(r"^https?://", raw, re.I):
        raw = "https://" + raw

    findings = []
    score = 0

    try:
        p = urllib.parse.urlparse(raw)
        host = (p.hostname or "").lower()

        if not host:
            raise ValueError("Missing hostname")

        try:
            ipaddress.ip_address(host)
            is_ip = True
        except ValueError:
            is_ip = False

        if p.scheme != "https":
            score += 12
            findings.append({
                "title": "No HTTPS encryption",
                "detail": "The URL uses HTTP or an unrecognised scheme.",
                "severity": "medium"
            })

        if is_ip:
            score += 25
            findings.append({
                "title": "IP address used as destination",
                "detail": "Verify the destination carefully before visiting.",
                "severity": "high"
            })

        if host in SHORTENERS:
            score += 18
            findings.append({
                "title": "URL shortener detected",
                "detail": "The final destination is hidden. Expand and verify it before visiting.",
                "severity": "medium"
            })

        if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
            score += 18
            findings.append({
                "title": "Higher-risk domain ending",
                "detail": "This domain ending is sometimes abused. It is not proof of fraud.",
                "severity": "medium"
            })

        if "xn--" in host:
            score += 20
            findings.append({
                "title": "Internationalised domain encoding",
                "detail": "Check carefully for lookalike characters.",
                "severity": "high"
            })

        if host.count("-") >= 3:
            score += 8
            findings.append({
                "title": "Many hyphens in hostname",
                "detail": "Check whether the domain imitates a known organisation.",
                "severity": "low"
            })

        if len(host) > 45:
            score += 8
            findings.append({
                "title": "Unusually long hostname",
                "detail": "Long hostnames can make impersonation harder to spot.",
                "severity": "low"
            })

        if p.username or p.password:
            score += 25
            findings.append({
                "title": "Credentials embedded in URL",
                "detail": "The URL contains a username or password component.",
                "severity": "high"
            })

        if re.search(r"(login|verify|secure|update|bank|kyc|wallet|payment)", host):
            score += 8
            findings.append({
                "title": "Sensitive-service wording in domain",
                "detail": "The hostname contains terms often used in login or payment lures.",
                "severity": "low"
            })

        if not findings:
            findings.append({
                "title": "No obvious URL red flags",
                "detail": "Basic structural checks found no strong warning signs. This is not a reputation or malware check.",
                "severity": "info"
            })

    except Exception as e:
        score = 55
        findings.append({
            "title": "URL could not be parsed",
            "detail": str(e),
            "severity": "medium"
        })

    return build_result(
        score,
        findings,
        "Do not enter credentials or payment details unless you independently confirm the domain. Use official apps or saved bookmarks."
    )


def build_result(score, findings, recommendation):
    score = max(0, min(100, int(score)))

    level = (
        "High" if score >= 60
        else "Medium" if score >= 30
        else "Low"
    )

    verdict = (
        "Likely suspicious" if score >= 60
        else "Needs caution" if score >= 30
        else "No strong indicators found"
    )

    return {
        "risk_score": score,
        "risk_level": level,
        "verdict": verdict,
        "findings": findings,
        "recommendation": recommendation,
        "disclaimer": (
            "This is an assistive heuristic assessment, not a guarantee "
            "or a formal security verdict. A low score does not mean an item is safe."
        )
    }
