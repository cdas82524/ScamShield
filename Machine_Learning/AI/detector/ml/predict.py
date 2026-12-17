import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

import joblib

from .preprocessing import detect_language


LABELS = {0: "Safe / Likely Genuine", 1: "Suspicious", 2: "Potential Scam"}

HIGH_RISK_PATTERNS = {
    "OTP theft": [r"\botp\b.{0,35}(?:share|tell|send|verify|bata|बत|द|भेज)", r"(?:otp|ओ\s*टी\s*पी).{0,30}(?:बता|भेज|साझा|बताइए)"],
    "UPI PIN request": [r"\bupi\s*pin\b.{0,45}(?:enter|share|tell|receive|refund|प्राप्त|डाल|बत)", r"(?:upi|यूपीआई).{0,20}(?:पिन).{0,35}(?:डाल|बत|भेज)"],
    "Threatening payment demand": [r"digital arrest", r"\bpolice\b.{0,40}(?:transfer|pay|arrest)", r"(?:account|connection).{0,35}(?:block|suspend|disconnect|कट जाएगा|बंद हो जाएगा).{0,50}(?:pay|click|update|transfer|आज|तुरंत)", r"डिजिटल अरेस्ट", r"बिजली.{0,25}कट जाएगा"],
    "Remote access request": [r"(?:install|download).{0,35}(?:anydesk|teamviewer|remote access|screen.?share)", r"(?:anydesk|teamviewer).{0,35}(?:install|code|access)"],
    "Urgent money transfer": [r"(?:transfer|send|pay).{0,40}(?:immediately|urgent|now|account|safe account)", r"(?:तुरंत|अभी).{0,25}(?:पैसे|रुपये).{0,20}(?:भेज|ट्रांसफर)"],
}

SUSPICIOUS_PATTERNS = {
    "KYC pressure": [r"\bkyc\b.{0,50}(?:expire|update|block|suspend|today|immediately|करना जरूरी|अपडेट)", r"(?:kyc|केवाईसी).{0,35}(?:update|जरूरी|करना|expire|खत्म)"],
    "Reward or cashback bait": [r"(?:cashback|reward|prize|won|claim).{0,50}(?:pay|fee|claim|click|pending|cashback)", r"(?:cashback|इनाम|कैशबैक).{0,40}(?:pending|claim|जीत|पाने|लिंक)"],
    "Suspicious link": [r"https?://|www\.|bit\.ly|tinyurl|t\.co"],
    "Impersonation": [r"(?:customer care|bank representative|from your bank|customer support)", r"(?:customer care|बैंक अधिकारी|कस्टमर केयर).{0,35}(?:बोल|representative|से बोल)"],
    "Urgency or account threat": [r"(?:immediately|within\s+\d+\s+hours|today|urgent|account.{0,15}block|suspend|expire today)", r"(?:आज|तुरंत).{0,25}(?:खाता|अकाउंट|बैंक).{0,25}(?:बंद|ब्लॉक|सस्पेंड)", r"aapka.{0,30}(?:block|band|suspend|ho jayega|ho jayegi)"],
    "Collect request or payment to receive": [r"(?:collect request|approve.{0,15}request|pay.{0,15}to receive|receive.{0,15}payment.{0,15}pin)", r"(?:payment receive|पैसे पाने).{0,30}(?:pin|पिन|approve|डाल)"],
    "Click-to-verify phishing": [r"(?:click|tap).{0,35}(?:verify|update|account|login|claim)", r"(?:लिंक|यहाँ).{0,25}(?:खाता|सत्यापित|अपडेट)"],
    "Hindi account-block threat": [r"(?:खाता|अकाउंट).{0,35}(?:बंद|ब्लॉक|सस्पेंड).{0,30}(?:आज|तुरंत|वरना|करने)", r"(?:बैंक|खाता).{0,35}(?:ब्लॉक|बंद).{0,30}(?:करना|होगा|जाएगा)"],
}

GENUINE_CONTEXT = [
    r"(?:debited|credited|withdrawn|spent)\s+(?:inr|rs\.?|₹)?\s*[\d,]+",
    r"(?:upi transaction|transaction successful|payment received).{0,50}(?:ref|reference|txn|ending|from|to)",
    r"(?:your account was credited|your account was debited).{0,30}(?:no action|do not reply|txn|transaction)",
]


@lru_cache(maxsize=1)
def _load_model():
    model_path = Path(__file__).with_name("scam_model.pkl")
    if not model_path.exists():
        return None
    return joblib.load(model_path)


def _find_matches(text, pattern_map):
    matched = []
    for category, patterns in pattern_map.items():
        for pattern in patterns:
            match = re.search(pattern, text, flags=re.IGNORECASE)
            if match:
                matched.append((category, match.group(0).strip()))
                break
    return matched


def analyze_text(text, detection_type="sms"):
    clean = str(text or "").strip()
    lowered = clean.lower()
    high = _find_matches(lowered, HIGH_RISK_PATTERNS)
    suspicious = _find_matches(lowered, SUSPICIOUS_PATTERNS)
    categories = [name for name, _ in high + suspicious]
    matched = [phrase for _, phrase in high + suspicious]
    if detection_type == "call" and re.search(r"police|government|officer|digital arrest|सरकारी|पुलिस|अधिकारी", lowered):
        if "Impersonation" not in categories:
            categories.append("Possible official impersonation")
            matched.append("official or law-enforcement claim")
        high.append(("Threatening payment demand", "official impersonation claim"))
    score = 45
    score += min(54, 27 * len(high))
    score += min(36, 12 * len(suspicious))
    has_genuine_context = any(re.search(pattern, lowered, re.IGNORECASE) for pattern in GENUINE_CONTEXT)
    has_action_request = bool(re.search(r"click|verify|update|share|tell|send|enter|pay|transfer|install|दब|बत|भेज|डाल|अपडेट", lowered))
    if has_genuine_context and not high and not suspicious and not has_action_request:
        score = 12
    score = min(99, max(5, score))
    if high or score >= 70:
        label = 2
    elif suspicious or score >= 35:
        label = 1
    else:
        label = 0
    model = _load_model()
    if model is not None and label == 0:
        try:
            if int(model.predict([clean])[0]) == 2:
                label = 1
                score = max(score, 55)
                categories.append("ML review signal")
                matched.append("statistical pattern needs manual verification")
        except (ValueError, TypeError, AttributeError):
            pass
    explanation = {
        0: "A recognizable transaction-notification pattern is present, with no detected request to take risky action. Verify through your bank app if anything seems unexpected.",
        1: "This message has limited or ambiguous evidence. Treat it cautiously and verify through an independently opened official app or phone number.",
        2: "Strong scam indicators were found. Do not share credentials, approve payment requests, install remote-access apps, or transfer money based on this message.",
    }[label]
    if "ML review signal" in categories:
        explanation += " A text model also found a pattern worth reviewing; this is not calibrated confidence or proof of fraud."
    return {
        "label": label,
        "label_name": LABELS[label],
        "risk_score": score,
        "language": detect_language(clean),
        "category": ", ".join(dict.fromkeys(categories)) or "No specific pattern detected",
        "phrases": list(dict.fromkeys(matched)),
        "explanation": explanation,
        "recommendations": [
            "Never share an OTP, UPI PIN, password, or screen-sharing code.",
            "A UPI PIN is used to send money; it is not required to receive money.",
            "Verify requests using the official bank app or a number printed on your card.",
        ],
    }


SUSPICIOUS_TLDS = {"xyz", "top", "click", "work", "rest", "zip", "mov", "gq", "tk", "shop"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "rb.gy", "cutt.ly", "is.gd", "goo.gl"}
BRANDS = {"sbi", "hdfc", "icici", "axis", "paytm", "phonepe", "gpay", "googlepay", "npci"}


def analyze_url(value):
    raw = value.strip()
    candidate = raw if "://" in raw else f"https://{raw}"
    try:
        parsed = urlsplit(candidate)
        host = (parsed.hostname or "").lower().rstrip(".")
    except ValueError:
        host = ""
        parsed = urlsplit("")
    flags = []
    try:
        import ipaddress
        ipaddress.ip_address(host)
        flags.append("IP address used as domain")
    except ValueError:
        pass
    parts = host.split(".") if host else []
    if len(parts) >= 4:
        flags.append("Excessive subdomains")
    if parts and parts[-1] in SUSPICIOUS_TLDS:
        flags.append("Unusual or high-risk domain extension")
    if host in SHORTENERS:
        flags.append("URL shortening service hides the destination")
    if any(brand in host.replace("-", "") for brand in BRANDS) and not any(host == brand + suffix for brand in BRANDS for suffix in (".com", ".in", ".co.in", ".org")):
        if any(brand in host for brand in BRANDS):
            flags.append("Brand name embedded in an unverified domain")
    if re.search(r"@|%40|xn--|\\|[\u200b-\u200f]", raw, re.IGNORECASE):
        flags.append("Unusual or potentially deceptive characters")
    if parsed.username or parsed.password:
        flags.append("Credentials embedded in URL")
    if len(raw) > 120 or len(re.findall(r"[?&=]", raw)) > 8:
        flags.append("Unusually complex URL")
    score = min(95, 18 + 24 * len(flags)) if flags else 48
    label = 2 if len(flags) >= 2 else 1
    if not flags:
        label = 1
    result = {
        "label": label,
        "label_name": LABELS[label],
        "risk_score": score,
        "language": "Not applicable",
        "category": ", ".join(flags) or "No obvious URL pattern; destination is unverified",
        "phrases": flags,
        "explanation": "The address was inspected as text only. It was not opened or contacted. A URL that looks ordinary is not guaranteed to be safe.",
        "recommendations": [
            "Do not open links from unsolicited messages; navigate to the official service independently.",
            "Check the registered domain carefully, not just a familiar brand name in a subdomain.",
        ],
    }
    return result