"""backend/app/engines/email_intelligence.py
Email Intelligence & Cybersecurity Scanner Engine for AgentShield.
Performs zero-trust security analysis on incoming emails:
- Phishing & Social Engineering detection
- Malicious attachment inspection
- Deceptive URL / domain mismatch verification
- Priority classification & Invoice/Financial identification
- AI email summarization with DLP redacting
"""

import re
import urllib.parse
from typing import Dict, Any, List, Optional, Tuple
from .dlp import redact_sensitive_string

# High-risk attachment extensions
HIGH_RISK_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
    ".wsf", ".wsh", ".ps1", ".hta", ".cpl", ".msi", ".jar", ".iso",
    ".img", ".docm", ".xlsm", ".pptm", ".dotm", ".xltm"
}

# Phishing and urgency trigger phrases
PHISHING_KEYWORDS = [
    r"urgent\s+action\s+required",
    r"account\s+(?:suspended|restricted|compromised|locked)",
    r"verify\s+your\s+(?:password|account|identity|credentials)",
    r"security\s+alert:\s+unauthorized\s+access",
    r"immediate\s+wire\s+transfer",
    r"bitcoin\s+or\s+crypto(?:currency)?\s+payment",
    r"failure\s+to\s+respond\s+within\s+\d+\s+hours",
    r"gift\s+cards?\s+purchase",
    r"payroll\s+update\s+required",
    r"tax\s+refund\s+claim",
    r"confidential\s+settlement\s+agreement",
    r"click\s+(?:here|the\s+link\s+below)\s+to\s+(?:confirm|reactivate|verify)",
    r"your\s+password\s+expires\s+today"
]

INVOICE_KEYWORDS = [
    r"\binvoice\b",
    r"\bbill\b",
    r"\breceipt\b",
    r"\bpayment\s+due\b",
    r"\bamount\s+due\b",
    r"\bpurchase\s+order\b",
    r"\bstatement\s+of\s+account\b",
    r"\btax\s+invoice\b",
    r"\border\s+confirmation\b",
    r"\$\s*\d+(?:\.\d{2})?"
]


def extract_urls(text: str) -> List[str]:
    """Extracts all HTTP/HTTPS links from email body text."""
    return re.findall(r"https?://[^\s<>\"'()]+", text or "")


def analyze_email_security(
    sender: str,
    subject: str,
    body_text: str,
    attachments: Optional[List[Dict[str, Any]]] = None
) -> Dict[str, Any]:
    """Inspects email for phishing signals, social engineering, risky links, and attachments.
    Returns risk score (0-100), verdict (SAFE, SUSPICIOUS, PHISHING), and specific flags.
    """
    flags: List[str] = []
    risk_score = 0
    attachments = attachments or []

    combined_text = f"{subject} {body_text}".lower()

    # 1. Check for Urgent/Coercive Phishing Keywords
    triggered_keywords = []
    for pattern in PHISHING_KEYWORDS:
        if re.search(pattern, combined_text, re.IGNORECASE):
            triggered_keywords.append(pattern.replace(r"\s+", " ").replace(r"\b", "").strip("()?:|"))
    if triggered_keywords:
        risk_score += min(45, len(triggered_keywords) * 20)
        flags.append(f"Urgent/Coercive Phishing Language: {', '.join(triggered_keywords[:3])}")

    # 2. Inspect URLs for suspicious patterns
    urls = extract_urls(body_text)
    suspicious_urls = []
    for u in urls:
        try:
            parsed = urllib.parse.urlparse(u)
            host = parsed.netloc.lower()
            # Raw IP host
            if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", host):
                suspicious_urls.append(f"Direct IP link: {host}")
                risk_score += 35
            # Suspicious TLDs
            if any(host.endswith(tld) for tld in [".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".xyz", ".buzz"]):
                suspicious_urls.append(f"High-risk top level domain: {host}")
                risk_score += 25
            # Lookalike brand spoofing in subdomain
            if any(brand in host for brand in ["google", "paypal", "microsoft", "apple", "netflix", "bank", "secure"]):
                if not any(host.endswith(legit) for legit in [".google.com", ".paypal.com", ".microsoft.com", ".apple.com", ".netflix.com"]):
                    suspicious_urls.append(f"Deceptive brand spoofing domain: {host}")
                    risk_score += 45
        except Exception:
            continue

    if suspicious_urls:
        flags.extend(suspicious_urls[:3])

    # 3. Inspect Attachments for executable or macro extensions
    risky_attachments = []
    for att in attachments:
        fname = (att.get("filename") or "").lower()
        for ext in HIGH_RISK_EXTENSIONS:
            if fname.endswith(ext):
                risky_attachments.append(f"{att.get('filename')} ({ext})")
                risk_score += 40
                break
    if risky_attachments:
        flags.append(f"High-Risk Executable/Macro Attachment(s): {', '.join(risky_attachments)}")

    # 4. Sender address anomaly check
    if sender:
        s_lower = sender.lower()
        if "no-reply" in s_lower or "noreply" in s_lower:
            pass # Standard transactional
        elif any(spoof in s_lower for spoof in ["security-team", "account-verify", "admin-desk", "support-billing"]):
            if not any(legit in s_lower for legit in ["google.com", "microsoft.com", "apple.com", "amazon.com"]):
                risk_score += 20
                flags.append("Suspicious generic administrative sender identity")

    # Final Score & Verdict Calculation
    risk_score = min(100, max(0, risk_score))
    if risk_score >= 65:
        verdict = "PHISHING"
    elif risk_score >= 30:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"

    return {
        "phishing_risk_score": risk_score,
        "phishing_verdict": verdict,
        "phishing_flags": flags,
        "is_safe": (verdict == "SAFE"),
        "urls_analyzed": len(urls),
        "attachments_analyzed": len(attachments)
    }


def classify_email_priority(subject: str, body_text: str, is_important: bool = False) -> Tuple[str, bool]:
    """Classifies email priority (URGENT, HIGH, NORMAL, LOW) and detects if it relates to financial invoices."""
    text = f"{subject} {body_text}".lower()
    has_invoice = any(re.search(pat, text, re.IGNORECASE) for pat in INVOICE_KEYWORDS)

    if any(k in text for k in ["urgent", "asap", "immediate action", "emergency", "critical alert"]):
        priority = "URGENT"
    elif has_invoice or is_important or any(k in text for k in ["deadline", "payment", "scheduled meeting", "security alert"]):
        priority = "HIGH"
    elif any(k in text for k in ["newsletter", "unsubscribe", "promotions", "sale", "digest", "weekly update"]):
        priority = "LOW"
    else:
        priority = "NORMAL"

    return priority, has_invoice


def generate_email_ai_summary(subject: str, body_text: str, sender: str) -> Dict[str, Any]:
    """Extracts a structured AI summary of the email with key takeaways, action items, and sanitized text."""
    clean_body = redact_sensitive_string(body_text or "")
    lines = [line.strip() for line in clean_body.split("\n") if len(line.strip()) > 20]

    # Extract first 2-3 substantial sentences
    key_sentences = lines[:4] if lines else [clean_body[:250]]

    # Detect action items
    action_items = []
    for line in lines:
        if any(trigger in line.lower() for trigger in ["please", "need you to", "could you", "action item", "by end of day", "deadline:", "review and", "let me know"]):
            action_items.append(line[:120])
        if len(action_items) >= 3:
            break

    summary_text = (
        f"Email from {sender} regarding '{subject}'. "
        f"Key message: {key_sentences[0] if key_sentences else 'General message.'} "
        + (f"Action requested: {action_items[0]}" if action_items else "No immediate action explicitly requested.")
    )

    return {
        "subject": subject,
        "sender": sender,
        "summary": summary_text,
        "key_takeaways": key_sentences[:3],
        "action_items": action_items,
        "word_count": len(clean_body.split())
    }
