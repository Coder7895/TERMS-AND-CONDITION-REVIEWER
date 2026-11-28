"""Deterministic legal & privacy policy review engine with plain-English short summary generation."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Pattern, Tuple

from analyzer.ml_model import DEFAULT_MODEL_PATH, ClauseRiskModel


_ML_MODEL: Optional[ClauseRiskModel] = None


def _get_ml_model() -> Optional[ClauseRiskModel]:
    global _ML_MODEL
    if _ML_MODEL is None and DEFAULT_MODEL_PATH.exists():
        _ML_MODEL = ClauseRiskModel.load(DEFAULT_MODEL_PATH)
    return _ML_MODEL


CATEGORIES = [
    "Data Collection",
    "Sharing & AI",
    "User Rights",
    "Legal & Disputes",
    "Billing & Account",
]


@dataclass
class ClauseRule:
    id: str
    category: str
    severity: str  # "high" | "medium" | "positive"
    title: str
    plain_meaning: str
    short_bullet: str
    score_delta: int
    patterns: List[Pattern[str]]
    exclude_patterns: List[Pattern[str]] = field(default_factory=list)


def _compile(exprs: List[str]) -> List[Pattern[str]]:
    return [re.compile(e, re.IGNORECASE) for e in exprs]


NEGATION_SELL_RE = _compile([
    r"\b(?:do\s+not|don't|does\s+not|never|will\s+not|won't|not)\s+(?:ever\s+)?(?:sell|rent|trade|monetize)\b",
    r"\bno\s+sale\s+of\s+(?:your\s+)?personal\b",
])

NEGATION_AI_RE = _compile([
    r"\b(?:do\s+not|don't|does\s+not|never|will\s+not|won't|not)\s+use\b.{0,50}\b(?:to|for)\s+train",
    r"\bopt[\s-]+out\s+of\s+(?:ai|machine\s+learning|model)\s+training\b",
])

NEGATION_TRACKING_RE = _compile([
    r"\b(?:do\s+not|don't|never|will\s+not|no|without)\s+(?:collect|use|track|log)\b.{0,55}\b(?:location|gps|contacts|cookies|cross[\s-]+site|biometric)\b",
    r"\b(?:shield|protect|strip|anonymize|never\s+log)\b.{0,45}\b(?:precise\s+location|gps|location)\b",
    r"\bfamiliar\s+with\s+technical\s+terms\b",
])

NEGATION_ADS_RE = _compile([
    r"\b(?:do\s+not|don't|never|will\s+not|no)\b.{0,35}\b(?:third[\s-]+party\s+)?(?:advertising|targeted\s+ads|personalized\s+ads|ad\s+trackers?|behavioral\s+ads)\b",
    r"\bad[\s-]+free\b",
])


RULES: List[ClauseRule] = [
    # --- DATA COLLECTION ---
    ClauseRule(
        id="collects-sensitive-biometric",
        category="Data Collection",
        severity="high",
        title="Collects Biometric, Keystroke, or Sensitive Data",
        plain_meaning="The service may collect highly sensitive data like biometrics (face/voiceprints), keystrokes, or health/financial details.",
        short_bullet="Collects sensitive personal data such as biometrics, keystrokes, or behavioral profiles.",
        score_delta=-18,
        patterns=_compile([
            r"\b(?:biometric|voiceprint|voice\s+characteristics|faceprint|facial\s+(?:recognition|geometry)|fingerprint|keystroke|health\s+data|genetic)\b",
        ]),
        exclude_patterns=NEGATION_TRACKING_RE,
    ),
    ClauseRule(
        id="collects-precise-location",
        category="Data Collection",
        severity="medium",
        title="Tracks Precise Location or Background GPS",
        plain_meaning="The app tracks your exact GPS location, potentially even when the app is closed or running in the background.",
        short_bullet="Tracks precise GPS location (including potential background location tracking).",
        score_delta=-10,
        patterns=_compile([
            r"\b(?:precise\s+(?:geo)?location|gps\s+location|background\s+(?:geo)?location|location\s+even\s+when)\b",
        ]),
        exclude_patterns=NEGATION_TRACKING_RE,
    ),
    ClauseRule(
        id="collects-contacts-cross-site",
        category="Data Collection",
        severity="medium",
        title="Cross-Site Tracking or Address Book Access",
        plain_meaning="Collects your contacts list or tracks your browsing activity across other websites using pixels, beacons, or ad cookies.",
        short_bullet="Reads contacts or tracks activity across third-party websites via cookies/pixels.",
        score_delta=-10,
        patterns=_compile([
            r"\b(?:contacts\s+list|address\s+book|across\s+(?:third[\s-]+party\s+)?(?:websites|sites|apps)|tracking\s+pixels?|web\s+beacons?|device\s+fingerprinting)\b",
        ]),
        exclude_patterns=NEGATION_TRACKING_RE + _compile([
            r"\b(?:without\s+our\s+knowledge|never\s+use|block|anti[\s-]+tracking|protect\s+you)\b",
        ]),
    ),
    ClauseRule(
        id="data-minimization-encryption",
        category="Data Collection",
        severity="positive",
        title="Data Minimization or End-to-End Encryption",
        plain_meaning="Commits to collecting only necessary data or encrypting your content so even the provider cannot read it.",
        short_bullet="Practices data minimization and/or end-to-end encryption for user content.",
        score_delta=14,
        patterns=_compile([
            r"\bend[\s-]+to[\s-]+end\s+encrypt(?:ed|ion)\b",
            r"\bdata\s+minimization\b",
            r"\bcollect\s+only\s+(?:the\s+)?minimum\b",
            r"\bdo\s+not\s+collect\s+(?:precise\s+location|contacts|cross[\s-]+site)\b",
        ]),
    ),

    # --- SHARING & AI ---
    ClauseRule(
        id="sells-personal-data",
        category="Sharing & AI",
        severity="high",
        title="May Sell or Monetize Your Data",
        plain_meaning="Explicitly reserves the right to sell, license, or disclose your personal data for valuable consideration to data brokers or advertisers.",
        short_bullet="May sell, license, or disclose personal data to advertisers, data brokers, or monetization networks.",
        score_delta=-22,
        patterns=_compile([
            r"\b(?:sell|monetize|license)\b.{0,45}\b(?:personal\s+(?:data|information)|profile|behavioral\s+profile|data\s+brokers|advertisers|third[\s-]+party\s+advertis)\b",
            r"\bdisclose(?:d)?\b.{0,55}\b(?:valuable\s+consideration|monetization\s+networks|data\s+brokers)\b",
            r"\bsell\s+(?:or\s+(?:rent|share|license)\s+)?(?:your\s+)?personal\s+(?:data|information)\b",
        ]),
        exclude_patterns=NEGATION_SELL_RE + _compile([
            r"\b(?:warrant|subpoena|court\s+order|legal\s+process|legally\s+(?:forced|required)|public\s+authorities)\b",
        ]),
    ),
    ClauseRule(
        id="never-sells-data",
        category="Sharing & AI",
        severity="positive",
        title="Explicitly Commits Not to Sell Your Data",
        plain_meaning="States clearly that your personal information is never sold, rented, or traded to third parties.",
        short_bullet="Explicitly promises never to sell, rent, or trade your personal data.",
        score_delta=14,
        patterns=NEGATION_SELL_RE,
    ),
    ClauseRule(
        id="ai-training-on-user-content",
        category="Sharing & AI",
        severity="high",
        title="Uses Your Content to Train AI Models",
        plain_meaning="Allows the company to train artificial intelligence or machine learning models on your uploaded content or messages.",
        short_bullet="May use your uploaded content or activity to train AI / machine learning models.",
        score_delta=-16,
        patterns=_compile([
            r"\btrain(?:ing)?\s+(?:artificial\s+intelligence|ai|machine\s+learning|ml|foundation|generative)(?:\s+(?:and|or)\s+(?:artificial\s+intelligence|ai|machine\s+learning|ml))?\s+models?\b",
            r"\b(?:artificial\s+intelligence|machine[\s-]+learning)\s+(?:training|pipelines?)\b",
        ]),
        exclude_patterns=NEGATION_AI_RE,
    ),
    ClauseRule(
        id="no-ai-training",
        category="Sharing & AI",
        severity="positive",
        title="Does Not Train AI on Your Content",
        plain_meaning="Commits not to use your private files or content for AI model training (or lets you opt out).",
        short_bullet="Does not use your private content for AI model training.",
        score_delta=12,
        patterns=NEGATION_AI_RE,
    ),
    ClauseRule(
        id="broad-content-license",
        category="Sharing & AI",
        severity="high",
        title="Broad Perpetual, Royalty-Free License to Your Content",
        plain_meaning="Grants the company a permanent, worldwide, transferable license to reuse, modify, and publish content you upload without paying you.",
        short_bullet="Grants the platform a perpetual, irrevocable, royalty-free license to your uploaded content.",
        score_delta=-14,
        patterns=_compile([
            r"\b(?:perpetual|irrevocable|eternal|non[\s-]+revocable)\b.{0,60}\b(?:royalty[\s-]+free|worldwide|globally|sublicensable|transferable)\b.{0,45}\b(?:license|right)\b",
            r"\bworldwide,?\s+(?:non[\s-]+exclusive,?\s+)?(?:perpetual|irrevocable|royalty[\s-]+free).{0,50}\blicense\b",
        ]),
    ),
    ClauseRule(
        id="third-party-sharing-mergers",
        category="Sharing & AI",
        severity="medium",
        title="Third-Party Sharing & Business Transfers",
        plain_meaning="Shares data with affiliates, service providers, marketing partners, or new owners if the company is acquired.",
        short_bullet="Shares data with third-party partners, affiliates, or future acquirers in a merger/sale.",
        score_delta=-7,
        patterns=_compile([
            r"\b(?:corporate\s+affiliates|marketing\s+partners|advertising\s+partners)\b",
            r"\b(?:merger|acquisition|sale\s+of\s+assets|business\s+transfer)\b",
        ]),
        exclude_patterns=NEGATION_SELL_RE,
    ),
    ClauseRule(
        id="serves-targeted-ads",
        category="Sharing & AI",
        severity="medium",
        title="Serves Targeted Ads or Behavioral Ad Tracking",
        plain_meaning="Uses your activity, profile, or third-party ad networks to deliver personalized or interest-based advertisements.",
        short_bullet="Uses behavioral tracking or ad networks to serve targeted/personalized ads.",
        score_delta=-9,
        patterns=_compile([
            r"\b(?:targeted|personalized|interest[\s-]+based|behavioral)\s+(?:ads|advertising|advertisements)\b",
            r"\b(?:ad\s+networks?|ad\s+exchanges?|advertising\s+partners|monetization\s+networks)\b",
            r"\bserve\s+(?:you\s+)?(?:targeted|personalized|relevant)\s+ads\b",
        ]),
        exclude_patterns=NEGATION_ADS_RE + _compile([
            r"\b(?:to\s+not\s+associate|not\s+associate|without\s+(?:profiling|targeting)|non[\s-]+targeted)\b",
        ]),
    ),
    ClauseRule(
        id="no-targeted-ads",
        category="Sharing & AI",
        severity="positive",
        title="No Third-Party Ad Trackers or Targeted Ads",
        plain_meaning="Commits not to embed third-party ad trackers or use your personal information for targeted advertising.",
        short_bullet="Does not embed third-party ad trackers or serve personalized ads.",
        score_delta=10,
        patterns=NEGATION_ADS_RE,
    ),

    # --- USER RIGHTS ---
    ClauseRule(
        id="gdpr-ccpa-deletion-rights",
        category="User Rights",
        severity="positive",
        title="Clear Access, Export & Deletion Rights",
        plain_meaning="Gives you actionable rights to access, export, correct, or permanently delete your personal data.",
        short_bullet="Provides data access, export/portability, and permanent deletion rights (GDPR/CCPA).",
        score_delta=14,
        patterns=_compile([
            r"\b(?:gdpr|ccpa|cpra|data\s+portability)\b",
            r"\b(?:right\s+to\s+(?:access|delete|erasure|rectify)|permanently\s+delete\s+your\s+account)\b",
            r"\b(?:export|download)\s+(?:your\s+)?(?:personal\s+)?data\b",
        ]),
    ),
    ClauseRule(
        id="opt-out-controls",
        category="User Rights",
        severity="positive",
        title="Opt-Out Controls & Deletion Timeline",
        plain_meaning="Allows opting out of marketing/tracking or commits to purging backups within a specific window.",
        short_bullet="Includes opt-out controls and/or a defined timeline for purging deleted data.",
        score_delta=10,
        patterns=_compile([
            r"\bopt[\s-]+out\b",
            r"\bpurged\s+within\s+\d+\s+days\b",
            r"\bunsubscribe\b",
        ]),
    ),
    ClauseRule(
        id="indefinite-retention",
        category="User Rights",
        severity="medium",
        title="Vague or Indefinite Data Retention",
        plain_meaning="Keeps your data for 'as long as necessary' or indefinitely without giving a concrete deletion deadline.",
        short_bullet="Data retention period is open-ended ('as long as necessary') without clear purge deadlines.",
        score_delta=-8,
        patterns=_compile([
            r"\bretain\s+(?:your\s+)?(?:personal\s+)?(?:data|information)\s+(?:for\s+)?(?:as\s+long\s+as\s+(?:necessary|needed)|indefinitely)\b",
        ]),
    ),

    # --- LEGAL & DISPUTES ---
    ClauseRule(
        id="binding-arbitration-class-waiver",
        category="Legal & Disputes",
        severity="high",
        title="Mandatory Binding Arbitration & Class Action Waiver",
        plain_meaning="Forces disputes into private arbitration instead of court and blocks you from joining a class or representative action.",
        short_bullet="Requires binding individual arbitration and waives jury trials and class/representative actions.",
        score_delta=-18,
        patterns=_compile([
            r"\bbinding\s+(?:individual\s+)?arbitration\b",
            r"\bindividual\s+private\s+arbitration\b",
            r"\bclass\s+action\s+waiver\b",
            r"\b(?:waive|surrender)\b.{0,50}\b(?:jury\s+trial|class\s+action|representative\s+proceeding)\b",
            r"\bnot\s+to\s+participate\s+in\s+any\s+class\s+action\b",
        ]),
    ),
    ClauseRule(
        id="unilateral-changes-no-notice",
        category="Legal & Disputes",
        severity="high",
        title="Terms Can Change Anytime Without Prior Notice",
        plain_meaning="The company can rewrite the rules at any time without telling you first; simply keeping the app open counts as agreeing.",
        short_bullet="Can change terms at any time without prior notice; continued use equals acceptance.",
        score_delta=-14,
        patterns=_compile([
            r"\b(?:modify|revise|substitute)\b.{0,55}(?:at\s+any\s+(?:time|moment)|sole\s+discretion|unilateral\s+authority).{0,55}without\s+(?:prior|advance).{0,25}noti",
            r"\bwithout\s+(?:prior|advance)\s+noti\w*.{0,50}(?:continued\s+use|continuing\s+to\s+log\s+in)\b",
        ]),
    ),
    ClauseRule(
        id="advance-notice-of-changes",
        category="Legal & Disputes",
        severity="positive",
        title="Advance Notice Before Terms Change",
        plain_meaning="Commits to notifying users ahead of time (e.g., 14–30 days by email) before material policy changes take effect.",
        short_bullet="Promises advance notice before material changes to the terms take effect.",
        score_delta=12,
        patterns=_compile([
            r"\bnotify\s+you\b.{0,45}\b(?:days?\s+before|in\s+advance|prior\s+to)\b",
            r"\bat\s+least\s+\d+\s+days.{0,30}(?:before|prior)\b.{0,30}\b(?:changes|effective)\b",
        ]),
    ),
    ClauseRule(
        id="broad-indemnification-liability-cap",
        category="Legal & Disputes",
        severity="medium",
        title="Strict Liability Cap & Broad User Indemnification",
        plain_meaning="Caps the company's financial responsibility (often to $25–$100 or recent fees) and requires you to cover their legal costs for claims.",
        short_bullet="Caps company liability and requires you to indemnify them against third-party claims.",
        score_delta=-8,
        patterns=_compile([
            r"\bindemnify\s+and\s+hold\b.{0,40}\bharmless\b",
            r"\bdefend\s+and\s+reimburse\b.{0,40}\blawsuits?\b",
            r"\b(?:total\s+(?:aggregate\s+)?liability\s+shall\s+not\s+exceed|maximum\s+financial\s+exposure\s+is\s+capped)\b",
            r"\bprovided\s+[\"“']?as\s+is[\"”']?\s+without\s+warrant",
        ]),
    ),
    ClauseRule(
        id="preserves-statutory-rights",
        category="Legal & Disputes",
        severity="positive",
        title="Preserves Statutory Consumer & Small Claims Rights",
        plain_meaning="Explicitly respects local consumer protection laws and preserves your right to use small claims court.",
        short_bullet="Preserves statutory consumer rights and/or small claims court access.",
        score_delta=10,
        patterns=_compile([
            r"\bsmall\s+claims\s+court\b",
            r"\bstatutory\s+consumer\s+rights\b",
        ]),
    ),

    # --- BILLING & ACCOUNT ---
    ClauseRule(
        id="auto-renewal-no-refunds",
        category="Billing & Account",
        severity="medium",
        title="Auto-Renewal & Strict No-Refund Policy",
        plain_meaning="Subscriptions renew automatically (sometimes requiring days of advance cancellation) and fees are non-refundable.",
        short_bullet="Subscriptions auto-renew with strict cancellation windows and non-refundable fees.",
        score_delta=-12,
        patterns=_compile([
            r"\b(?:automatically\s+renew|auto[\s-]+renew|renew\s+seamlessly)\b",
            r"\b(?:non[\s-]+refundable|no\s+refunds|not\s+provide\s+(?:prorated\s+)?refunds|never\s+eligible\s+for\s+reimbursement)\b",
        ]),
        exclude_patterns=_compile([r"\brefund\s+guarantee\b|\bfull\s+refund\b"]),
    ),
    ClauseRule(
        id="terminate-without-cause",
        category="Billing & Account",
        severity="medium",
        title="Account Can Be Terminated Without Cause or Notice",
        plain_meaning="The platform can suspend or delete your account at any time for any reason (or no reason) without warning.",
        short_bullet="Allows account suspension or termination at any time without cause or prior notice.",
        score_delta=-10,
        patterns=_compile([
            r"\b(?:suspend|terminate|deactivate|erase)\b.{0,35}\byour\s+(?:account|profile)\b.{0,55}\b(?:any\s+reason|no\s+reason|sole\s+discretion|absolute\s+discretion|without\s+(?:prior\s+)?(?:notice|explanation|warning))\b",
        ]),
    ),
    ClauseRule(
        id="fair-cancellation-refunds",
        category="Billing & Account",
        severity="positive",
        title="Flexible Cancellation & Refund Guarantee",
        plain_meaning="Lets you cancel anytime and offers a clear refund guarantee window.",
        short_bullet="Offers anytime cancellation and a clear refund guarantee.",
        score_delta=12,
        patterns=_compile([
            r"\bcancel(?:ed)?\s+anytime\b",
            r"\b\d+[\s-]+day\s+(?:full\s+)?refund\b",
        ]),
    ),
]


def split_sentences(text: str) -> List[str]:
    """Split legal text into clean sentences/clauses suitable for matching and display."""
    # Preserve line/bullet breaks as candidate boundaries
    raw_blocks = re.split(r"\n+", text)
    sentences: List[str] = []
    for block in raw_blocks:
        block = block.strip(" •\t")
        if len(block) < 15:
            continue
        # Split long paragraphs on sentence endings while avoiding common abbreviations
        parts = re.split(r"(?<=[.!?])\s+(?=[A-Z0-9\"“(])", block)
        for p in parts:
            cleaned = " ".join(p.split())
            if len(cleaned) >= 18:
                sentences.append(cleaned)
    return sentences


def detect_document_type(text: str, title: str = "") -> str:
    """Classify the document as Terms & Conditions, Privacy Policy, or Combined."""
    sample = f"{title}\n{text[:5000]}".lower()
    privacy_hits = len(re.findall(
        r"\b(?:privacy\s+policy|privacy\s+notice|personal\s+data|personal\s+information|cookies|gdpr|ccpa|data\s+controller|we\s+collect)\b",
        sample,
    ))
    terms_hits = len(re.findall(
        r"\b(?:terms\s+(?:of\s+(?:service|use)|and\s+conditions|&\s*conditions)|acceptable\s+use|indemnify|arbitration|governing\s+law|license\s+grant|warranty|termination)\b",
        sample,
    ))
    if privacy_hits >= 2 and terms_hits >= 2:
        return "Terms & Privacy Policy"
    if privacy_hits > terms_hits:
        return "Privacy Policy"
    if terms_hits > 0:
        return "Terms & Conditions"
    return "Legal Agreement"


def extract_key_facts(text: str) -> Dict[str, str]:
    """Extract factual metadata directly observable in the document."""
    facts: Dict[str, str] = {}

    date_m = re.search(
        r"\b(?:last\s+updated|effective\s+date|updated\s+on|revised(?:\s+on)?)\s*[:\-]?\s*([A-Za-z]+\s+\d{1,2},?\s+\d{4}|\d{4}-\d{2}-\d{2}|\d{1,2}/\d{1,2}/\d{2,4})",
        text,
        re.IGNORECASE,
    )
    if date_m:
        facts["last_updated"] = date_m.group(1).strip()

    email_m = re.search(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", text)
    if email_m:
        facts["contact_email"] = email_m.group(0)

    law_m = re.search(
        r"\bgoverned\s+by\s+(?:and\s+construed\s+in\s+accordance\s+with\s+)?(?:the\s+)?laws\s+of\s+(?:the\s+)?([A-Z][A-Za-z\s,]{2,45}?)(?:\.|,|;|without\s+regard)",
        text,
    )
    if law_m:
        facts["governing_law"] = " ".join(law_m.group(1).split())

    age_m = re.search(
        r"\b(?:at\s+least|minimum\s+age\s+of|under\s+the\s+age\s+of|must\s+be)\s+(\d{2})\s+(?:years\s+of\s+age|years\s+old)?",
        text,
        re.IGNORECASE,
    )
    if age_m:
        facts["minimum_age"] = f"{age_m.group(1)}+ years"

    return facts


def _truncate_snippet(sentence: str, max_len: int = 260) -> str:
    if len(sentence) <= max_len:
        return sentence
    cut = sentence[:max_len].rsplit(" ", 1)[0]
    return cut + "…"


def _grade_from_score(score: int) -> Tuple[str, str]:
    if score >= 85:
        return "A", "User-Friendly"
    if score >= 72:
        return "B", "Mostly Fair"
    if score >= 58:
        return "C", "Mixed / Standard"
    if score >= 42:
        return "D", "Concerning"
    return "F", "High Risk"


def analyze_policy(
    text: str,
    title: str = "",
    source_type: str = "text",
    source_label: str = "",
    warnings: Optional[List[str]] = None,
    discovered_links: Optional[List[dict]] = None,
) -> dict:
    """Analyze a Terms & Conditions or Privacy Policy and return a structured short summary & review."""
    sentences = split_sentences(text)
    words = re.findall(r"\b\w+\b", text)
    word_count = len(words)
    estimated_read_minutes = max(1, math.ceil(word_count / 220))
    doc_type = detect_document_type(text, title=title)
    key_facts = extract_key_facts(text)

    # Category baseline scores start at 75 (neutral)
    category_scores: Dict[str, int] = {cat: 75 for cat in CATEGORIES}
    findings: List[dict] = []
    matched_sentences: set[str] = set()

    for rule in RULES:
        matched_snippets: List[str] = []
        for sentence in sentences:
            if any(p.search(sentence) for p in rule.patterns):
                if rule.exclude_patterns and any(ep.search(sentence) for ep in rule.exclude_patterns):
                    continue
                matched_sentences.add(sentence)
                snippet = _truncate_snippet(sentence)
                if snippet not in matched_snippets:
                    matched_snippets.append(snippet)
                if len(matched_snippets) >= 2:
                    break

        if matched_snippets:
            category_scores[rule.category] = max(
                0, min(100, category_scores[rule.category] + rule.score_delta)
            )
            findings.append({
                "id": rule.id,
                "category": rule.category,
                "severity": rule.severity,
                "title": rule.title,
                "plain_meaning": rule.plain_meaning,
                "short_bullet": rule.short_bullet,
                "score_delta": rule.score_delta,
                "evidence": matched_snippets,
            })

    # Hybrid Trained ML Clause Risk Detector (catches paraphrased clauses missed by explicit rules)
    ml_model = _get_ml_model()
    ml_high_snips: List[str] = []
    ml_watch_snips: List[str] = []
    ml_counts = {"high_risk": 0, "watchout": 0, "user_friendly": 0, "neutral_boilerplate": 0}
    if ml_model is not None:
        for sentence in sentences:
            if len(sentence) < 40:
                continue
            label, conf, probs = ml_model.predict(sentence)
            if conf >= 0.65:
                ml_counts[label] += 1
            if sentence in matched_sentences:
                continue
            # Require high precision (confidence >= 0.85 and strong margin) before raising standalone ML flags
            sorted_probs = sorted(probs.values(), reverse=True)
            margin = sorted_probs[0] - (sorted_probs[1] if len(sorted_probs) > 1 else 0.0)
            if label == "high_risk" and conf >= 0.85 and margin >= 0.55 and len(ml_high_snips) < 2:
                ml_high_snips.append(_truncate_snippet(sentence))
            elif label == "watchout" and conf >= 0.88 and margin >= 0.60 and len(ml_watch_snips) < 2:
                ml_watch_snips.append(_truncate_snippet(sentence))

        if ml_high_snips:
            category_scores["Legal & Disputes"] = max(0, category_scores["Legal & Disputes"] - 10)
            findings.append({
                "id": "ml-detected-high-risk",
                "category": "Legal & Disputes",
                "severity": "high",
                "title": "ML-Detected High-Risk Clause Variant",
                "plain_meaning": "Our trained legal-clause classifier flagged paraphrased wording that resembles high-risk terms (such as rights waivers, data monetization, or unilateral powers).",
                "short_bullet": "Trained ML model flagged additional paraphrased high-risk legal wording.",
                "score_delta": -10,
                "evidence": ml_high_snips,
            })
        if ml_watch_snips:
            category_scores["Data Collection"] = max(0, category_scores["Data Collection"] - 6)
            findings.append({
                "id": "ml-detected-watchout",
                "category": "Data Collection",
                "severity": "medium",
                "title": "ML-Detected Watchout Clause Variant",
                "plain_meaning": "Our trained legal-clause classifier flagged subtle tracking, retention, or billing risk language.",
                "short_bullet": "Trained ML model flagged additional subtle watchout wording.",
                "score_delta": -6,
                "evidence": ml_watch_snips,
            })

    # Overall score weighted slightly toward negative risks if severe flags exist
    overall_score = round(sum(category_scores.values()) / len(CATEGORIES))
    high_flags = [f for f in findings if f["severity"] == "high"]
    medium_flags = [f for f in findings if f["severity"] == "medium"]
    positive_flags = [f for f in findings if f["severity"] == "positive"]

    # Penalty cap if multiple high-severity traps appear
    if len(high_flags) >= 4:
        overall_score = min(overall_score, 38)
    elif len(high_flags) >= 2:
        overall_score = min(overall_score, 56)

    overall_score = max(0, min(100, overall_score))
    grade, verdict = _grade_from_score(overall_score)

    # Sort findings: high first, then medium, then positive
    severity_rank = {"high": 0, "medium": 1, "positive": 2}
    findings.sort(key=lambda f: (severity_rank[f["severity"]], abs(f["score_delta"]) * -1))

    # Build Short Summary (TL;DR bullets + Executive 2-sentence overview)
    short_bullets: List[dict] = []
    for f in findings[:6]:
        short_bullets.append({
            "severity": f["severity"],
            "category": f["category"],
            "text": f["short_bullet"],
        })

    if not short_bullets:
        # Extractive fallback when a short or unusual legal snippet triggers few specific patterns
        for s in sentences[:4]:
            short_bullets.append({
                "severity": "medium",
                "category": "General",
                "text": _truncate_snippet(s, 180),
            })

    # Biggest catch callout
    biggest_catch = ""
    if high_flags:
        biggest_catch = f"{high_flags[0]['title']}: {high_flags[0]['plain_meaning']}"
    elif medium_flags:
        biggest_catch = f"{medium_flags[0]['title']}: {medium_flags[0]['plain_meaning']}"
    elif positive_flags:
        biggest_catch = "No major red flags detected in the analyzed text; standard user-friendly protections were found."
    else:
        biggest_catch = "No major risk clauses matched automatically; review the extracted summary bullets carefully."

    # Executive Summary (concise 2–3 sentence plain-English TL;DR)
    doc_name = title.strip() or source_label or "This document"
    if len(doc_name) > 70:
        doc_name = doc_name[:67] + "…"

    summary_parts = [
        f"{doc_name} is a {doc_type} (~{word_count:,} words, ~{estimated_read_minutes} min read) rated {grade} ({overall_score}/100 — {verdict})."
    ]
    if high_flags:
        top_risks = ", ".join(f["title"].lower() for f in high_flags[:2])
        summary_parts.append(
            f"We spotted {len(high_flags)} high-risk clause(s) and {len(medium_flags)} watchout(s), notably {top_risks}."
        )
    elif medium_flags:
        summary_parts.append(
            f"No severe red flags were detected, though there are {len(medium_flags)} moderate watchout(s) such as {medium_flags[0]['title'].lower()}."
        )
    else:
        summary_parts.append(
            "No major privacy or legal traps were detected in this text."
        )

    if positive_flags:
        summary_parts.append(
            f"On the plus side, it includes {len(positive_flags)} user-friendly protection(s) including {positive_flags[0]['title'].lower()}."
        )

    executive_summary = " ".join(summary_parts)

    # Build 4 dedicated plain-English summary paragraphs
    found_ids = {f["id"] for f in findings}

    # Paragraph 1: Will they sell your data to third parties?
    has_sell = "sells-personal-data" in found_ids
    has_never_sell = "never-sells-data" in found_ids
    has_third_party_share = "third-party-sharing-mergers" in found_ids
    if has_sell and not has_never_sell:
        p1_verdict, p1_tone = "Yes — May Sell or Monetize Data", "high"
        p1_text = (
            "Yes, this policy reserves the right to sell, license, or commercially disclose your personal data "
            "to third parties such as advertisers, data brokers, or monetization networks."
        )
        if has_third_party_share:
            p1_text += " It also allows sharing data with corporate affiliates and transferring it if the company is acquired."
    elif has_sell and has_never_sell:
        p1_verdict, p1_tone = "Mixed — Claims No Sale, But Broad Sharing", "medium"
        p1_text = (
            "The policy states that it does not sell your personal information outright, yet other clauses allow licensing "
            "or disclosing data to external partners or commercial networks. Review the flagged Sharing & AI quotes carefully."
        )
    elif has_never_sell:
        p1_tone = "positive"
        if has_third_party_share:
            p1_verdict = "No (With Partner/Merger Exceptions)"
            p1_text = (
                "No — the policy explicitly commits never to sell, rent, or trade your personal data to third parties or data brokers. "
                "However, it notes that limited data may be shared with affiliates/vendors or transferred during a merger or acquisition."
            )
        else:
            p1_verdict = "No — Promises Never to Sell"
            p1_text = (
                "No — the policy explicitly commits never to sell, rent, or trade your personal information to third parties, "
                "advertisers, or data brokers."
            )
    elif has_third_party_share:
        p1_verdict, p1_tone = "Not Sold, But Shared With Partners", "medium"
        p1_text = (
            "The policy does not explicitly mention selling your personal data, but it permits sharing information with "
            "corporate affiliates, marketing partners, or new owners in the event of a merger or business transfer."
        )
    else:
        p1_verdict, p1_tone = "Not Explicitly Stated", "neutral"
        p1_text = (
            "This document does not explicitly state whether personal data is sold to third parties. "
            "If you uploaded a Terms & Conditions page, check the service's separate Privacy Policy for full data-sharing rules."
        )

    # Paragraph 2: Will they give you ads / track you for ads?
    has_ads = "serves-targeted-ads" in found_ids
    has_no_ads = "no-targeted-ads" in found_ids
    has_cross_site = "collects-contacts-cross-site" in found_ids
    has_opt_out = "opt-out-controls" in found_ids
    if has_ads or (has_cross_site and not has_no_ads):
        p2_tone = "high" if has_sell else "medium"
        p2_verdict = "Yes — Targeted Ads / Tracking"
        p2_text = (
            "Yes, the service indicates that it serves personalized/targeted ads or tracks your activity across websites "
            "using advertising partners, cookies, tracking pixels, or device identifiers."
        )
        if has_opt_out:
            p2_text += " It does provide opt-out or unsubscribe controls to reduce promotional or ad targeting."
    elif has_no_ads:
        p2_verdict, p2_tone = "No Targeted Ads", "positive"
        p2_text = (
            "No — the policy states that it does not embed third-party ad trackers or use your personal data to serve targeted advertisements."
        )
    elif has_opt_out:
        p2_verdict, p2_tone = "No Ad Targeting Flagged (Opt-Out Available)", "positive"
        p2_text = (
            "No personalized third-party ad-network tracking was flagged in this text, and the policy provides "
            "one-click opt-out or unsubscribe controls for optional marketing messages."
        )
    else:
        p2_verdict, p2_tone = "No Ad Targeting Detected", "neutral"
        p2_text = (
            "This document does not mention serving personalized ads or running third-party behavioral ad trackers, "
            "though standard essential cookies or service notices may still apply."
        )

    # Paragraph 3: Our pick — AI training, legal traps & user rights
    p3_bits: List[str] = []
    if "ai-training-on-user-content" in found_ids:
        p3_bits.append("it allows training AI/machine-learning models on your content")
    elif "no-ai-training" in found_ids:
        p3_bits.append("it promises not to train AI models on your private content")

    legal_traps = []
    if "binding-arbitration-class-waiver" in found_ids:
        legal_traps.append("mandatory binding arbitration (waiving class actions)")
    if "unilateral-changes-no-notice" in found_ids:
        legal_traps.append("changing terms anytime without prior notice")
    if "broad-content-license" in found_ids:
        legal_traps.append("a perpetual, royalty-free license over uploads")
    if "auto-renewal-no-refunds" in found_ids:
        legal_traps.append("auto-renewal with non-refundable fees")
    if "terminate-without-cause" in found_ids:
        legal_traps.append("account termination without warning")

    protections = []
    if "data-minimization-encryption" in found_ids:
        protections.append("end-to-end encryption / data minimization")
    if "gdpr-ccpa-deletion-rights" in found_ids:
        protections.append("GDPR/CCPA access, export, and deletion rights")
    if "advance-notice-of-changes" in found_ids:
        protections.append("advance notice before terms change")
    if "fair-cancellation-refunds" in found_ids:
        protections.append("anytime cancellation with a refund guarantee")

    if legal_traps:
        p3_bits.append("watch out for " + ", ".join(legal_traps[:3]))
    if protections:
        p3_bits.append("on the protective side, it offers " + ", ".join(protections[:3]))

    if p3_bits:
        joined_p3 = "; ".join(p3_bits)
        p3_text = "Key rights & legal catches: " + joined_p3[:1].upper() + joined_p3[1:] + "."
    else:
        p3_text = (
            "No major AI-training, binding-arbitration, or hidden-billing traps stood out in this text; "
            "standard platform terms and governing-law provisions apply."
        )

    if any(i in found_ids for i in ("ai-training-on-user-content", "binding-arbitration-class-waiver", "unilateral-changes-no-notice", "broad-content-license")):
        p3_verdict, p3_tone = "Notable Legal / AI Catches", "high"
    elif legal_traps:
        p3_verdict, p3_tone = "Moderate Terms Watchouts", "medium"
    elif protections or "no-ai-training" in found_ids:
        p3_verdict, p3_tone = "Strong User Protections", "positive"
    else:
        p3_verdict, p3_tone = "Standard Terms", "neutral"

    # Paragraph 4: Overall review summary (existing summary)
    p4_tone = "positive" if grade in {"A", "B"} else ("medium" if grade == "C" else "high")
    summary_paragraphs = [
        {
            "key": "sell_data",
            "heading": "1. Will They Sell Your Data to Third Parties?",
            "verdict": p1_verdict,
            "tone": p1_tone,
            "text": p1_text,
        },
        {
            "key": "ads",
            "heading": "2. Will They Show You Ads or Track You for Ads?",
            "verdict": p2_verdict,
            "tone": p2_tone,
            "text": p2_text,
        },
        {
            "key": "rights_and_catches",
            "heading": "3. AI Training, Legal Traps & Your Rights",
            "verdict": p3_verdict,
            "tone": p3_tone,
            "text": p3_text,
        },
        {
            "key": "overall",
            "heading": "4. Overall Review Summary",
            "verdict": f"Grade {grade} ({overall_score}/100)",
            "tone": p4_tone,
            "text": executive_summary,
        },
    ]

    return {
        "title": doc_name,
        "document_type": doc_type,
        "source_type": source_type,
        "source_label": source_label,
        "overall_score": overall_score,
        "grade": grade,
        "verdict": verdict,
        "executive_summary": executive_summary,
        "summary_paragraphs": summary_paragraphs,
        "biggest_catch": biggest_catch,
        "short_bullets": short_bullets,
        "counts": {
            "high": len(high_flags),
            "medium": len(medium_flags),
            "positive": len(positive_flags),
            "word_count": word_count,
            "estimated_read_minutes": estimated_read_minutes,
        },
        "category_scores": category_scores,
        "key_facts": key_facts,
        "findings": findings,
        "ml_assessment": {
            "enabled": ml_model is not None,
            "clause_counts": ml_counts,
            "cv_accuracy": ml_model.metrics.get("cv_accuracy") if ml_model else None,
        },
        "warnings": warnings or [],
        "discovered_links": discovered_links or [],
        "text_preview": text[:12000],
    }
