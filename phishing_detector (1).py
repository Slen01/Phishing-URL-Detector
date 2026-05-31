"""
==================================================
  PHISHING URL DETECTOR
  Author: Your Name
  Description: Analyses URLs for phishing
               indicators using pattern matching
               and heuristic scoring
==================================================
"""

import re
import urllib.parse
from datetime import datetime

# ─── COLOURS ──────────────────────────────────────
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
RESET  = "\033[0m"
BOLD   = "\033[1m"

# ─── PHISHING INDICATORS ──────────────────────────
SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "update", "secure", "account",
    "banking", "paypal", "amazon", "netflix", "apple", "microsoft",
    "password", "confirm", "alert", "suspend", "urgent", "free",
    "winner", "click", "limited", "offer", "validate", "recover"
]

SUSPICIOUS_TLDS = [
    ".xyz", ".top", ".click", ".loan", ".online", ".site",
    ".gq", ".ml", ".tk", ".cf", ".ga", ".pw"
]

LEGITIMATE_DOMAINS = [
    "google.com", "facebook.com", "amazon.com", "microsoft.com",
    "apple.com", "netflix.com", "paypal.com", "github.com",
    "linkedin.com", "twitter.com", "instagram.com"
]


def extract_features(url):
    """Extract features from URL for analysis."""
    features = {}

    try:
        parsed = urllib.parse.urlparse(url)
        domain = parsed.netloc.lower()
        path   = parsed.path.lower()
        full   = url.lower()

        features["url"]              = url
        features["domain"]           = domain
        features["path"]             = path
        features["scheme"]           = parsed.scheme
        features["url_length"]       = len(url)
        features["has_https"]        = parsed.scheme == "https"
        features["has_ip"]           = bool(re.match(r'\d+\.\d+\.\d+\.\d+', domain))
        features["subdomain_count"]  = domain.count(".") - 1 if domain.count(".") > 1 else 0
        features["has_at_symbol"]    = "@" in url
        features["has_double_slash"] = "//" in path
        features["hyphen_count"]     = domain.count("-")
        features["digit_count"]      = sum(c.isdigit() for c in domain)
        features["suspicious_words"] = [w for w in SUSPICIOUS_KEYWORDS if w in full]
        features["suspicious_tld"]   = any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS)
        features["is_known_domain"]  = any(domain.endswith(d) for d in LEGITIMATE_DOMAINS)
        features["brand_squatting"]  = detect_brand_squatting(domain)
        features["special_chars"]    = len(re.findall(r'[!$&+,/:;=?@#]', path))

    except Exception as e:
        features["error"] = str(e)

    return features


def detect_brand_squatting(domain):
    """Detect if domain is impersonating a known brand."""
    brands = ["paypal", "amazon", "google", "microsoft", "apple",
              "netflix", "facebook", "instagram", "twitter", "linkedin"]
    found = []
    for brand in brands:
        if brand in domain and not domain.endswith(f"{brand}.com"):
            found.append(brand)
    return found


def calculate_risk_score(features):
    """Calculate phishing risk score (0-100)."""
    score = 0
    reasons = []

    # IP address as domain
    if features.get("has_ip"):
        score += 30
        reasons.append("Uses IP address instead of domain name (+30)")

    # Suspicious keywords
    words = features.get("suspicious_words", [])
    if words:
        points = min(len(words) * 8, 25)
        score += points
        reasons.append(f"Contains suspicious keywords {words} (+{points})")

    # Suspicious TLD
    if features.get("suspicious_tld"):
        score += 20
        reasons.append("Uses suspicious TLD (+20)")

    # Brand squatting
    squatted = features.get("brand_squatting", [])
    if squatted:
        score += 30
        reasons.append(f"Impersonating brand(s): {squatted} (+30)")

    # @ symbol in URL
    if features.get("has_at_symbol"):
        score += 15
        reasons.append("Contains @ symbol in URL (+15)")

    # Excessive hyphens
    hyphens = features.get("hyphen_count", 0)
    if hyphens > 2:
        score += 10
        reasons.append(f"Excessive hyphens ({hyphens}) in domain (+10)")

    # Long URL
    length = features.get("url_length", 0)
    if length > 75:
        score += 10
        reasons.append(f"Suspicious URL length ({length} chars) (+10)")

    # Multiple subdomains
    subdomains = features.get("subdomain_count", 0)
    if subdomains > 2:
        score += 10
        reasons.append(f"Too many subdomains ({subdomains}) (+10)")

    # No HTTPS
    if not features.get("has_https"):
        score += 10
        reasons.append("No HTTPS encryption (+10)")

    # Known legitimate domain reduces score
    if features.get("is_known_domain"):
        score = max(0, score - 30)
        reasons.append("Known legitimate domain (-30)")

    return min(score, 100), reasons


def get_risk_level(score):
    """Convert score to risk level."""
    if score >= 70:
        return "🔴 HIGH RISK", RED
    elif score >= 40:
        return "🟡 MEDIUM RISK", YELLOW
    else:
        return "🟢 LOW RISK", GREEN


def analyse_url(url):
    """Full analysis of a single URL."""
    features = extract_features(url)
    score, reasons = calculate_risk_score(features)
    level, colour = get_risk_level(score)

    print(f"\n{BOLD}{'─' * 60}{RESET}")
    print(f"{BOLD}URL:{RESET} {url}")
    print(f"{BOLD}Domain:{RESET} {features.get('domain', 'N/A')}")
    print(f"{BOLD}Risk Score:{RESET} {colour}{score}/100{RESET}")
    print(f"{BOLD}Risk Level:{RESET} {colour}{level}{RESET}")
    print(f"\n{BOLD}Analysis Breakdown:{RESET}")
    for reason in reasons:
        colour_r = RED if "+" in reason else GREEN
        print(f"  {colour_r}• {reason}{RESET}")

    print(f"\n{BOLD}Technical Details:{RESET}")
    print(f"  HTTPS       : {'✓ Yes' if features.get('has_https') else '✗ No'}")
    print(f"  IP Domain   : {'⚠ Yes' if features.get('has_ip') else 'No'}")
    print(f"  Hyphens     : {features.get('hyphen_count', 0)}")
    print(f"  URL Length  : {features.get('url_length', 0)} chars")
    print(f"  Subdomains  : {features.get('subdomain_count', 0)}")

    return score


def main():
    print(f"{BOLD}{CYAN}")
    print("  ╔══════════════════════════════════╗")
    print("  ║     PHISHING URL DETECTOR v1.0  ║")
    print("  ║       SOC Defence Tool          ║")
    print(f"  ╚══════════════════════════════════╝{RESET}\n")

    # Test URLs — mix of safe and phishing
    test_urls = [
        "https://www.google.com/search?q=python",
        "http://192.168.1.1/login/verify-account",
        "http://paypal-secure-login.xyz/update/password",
        "https://amazon-account-verify.tk/signin",
        "https://github.com/user/repo",
        "http://microsoft-verify@malicious.com/secure",
        "https://www.netflix.com/login",
        "http://free-winner-click-here.gq/claim?id=99999",
        "https://apple-id-suspended-urgent.online/verify",
        "https://linkedin.com/in/profile",
    ]

    print(f"{CYAN}[*] Analysing {len(test_urls)} URLs...{RESET}")
    print(f"{CYAN}[*] Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{RESET}")

    scores = []
    for url in test_urls:
        score = analyse_url(url)
        scores.append((url, score))

    # Summary
    print(f"\n{BOLD}{CYAN}{'=' * 60}")
    print("                    SUMMARY")
    print(f"{'=' * 60}{RESET}")

    high_risk   = [(u, s) for u, s in scores if s >= 70]
    medium_risk = [(u, s) for u, s in scores if 40 <= s < 70]
    low_risk    = [(u, s) for u, s in scores if s < 40]

    print(f"\n  {RED}High Risk URLs   : {len(high_risk)}{RESET}")
    print(f"  {YELLOW}Medium Risk URLs  : {len(medium_risk)}{RESET}")
    print(f"  {GREEN}Low Risk URLs     : {len(low_risk)}{RESET}")

    if high_risk:
        print(f"\n  {RED}{BOLD}⚠  HIGH RISK URLs DETECTED:{RESET}")
        for url, score in high_risk:
            print(f"  {RED}  • [{score}/100] {url}{RESET}")

    print(f"\n{GREEN}[✓] Analysis Complete!{RESET}")
    print(f"\n{CYAN}[TIP] You can add your own URLs to test_urls list to analyse them.{RESET}\n")


if __name__ == "__main__":
    main()
