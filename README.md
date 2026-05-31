# 🎣 Phishing URL Detector

> A heuristic-based Python tool that analyses URLs for phishing indicators, assigns a risk score (0–100), and classifies links as Safe, Suspicious, or Dangerous — with detailed breakdown of why.

---

## 📌 About The Project

Phishing attacks account for over 80% of reported security incidents. Attackers craft deceptive URLs that mimic legitimate brands to steal credentials.

This tool analyses URLs using pattern matching and heuristic scoring to detect:
- Brand impersonation (PayPal, Amazon, Apple, Microsoft)
- Suspicious TLDs (.xyz, .tk, .gq, .online)
- IP-based domains
- Excessive hyphens, long URLs, @ symbols
- Missing HTTPS

Built to simulate the URL analysis performed by web proxies and email security gateways.

---

## 🛠️ Tech Stack

| Tool | Purpose |
|------|---------|
| Python 3 | Core language |
| `urllib.parse` | URL parsing and decomposition |
| `re` | Pattern matching |
| `datetime` | Scan timestamping |

---

## ✨ Features

- ✅ Risk scoring system (0–100)
- ✅ Brand squatting detection (15+ major brands)
- ✅ Suspicious keyword analysis
- ✅ TLD reputation checking
- ✅ IP-based domain detection
- ✅ Colour-coded risk levels (🟢 Low / 🟡 Medium / 🔴 High)
- ✅ Detailed per-URL analysis breakdown
- ✅ Batch URL scanning with summary report

---

## 🚀 Getting Started

### Prerequisites
```bash
Python 3.x
```

### Installation
```bash
# Clone the repository
git clone https://github.com/Slen01/phishing-url-detector.git

# Navigate to project
cd phishing-url-detector
```

### Run
```bash
python phishing_detector.py
```

---

## 📸 Sample Output

```
URL: http://paypal-secure-login.xyz/update/password
Domain: paypal-secure-login.xyz
Risk Score: 85/100
Risk Level: 🔴 HIGH RISK

Analysis Breakdown:
  • Contains suspicious keywords ['login', 'update', 'secure', 'paypal', 'password'] (+25)
  • Uses suspicious TLD (+20)
  • Impersonating brand(s): ['paypal'] (+30)
  • No HTTPS encryption (+10)
```

---

## 📊 Risk Scoring System

| Score Range | Risk Level | Action |
|-------------|-----------|--------|
| 0 – 39 | 🟢 LOW RISK | Safe to visit |
| 40 – 69 | 🟡 MEDIUM RISK | Proceed with caution |
| 70 – 100 | 🔴 HIGH RISK | Do NOT visit |

---

## ⚙️ Add Your Own URLs

Open `phishing_detector.py` and add to the `test_urls` list:

```python
test_urls = [
    "https://your-url-here.com",
    "http://suspicious-site.xyz/login",
    # Add more URLs to analyse
]
```

---

## 📁 Project Structure

```
phishing-url-detector/
├── phishing_detector.py    # Main detection script
└── README.md
```

---

## 🔗 Real-World Application

This tool replicates logic used in:
- **Email security gateways** — Proofpoint, Mimecast
- **Web proxies** — Zscaler, Symantec
- **Browser extensions** — Google Safe Browsing
- **SOC phishing triage** workflows

---

## 🎯 Use Cases

- Email phishing link analysis
- SOC triage automation
- Security awareness training
- Web gateway simulation

---

## 👩‍💻 Author

**Madhura Meenatchi**
- GitHub: [@Slen01](https://github.com/Slen01)
- LinkedIn: [Madhura Meenatchi](https://www.linkedin.com/in/madhura-meenatchi-anbu-326865281)
- CEH | CHFI | Cybersecurity Engineer

---

## 📜 License

MIT License — Free to use and modify with attribution.

---

> ⭐ Star this repo if it helped you detect phishing URLs!
