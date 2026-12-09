# LinkSentinel – Phishing URL Awareness Tool

A one-day cybersecurity micro-project that checks URLs for common phishing warning patterns using simple Python rules. It does **not** use machine learning.

## Features
- Accepts a URL from the user.
- Checks URL length, `@` symbol, hyphens, IP-address hosts, shortened URLs, HTTPS, suspicious keywords and subdomain count.
- Produces a simple risk score and one of three labels: Lower Risk, Suspicious or High Risk.
- Explains which warning signals contributed to the result.
- Streamlit interface with a high-contrast dark theme.

## Requirements
- Python 3.9+
- Streamlit

## Run on Windows (PowerShell)
Open PowerShell in this folder and run:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
streamlit run app.py
```

The app normally opens at `http://localhost:8501`.

## Important limitations
This is an educational, rule-based demonstration. It does not query domain registration age, reputation databases, DNS, or the live contents of a website. A low-risk result does not mean a URL is guaranteed safe. Attackers can evade simple rules, and legitimate URLs can sometimes trigger warnings.

## Suggested presentation
1. Explain phishing in one or two sentences.
2. Show the URL input.
3. Demonstrate an ordinary-looking URL and a suspicious-looking example.
4. Explain the warning signals and risk score.
5. State the limitations and mention ML/reputation checks as future enhancements.

## Project details
- Project type: Cybersecurity micro-project
- Language: Python
- Interface: Streamlit
- Detection approach: Rule-based URL feature checks
