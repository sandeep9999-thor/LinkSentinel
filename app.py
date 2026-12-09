import re
import ipaddress
from urllib.parse import urlparse
import streamlit as st

st.set_page_config(
    page_title="LinkSentinel | URL Security",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------- Visual design ----------
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700;800&family=Space+Grotesk:wght@500;600;700&display=swap');

:root { --bg:#08111f; --panel:#101d30; --panel2:#14243a; --line:#263b55; --muted:#a9bad0; --text:#f3f7fc; --cyan:#55d6d0; }
html, body, [class*="css"] { font-family:'DM Sans',sans-serif; }
.stApp { background: radial-gradient(circle at 80% 0%, #17334b 0%, #0b1728 38%, #07111e 100%); color:var(--text); }
.block-container { padding-top:2.2rem; padding-bottom:3rem; max-width:1200px; }
h1,h2,h3 { font-family:'Space Grotesk',sans-serif !important; color:var(--text) !important; }
p, label, .stMarkdown { color:var(--text); }
[data-testid="stSidebar"] { background:#0b1727; border-right:1px solid var(--line); }
[data-testid="stSidebar"] * { color:var(--text) !important; }
.hero { padding:1.7rem 1.9rem; border:1px solid #29445e; border-radius:22px; background:linear-gradient(120deg,rgba(22,49,72,.97),rgba(13,29,48,.96)); box-shadow:0 18px 50px rgba(0,0,0,.22); margin-bottom:1.3rem; }
.eyebrow { color:var(--cyan); text-transform:uppercase; letter-spacing:2px; font-size:.75rem; font-weight:800; }
.hero-title { font-family:'Space Grotesk',sans-serif; font-size:2.35rem; font-weight:700; line-height:1.15; margin:.45rem 0; color:#fff; }
.hero-sub { color:#bfd0e3; font-size:1rem; max-width:760px; }
.pill { display:inline-block; padding:.35rem .7rem; border:1px solid #3b637e; color:#a8f4ed; background:#15364a; border-radius:99px; font-size:.78rem; font-weight:700; margin-right:.35rem; }
.panel { background:rgba(16,29,48,.92); border:1px solid var(--line); border-radius:18px; padding:1.2rem 1.3rem; }
.metric { background:linear-gradient(145deg,#152940,#102035); border:1px solid #2a435e; border-radius:16px; padding:1rem 1.1rem; min-height:105px; }
.metric-label { color:#9fb3ca; font-size:.82rem; font-weight:600; }
.metric-value { color:#fff; font-family:'Space Grotesk',sans-serif; font-size:1.75rem; font-weight:700; margin-top:.25rem; }
.small-muted { color:#a9bad0; font-size:.88rem; }
.result-safe { background:rgba(25,135,84,.16); border:1px solid #2b9a70; border-radius:16px; padding:1.2rem; }
.result-warn { background:rgba(217,150,40,.14); border:1px solid #c38b34; border-radius:16px; padding:1.2rem; }
.result-danger { background:rgba(210,70,82,.15); border:1px solid #c84f5d; border-radius:16px; padding:1.2rem; }
.stTextInput input { background:#0b192a !important; color:#fff !important; border:1px solid #38516d !important; border-radius:12px !important; min-height:3.1rem; }
.stTextInput input::placeholder { color:#8297b0 !important; }
.stButton>button { background:linear-gradient(90deg,#42c9c2,#64e0cb); color:#06202b; border:0; border-radius:12px; font-weight:800; min-height:3rem; padding:0 1.4rem; }
.stButton>button:hover { background:#8af0df; color:#06202b; }
div[data-testid="stExpander"] { background:#101d30; border:1px solid #263b55; border-radius:14px; }
hr { border-color:#263b55; }
[data-testid="stMetric"] { background:#14243a; border:1px solid #2a435e; padding:1rem; border-radius:14px; }
[data-testid="stMetricLabel"] { color:#a9bad0 !important; }
[data-testid="stMetricValue"] { color:#fff !important; }
</style>
""", unsafe_allow_html=True)

# ---------- Rule-based URL analysis ----------
SUSPICIOUS_WORDS = [
    "login", "verify", "verification", "account", "update", "secure",
    "password", "banking", "wallet", "signin", "confirm", "support"
]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "ow.ly"}

def analyze_url(raw_url: str):
    value = raw_url.strip()
    if not value:
        return None

    candidate = value if re.match(r"^https?://", value, re.I) else "http://" + value
    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower()
    if not host:
        return {"error": "Please enter a valid URL with a domain name."}

    reasons = []
    score = 0

    if len(value) > 75:
        score += 2
        reasons.append(("Long URL", "The URL is unusually long.", 2))
    elif len(value) > 54:
        score += 1
        reasons.append(("URL length", "The URL is longer than typical.", 1))

    if "@" in value:
        score += 3
        reasons.append(("At symbol (@)", "The @ symbol can hide the actual destination.", 3))

    if host.count("-") >= 2:
        score += 2
        reasons.append(("Multiple hyphens", "Several hyphens appear in the domain name.", 2))
    elif "-" in host:
        score += 1
        reasons.append(("Hyphen in domain", "A hyphen appears in the domain name.", 1))

    try:
        ipaddress.ip_address(host)
        score += 3
        reasons.append(("IP address host", "The link uses an IP address instead of a normal domain.", 3))
    except ValueError:
        pass

    if host in SHORTENERS:
        score += 2
        reasons.append(("Shortened URL", "The destination is hidden behind a URL-shortening service.", 2))

    if parsed.scheme.lower() != "https":
        score += 1
        reasons.append(("No HTTPS", "The URL does not use HTTPS.", 1))

    matched_words = [word for word in SUSPICIOUS_WORDS if word in value.lower()]
    if matched_words:
        score += min(2, len(matched_words))
        reasons.append(("Sensitive keywords", "Found: " + ", ".join(matched_words[:5]) + ".", min(2, len(matched_words))))

    if len(host.split(".")) >= 5:
        score += 1
        reasons.append(("Many subdomains", "The domain contains several subdomain levels.", 1))

    if score >= 6:
        label, level, css = "High Risk", "danger", "result-danger"
        advice = "Avoid opening this link unless you can independently verify the sender and destination."
    elif score >= 3:
        label, level, css = "Suspicious", "warn", "result-warn"
        advice = "Be careful. Verify the exact domain through an independent trusted source."
    else:
        label, level, css = "Lower Risk", "safe", "result-safe"
        advice = "No strong warning patterns were detected. This does not prove the website is safe."

    return {
        "url": value, "host": host, "score": score, "label": label,
        "level": level, "css": css, "reasons": reasons, "advice": advice
    }

# ---------- Sidebar ----------
with st.sidebar:
    st.markdown("## 🛡️ LinkSentinel")
    st.caption("Rule-based URL security checker")
    st.markdown("---")
    st.markdown("### How it works")
    st.write("The app checks a URL for common warning patterns and assigns a simple risk score.")
    st.markdown("### Risk levels")
    st.markdown("🟢 **0–2** · Lower Risk")
    st.markdown("🟠 **3–5** · Suspicious")
    st.markdown("🔴 **6+** · High Risk")
    st.markdown("---")
    st.caption("Educational micro-project · No ML model or live website crawling")

# ---------- Header ----------
st.markdown("""
<div class="hero">
  <div class="eyebrow">CYBERSECURITY · URL ANALYSIS</div>
  <div class="hero-title">Know the link before<br>you click.</div>
  <div class="hero-sub">A simple rule-based phishing URL awareness tool. Check common URL warning signs and understand why a link may deserve extra caution.</div>
  <div style="margin-top:1rem">
    <span class="pill">Rule-based detection</span>
    <span class="pill">Instant analysis</span>
    <span class="pill">Privacy-friendly</span>
  </div>
</div>
""", unsafe_allow_html=True)

left, right = st.columns([1.55, 1], gap="large")
with left:
    st.markdown("### 🔎 Scan a URL")
    st.markdown('<div class="small-muted">Paste a website address below. You can include or omit https://.</div>', unsafe_allow_html=True)
    with st.form("url_scan", clear_on_submit=False):
        url_input = st.text_input("Website URL", placeholder="https://example.com/account")
        submitted = st.form_submit_button("Analyze URL  →", use_container_width=True)

with right:
    st.markdown("### What gets checked?")
    st.markdown("""
    <div class="panel">
      <p>↗ <b>URL structure</b><br><span class="small-muted">Length, hyphens and subdomains</span></p>
      <p>◎ <b>Destination clues</b><br><span class="small-muted">IP address hosts and shortened links</span></p>
      <p>⌁ <b>Potential lures</b><br><span class="small-muted">Words often used in deceptive links</span></p>
      <p style="margin-bottom:0">🔒 <b>Connection signal</b><br><span class="small-muted">Whether HTTPS is used</span></p>
    </div>
    """, unsafe_allow_html=True)

if submitted:
    result = analyze_url(url_input)
    if not result:
        st.warning("Enter a URL first.")
    elif result.get("error"):
        st.error(result["error"])
    else:
        st.markdown("---")
        st.markdown("### Analysis result")
        c1, c2, c3 = st.columns(3)
        with c1:
            st.markdown('<div class="metric"><div class="metric-label">RISK SCORE</div><div class="metric-value">' + str(result["score"]) + ' / 12+</div></div>', unsafe_allow_html=True)
        with c2:
            st.markdown('<div class="metric"><div class="metric-label">DETECTION</div><div class="metric-value">' + result["label"] + '</div></div>', unsafe_allow_html=True)
        with c3:
            st.markdown('<div class="metric"><div class="metric-label">DOMAIN</div><div class="metric-value" style="font-size:1.1rem;overflow-wrap:anywhere">' + result["host"] + '</div></div>', unsafe_allow_html=True)

        st.markdown("")
        st.markdown('<div class="' + result["css"] + '"><h3 style="margin:0 0 .35rem 0">' + result["label"] + '</h3><div>' + result["advice"] + '</div></div>', unsafe_allow_html=True)

        st.markdown("#### Signals found")
        if result["reasons"]:
            for title, detail, points in result["reasons"]:
                with st.container(border=True):
                    a, b = st.columns([1, 8])
                    a.markdown(f"**+{points}**")
                    b.markdown(f"**{title}**  \n<span class='small-muted'>{detail}</span>", unsafe_allow_html=True)
        else:
            st.success("No warning patterns were detected by these basic checks.")

        st.caption("This is a rule-based educational checker, not a reputation service. A low-risk result is not a guarantee of safety; sophisticated phishing links may look normal.")

else:
    st.markdown("---")
    st.markdown("### Try a sample")
    st.markdown('<div class="small-muted">Use these examples to demonstrate how different URL patterns affect the risk score. They are illustrative strings, not live-site checks.</div>', unsafe_allow_html=True)
    samples = [
        ("Ordinary-looking URL", "https://example.com"),
        ("Suspicious-looking URL", "http://secure-account-verify.example-login.com/update"),
        ("IP address URL", "http://192.0.2.10/login"),
    ]
    cols = st.columns(3)
    for col, (label, sample) in zip(cols, samples):
        with col:
            st.markdown('<div class="panel"><b>' + label + '</b><p class="small-muted" style="overflow-wrap:anywhere">' + sample + '</p></div>', unsafe_allow_html=True)

st.markdown("---")
st.markdown("""
<div style="text-align:center;color:#8fa5bd;font-size:.82rem">
  LINK SENTINEL · PHISHING URL AWARENESS MICRO-PROJECT<br>
  <span>Rule-based heuristics only · No URL is opened or transmitted by this app</span>
</div>
""", unsafe_allow_html=True)
