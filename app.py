import re
import ipaddress
from datetime import datetime, timezone
from urllib.parse import urlparse, urlunsplit

import requests
import streamlit as st


# ---------- Page configuration ----------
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

:root {
    --bg:#08111f;
    --panel:#101d30;
    --panel2:#14243a;
    --line:#263b55;
    --muted:#a9bad0;
    --text:#f3f7fc;
    --cyan:#55d6d0;
}
html, body, [class*="css"] {
    font-family:'DM Sans',sans-serif;
}
.stApp {
    background:radial-gradient(circle at 80% 0%, #17334b 0%, #0b1728 38%, #07111e 100%);
    color:var(--text);
}
.block-container {
    padding-top:2.2rem;
    padding-bottom:3rem;
    max-width:1200px;
}
h1,h2,h3 {
    font-family:'Space Grotesk',sans-serif !important;
    color:var(--text) !important;
}
p, label, .stMarkdown {
    color:var(--text);
}
[data-testid="stSidebar"] {
    background:#0b1727;
    border-right:1px solid var(--line);
}
[data-testid="stSidebar"] * {
    color:var(--text) !important;
}
.hero {
    padding:1.7rem 1.9rem;
    border:1px solid #29445e;
    border-radius:22px;
    background:linear-gradient(120deg,rgba(22,49,72,.97),rgba(13,29,48,.96));
    box-shadow:0 18px 50px rgba(0,0,0,.22);
    margin-bottom:1.3rem;
}
.eyebrow {
    color:var(--cyan);
    text-transform:uppercase;
    letter-spacing:2px;
    font-size:.75rem;
    font-weight:800;
}
.hero-title {
    font-family:'Space Grotesk',sans-serif;
    font-size:2.35rem;
    font-weight:700;
    line-height:1.15;
    margin:.45rem 0;
    color:#fff;
}
.hero-sub {
    color:#bfd0e3;
    font-size:1rem;
    max-width:760px;
}
.pill {
    display:inline-block;
    padding:.35rem .7rem;
    border:1px solid #3b637e;
    color:#a8f4ed;
    background:#15364a;
    border-radius:99px;
    font-size:.78rem;
    font-weight:700;
    margin-right:.35rem;
}
.panel {
    background:rgba(16,29,48,.92);
    border:1px solid var(--line);
    border-radius:18px;
    padding:1.2rem 1.3rem;
}
.metric {
    background:linear-gradient(145deg,#152940,#102035);
    border:1px solid #2a435e;
    border-radius:16px;
    padding:1rem 1.1rem;
    min-height:105px;
}
.metric-label {
    color:#9fb3ca;
    font-size:.82rem;
    font-weight:600;
}
.metric-value {
    color:#fff;
    font-family:'Space Grotesk',sans-serif;
    font-size:1.75rem;
    font-weight:700;
    margin-top:.25rem;
    overflow-wrap:anywhere;
}

.report-card {
    background:linear-gradient(145deg,rgba(18,29,44,.98),rgba(12,21,34,.98));
    border:1px solid #293b50;
    border-radius:16px;
    padding:1.15rem 1.25rem;
    margin:.45rem 0 1rem 0;
}
.report-heading {
    color:#f4f7fb;
    font-family:'Space Grotesk',sans-serif;
    font-size:1.02rem;
    font-weight:700;
    margin-bottom:.7rem;
}
.report-muted { color:#9eafc2; font-size:.83rem; }
.report-value { color:#f5f8fc; font-weight:700; overflow-wrap:anywhere; }
.verdict-title {
    font-family:'Space Grotesk',sans-serif;
    font-size:1.65rem;
    font-weight:800;
    margin:.15rem 0 .35rem 0;
}
.risk-track {
    height:13px;
    border-radius:99px;
    background:linear-gradient(90deg,#21a56b 0%,#a6b83e 34%,#d99a32 66%,#c84450 100%);
    margin:.85rem 0 .35rem 0;
    position:relative;
}
.risk-marker {
    position:absolute;
    top:-5px;
    width:4px;
    height:23px;
    border-radius:4px;
    background:#fff;
    box-shadow:0 0 0 2px rgba(0,0,0,.45);
}
.signal-row {
    background:#101d2b;
    border:1px solid #293b50;
    border-radius:11px;
    padding:.8rem .9rem;
    min-height:78px;
}
.signal-name { color:#9eafc2; font-size:.72rem; text-transform:uppercase; letter-spacing:.7px; }
.signal-value { color:#f3f7fb; font-weight:700; margin-top:.35rem; overflow-wrap:anywhere; }
.detail-row {
    display:flex;
    justify-content:space-between;
    gap:1rem;
    border-bottom:1px solid #26384c;
    padding:.55rem 0;
    font-size:.87rem;
}
.detail-row:last-child { border-bottom:0; }
.detail-label { color:#9eafc2; }
.detail-value { color:#f4f7fb; text-align:right; overflow-wrap:anywhere; }
.status-good { color:#59d6a0; }
.status-warn { color:#f2bd62; }
.status-bad { color:#ff737d; }

.small-muted {
    color:#a9bad0;
    font-size:.88rem;
}
.result-safe {
    background:rgba(25,135,84,.16);
    border:1px solid #2b9a70;
    border-radius:16px;
    padding:1.2rem;
}
.result-warn {
    background:rgba(217,150,40,.14);
    border:1px solid #c38b34;
    border-radius:16px;
    padding:1.2rem;
}
.result-danger {
    background:rgba(210,70,82,.15);
    border:1px solid #c84f5d;
    border-radius:16px;
    padding:1.2rem;
}
.stTextInput input {
    background:#0b192a !important;
    color:#fff !important;
    border:1px solid #38516d !important;
    border-radius:12px !important;
    min-height:3.1rem;
}
.stTextInput input::placeholder {
    color:#8297b0 !important;
}
.stButton>button, .stFormSubmitButton>button {
    background:linear-gradient(90deg,#42c9c2,#64e0cb);
    color:#06202b;
    border:0;
    border-radius:12px;
    font-weight:800;
    min-height:3rem;
    padding:0 1.4rem;
}
.stButton>button:hover, .stFormSubmitButton>button:hover {
    background:#8af0df;
    color:#06202b;
}
div[data-testid="stExpander"] {
    background:#101d30;
    border:1px solid #263b55;
    border-radius:14px;
}
hr {
    border-color:#263b55;
}
[data-testid="stMetric"] {
    background:#14243a;
    border:1px solid #2a435e;
    padding:1rem;
    border-radius:14px;
}
[data-testid="stMetricLabel"] {
    color:#a9bad0 !important;
}
[data-testid="stMetricValue"] {
    color:#fff !important;
}
</style>
""", unsafe_allow_html=True)


# ---------- Configuration ----------
OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
OPENPHISH_TIMEOUT_SECONDS = 20

SUSPICIOUS_WORDS = [
    "login", "verify", "verification", "account", "update", "secure",
    "password", "banking", "wallet", "signin", "confirm", "support"
]

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd",
    "cutt.ly", "rb.gy", "ow.ly"
}


# ---------- URL normalization ----------
def normalize_url(raw_url: str):
    """
    Normalize a URL for exact comparison.
    This function parses text only; it never visits the submitted URL.
    """
    value = raw_url.strip()
    if not value:
        return None

    if not re.match(r"^https?://", value, re.IGNORECASE):
        value = "http://" + value

    try:
        parsed = urlparse(value)
        scheme = parsed.scheme.lower()

        if scheme not in {"http", "https"} or not parsed.hostname:
            return None

        hostname = parsed.hostname.lower()

        try:
            port = parsed.port
        except ValueError:
            return None

        # Preserve user-info if present so suspicious @ URLs are not
        # accidentally normalized into a different destination.
        user_info = ""
        if "@" in parsed.netloc:
            user_info = parsed.netloc.rsplit("@", 1)[0] + "@"

        if ":" in hostname and not hostname.startswith("["):
            hostname = f"[{hostname}]"

        netloc = user_info + hostname

        if port and not (
            (scheme == "http" and port == 80)
            or (scheme == "https" and port == 443)
        ):
            netloc += f":{port}"

        path = parsed.path or "/"

        return urlunsplit((
            scheme,
            netloc,
            path,
            parsed.query,
            ""  # Fragments are not sent to web servers.
        ))
    except (ValueError, TypeError):
        return None


def url_candidates(raw_url: str):
    """
    If the user omitted a scheme, check both HTTP and HTTPS spellings
    against the feed. If a scheme was supplied, preserve it.
    """
    value = raw_url.strip()
    if re.match(r"^https?://", value, re.IGNORECASE):
        possible_values = [value]
    else:
        possible_values = ["http://" + value, "https://" + value]

    return {
        normalized
        for item in possible_values
        if (normalized := normalize_url(item))
    }


# ---------- OpenPhish threat intelligence ----------
@st.cache_data(ttl=3600, show_spinner=False)
def load_openphish_feed():
    """
    Download the OpenPhish community feed.
    Only the feed URL is requested; submitted URLs are never fetched.
    Cached for one hour per running Streamlit server.
    """
    try:
        response = requests.get(
            OPENPHISH_FEED_URL,
            headers={"User-Agent": "LinkSentinel-Academic-Project/1.0"},
            timeout=OPENPHISH_TIMEOUT_SECONDS,
        )
        response.raise_for_status()

        feed_entries = set()
        for line in response.text.splitlines():
            entry = line.strip()
            if not entry or entry.startswith("#"):
                continue

            normalized = normalize_url(entry)
            if normalized:
                feed_entries.add(normalized)

        if not feed_entries:
            raise ValueError("The feed returned no usable URL entries.")

        return {
            "urls": feed_entries,
            "error": None,
            "fetched_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        }

    except requests.RequestException as error:
        return {
            "urls": set(),
            "error": f"Network/feed request failed: {error}",
            "fetched_at": None,
        }
    except ValueError as error:
        return {
            "urls": set(),
            "error": str(error),
            "fetched_at": None,
        }


def check_openphish_match(raw_url: str, feed_urls: set):
    """Return the exact normalized feed match, or None."""
    matches = url_candidates(raw_url).intersection(feed_urls)
    return sorted(matches)[0] if matches else None


# ---------- Rule-based URL analysis ----------
def analyze_url(raw_url: str):
    value = raw_url.strip()
    if not value:
        return None

    candidate = value if re.match(r"^https?://", value, re.IGNORECASE) else "http://" + value

    try:
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower()
    except ValueError:
        return {"error": "Please enter a valid URL."}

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
        reasons.append((
            "At symbol (@)",
            "The @ symbol can hide the actual destination.",
            3
        ))

    if host.count("-") >= 2:
        score += 2
        reasons.append((
            "Multiple hyphens",
            "Several hyphens appear in the domain name.",
            2
        ))
    elif "-" in host:
        score += 1
        reasons.append((
            "Hyphen in domain",
            "A hyphen appears in the domain name.",
            1
        ))

    try:
        ipaddress.ip_address(host)
        score += 3
        reasons.append((
            "IP address host",
            "The link uses an IP address instead of a normal domain.",
            3
        ))
    except ValueError:
        pass

    if host in SHORTENERS:
        score += 2
        reasons.append((
            "Shortened URL",
            "The destination is hidden behind a URL-shortening service.",
            2
        ))

    if parsed.scheme.lower() != "https":
        score += 1
        reasons.append((
            "No HTTPS",
            "The URL does not use HTTPS.",
            1
        ))

    matched_words = [word for word in SUSPICIOUS_WORDS if word in value.lower()]
    if matched_words:
        points = min(2, len(matched_words))
        score += points
        reasons.append((
            "Sensitive keywords",
            "Found: " + ", ".join(matched_words[:5]) + ".",
            points
        ))

    if len(host.split(".")) >= 5:
        score += 1
        reasons.append((
            "Many subdomains",
            "The domain contains several subdomain levels.",
            1
        ))

    if score >= 6:
        label, level, css = "High Risk", "danger", "result-danger"
        advice = (
            "Avoid opening this link unless you can independently verify "
            "the sender and destination."
        )
    elif score >= 3:
        label, level, css = "Suspicious", "warn", "result-warn"
        advice = (
            "Be careful. Verify the exact domain through an independent "
            "trusted source."
        )
    else:
        label, level, css = "Lower Risk", "safe", "result-safe"
        advice = (
            "No strong warning patterns were detected. This does not prove "
            "the website is safe."
        )

    return {
        "url": value,
        "host": host,
        "score": score,
        "label": label,
        "level": level,
        "css": css,
        "reasons": reasons,
        "advice": advice,
    }


# ---------- Sidebar ----------
with st.sidebar:
    st.markdown("## 🛡️ LinkSentinel")
    st.caption("Rule-based URL security checker + threat intelligence")
    st.markdown("---")

    st.markdown("### 🌐 Threat Intelligence")

    refresh_feed = st.button(
        "↻ Refresh OpenPhish Feed",
        use_container_width=True,
        help="Clear the cached feed and download it again."
    )
    if refresh_feed:
        load_openphish_feed.clear()

    with st.spinner("Checking OpenPhish feed..."):
        feed_data = load_openphish_feed()

    if feed_data["error"]:
        st.warning("Threat feed unavailable")
        st.caption("Local rule-based analysis remains available.")
        with st.expander("Feed error details"):
            st.code(feed_data["error"])
    else:
        st.success("OpenPhish feed connected")
        st.metric("Threat URLs loaded", f'{len(feed_data["urls"]):,}')
        st.caption(f'Fetched: {feed_data["fetched_at"]}')

    st.markdown("---")
    st.markdown("### How it works")
    st.write(
        "LinkSentinel checks the submitted URL against a threat-intelligence "
        "feed and analyzes common warning patterns."
    )

    st.markdown("### Risk levels")
    st.markdown("🟢 **0–2** · Lower Risk")
    st.markdown("🟠 **3–5** · Suspicious")
    st.markdown("🔴 **6+** · High Risk")

    st.markdown("---")
    st.caption(
        "Educational micro-project · No ML model · "
        "Submitted websites are never opened."
    )


# ---------- Header ----------
st.markdown("""
<div class="hero">
  <div class="eyebrow">CYBERSECURITY · URL ANALYSIS</div>
  <div class="hero-title">Know the link before<br>you click.</div>
  <div class="hero-sub">
    A phishing URL awareness tool combining threat-intelligence matching
    with rule-based URL analysis. Understand why a link may deserve caution.
  </div>
  <div style="margin-top:1rem">
    <span class="pill">Rule-based detection</span>
    <span class="pill">OpenPhish feed</span>
    <span class="pill">No website crawling</span>
  </div>
</div>
""", unsafe_allow_html=True)


# ---------- Main input and explanation ----------
left, right = st.columns([1.55, 1], gap="large")

with left:
    st.markdown("### 🔎 Scan a URL")
    st.markdown(
        '<div class="small-muted">Paste a website address below. '
        'You can include or omit https://.</div>',
        unsafe_allow_html=True
    )

    with st.form("url_scan", clear_on_submit=False):
        url_input = st.text_input(
            "Website URL",
            placeholder="https://example.com/account"
        )
        submitted = st.form_submit_button(
            "Analyze URL  →",
            use_container_width=True
        )

with right:
    st.markdown("### What gets checked?")
    st.markdown("""
    <div class="panel">
      <p>🌐 <b>Threat intelligence</b><br>
      <span class="small-muted">Exact URL comparison with OpenPhish feed entries</span></p>
      <p>↗ <b>URL structure</b><br>
      <span class="small-muted">Length, hyphens and subdomains</span></p>
      <p>◎ <b>Destination clues</b><br>
      <span class="small-muted">IP address hosts and shortened links</span></p>
      <p>⌁ <b>Potential lures</b><br>
      <span class="small-muted">Words often used in deceptive links</span></p>
      <p style="margin-bottom:0">🔒 <b>Connection signal</b><br>
      <span class="small-muted">Whether HTTPS is used</span></p>
    </div>
    """, unsafe_allow_html=True)


# ---------- Analysis results ----------
if submitted:
    result = analyze_url(url_input)

    if not result:
        st.warning("Enter a URL first.")

    elif result.get("error"):
        st.error(result["error"])

    else:
        intel_match = None
        feed_available = not bool(feed_data["error"])
        if feed_available:
            intel_match = check_openphish_match(url_input, feed_data["urls"])

        # The threat-intelligence match takes priority over the heuristic score.
        if intel_match:
            final_label = "HIGH RISK — KNOWN PHISHING"
            final_css = "result-danger"
            final_advice = (
                "This exact normalized URL appears in the OpenPhish Community Feed. "
                "Do not open it, even if the heuristic score is low."
            )
            verdict_source = "OpenPhish threat-intelligence match"
            marker_percent = 100
            verdict_color = "#ff737d"
        elif not feed_available:
            final_label = "INCOMPLETE CHECK"
            final_css = "result-warn"
            final_advice = (
                "The threat-intelligence feed could not be checked. "
                "The heuristic result below is available, but this scan is incomplete."
            )
            verdict_source = "Heuristic analysis only — OpenPhish unavailable"
            marker_percent = min(100, max(0, result["score"] / 12 * 100))
            verdict_color = "#f2bd62"
        else:
            final_label = result["label"].upper()
            final_css = result["css"]
            final_advice = result["advice"]
            verdict_source = "OpenPhish exact-match check + rule-based analysis"
            marker_percent = min(100, max(0, result["score"] / 12 * 100))
            verdict_color = (
                "#59d6a0" if result["score"] <= 2
                else "#f2bd62" if result["score"] <= 5
                else "#ff737d"
            )

        st.markdown("---")
        st.markdown("## Website Safety Report")
        st.markdown(
            '<div class="report-muted">URL analysis report · Generated '
            + datetime.now().strftime("%d %b %Y, %I:%M %p")
            + '</div>',
            unsafe_allow_html=True
        )

        # Main verdict panel
        st.markdown(
            '<div class="' + final_css + '">'
            '<div class="report-muted">LINKSENTINEL SAFETY SUMMARY</div>'
            '<div class="verdict-title" style="color:' + verdict_color + '">'
            + final_label + '</div>'
            '<div>' + final_advice + '</div>'
            '<div class="report-muted" style="margin-top:.65rem">Verdict source: '
            + verdict_source + '</div>'
            '</div>',
            unsafe_allow_html=True
        )

        # Risk spectrum: score is explicitly heuristic, not a probability.
        st.markdown(
            '<div class="report-card">'
            '<div class="report-heading">Heuristic risk indicator</div>'
            '<div style="display:flex;justify-content:space-between;gap:.5rem">'
            '<span class="report-muted">Lower Risk</span>'
            '<span class="report-muted">Suspicious</span>'
            '<span class="report-muted">High Risk</span></div>'
            '<div class="risk-track"><div class="risk-marker" style="left:'
            + str(marker_percent) + '%"></div></div>'
            '<div class="report-muted">Heuristic score: <b style="color:#fff">'
            + str(result["score"]) + ' / 12+</b> · This is a rule score, not a probability.</div>'
            '</div>',
            unsafe_allow_html=True
        )

        # Key signals based only on information the app actually has.
        protocol = urlparse(
            result["url"] if re.match(r"^https?://", result["url"], re.I)
            else "http://" + result["url"]
        ).scheme.upper()
        https_status = protocol == "HTTPS"
        feed_status = (
            "Exact match found" if intel_match
            else "No exact match" if feed_available
            else "Unavailable"
        )
        feed_class = "status-bad" if intel_match else "status-good" if feed_available else "status-warn"
        https_class = "status-good" if https_status else "status-warn"

        st.markdown("### Key Signals")
        signal_cols = st.columns(3)
        signal_data = [
            ("THREAT FEED", feed_status, feed_class),
            ("CONNECTION", protocol, https_class),
            ("HEURISTIC SCORE", f'{result["score"]} / 12+', ""),
        ]
        for col, (name, value, css_class) in zip(signal_cols, signal_data):
            with col:
                st.markdown(
                    '<div class="signal-row"><div class="signal-name">'
                    + name + '</div><div class="signal-value ' + css_class + '">'
                    + value + '</div></div>',
                    unsafe_allow_html=True
                )

        st.markdown("### About " + result["host"])
        left, right = st.columns(2, gap="medium")

        with left:
            st.markdown(
                '<div class="report-card"><div class="report-heading">Website Details</div>'
                '<div class="detail-row"><span class="detail-label">Domain</span>'
                '<span class="detail-value">' + result["host"] + '</span></div>'
                '<div class="detail-row"><span class="detail-label">Protocol</span>'
                '<span class="detail-value">' + protocol + '</span></div>'
                '<div class="detail-row"><span class="detail-label">URL length</span>'
                '<span class="detail-value">' + str(len(result["url"])) + ' characters</span></div>'
                '<div class="detail-row"><span class="detail-label">Subdomain levels</span>'
                '<span class="detail-value">' + str(max(0, len(result["host"].split(".")) - 2)) + '</span></div>'
                '</div>',
                unsafe_allow_html=True
            )

        with right:
            feed_detail = (
                "Listed in OpenPhish Community Feed" if intel_match
                else "No exact URL match in loaded feed" if feed_available
                else "Could not retrieve feed"
            )
            st.markdown(
                '<div class="report-card"><div class="report-heading">Threat Detection</div>'
                '<div class="detail-row"><span class="detail-label">OpenPhish status</span>'
                '<span class="detail-value ' + feed_class + '">' + feed_status + '</span></div>'
                '<div class="detail-row"><span class="detail-label">Feed details</span>'
                '<span class="detail-value">' + feed_detail + '</span></div>'
                '<div class="detail-row"><span class="detail-label">Heuristic result</span>'
                '<span class="detail-value">' + result["label"] + '</span></div>'
                '<div class="detail-row"><span class="detail-label">Feed refreshed</span>'
                '<span class="detail-value">' + (feed_data["fetched_at"] or "Not available") + '</span></div>'
                '</div>',
                unsafe_allow_html=True
            )

        st.markdown("### Detailed Analysis")
        st.markdown(
            '<div class="report-card"><div class="report-heading">Rule-based signals</div>',
            unsafe_allow_html=True
        )
        if result["reasons"]:
            for title, detail, points in result["reasons"]:
                st.markdown(
                    '<div class="detail-row"><span><b>' + title
                    + '</b><br><span class="report-muted">' + detail
                    + '</span></span><span class="detail-value">+'
                    + str(points) + ' point(s)</span></div>',
                    unsafe_allow_html=True
                )
        else:
            st.markdown(
                '<div class="status-good">No warning patterns were detected by the current rules.</div>',
                unsafe_allow_html=True
            )
        st.markdown('</div>', unsafe_allow_html=True)

        with st.expander("View scanned URL and matching intelligence entry"):
            st.code(result["url"], language="text")
            if intel_match:
                st.caption("Exact normalized OpenPhish feed entry:")
                st.code(intel_match, language="text")
            elif not feed_available:
                st.error(feed_data["error"])
            else:
                st.caption("No exact normalized URL match was found in the loaded feed.")

        st.info(
            "Important: LinkSentinel does not visit the submitted website. "
            "OpenPhish matching is exact-URL matching, so a missing match does not "
            "prove safety. Domain age, popularity, country, certificate details and "
            "live reputation are not currently measured by this project."
        )

else:
    st.markdown("---")
    st.markdown("### Ready to check a website?")
    st.markdown(
        '<div class="small-muted">Paste a URL above to generate a safety report. '
        'The scanner compares it with the OpenPhish community feed and checks '
        'common URL warning patterns.</div>',
        unsafe_allow_html=True
    )

    samples = [
        ("Ordinary-looking URL", "https://example.com"),
        ("Suspicious-looking URL", "http://secure-account-verify.example-login.com/update"),
        ("IP address URL", "http://192.0.2.10/login"),
    ]
    cols = st.columns(3)
    for col, (label, sample) in zip(cols, samples):
        with col:
            st.markdown(
                '<div class="panel"><b>' + label + '</b><p '
                'class="small-muted" style="overflow-wrap:anywhere">'
                + sample + '</p></div>',
                unsafe_allow_html=True
            )


# ---------- Footer ----------
st.markdown("---")
st.markdown("""
<div style="text-align:center;color:#8fa5bd;font-size:.82rem">
  LINK SENTINEL · PHISHING URL AWARENESS MICRO-PROJECT<br>
  <span>OpenPhish community feed + rule-based heuristics ·
  Submitted URLs are not opened by this app</span>
</div>
""", unsafe_allow_html=True)
