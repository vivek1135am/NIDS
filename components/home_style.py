"""Hero card, clock and CSS for the AI-NIDS first page (same look as the AQI dashboard)."""
import streamlit as st
import streamlit.components.v1 as components

PROJECT = {
    "title": "AI-Based Network Intrusion Detection System",
    "badge": "MAJOR PROJECT - II · MACHINE LEARNING · DEEP LEARNING",
    "subtitle": "Detect and analyse network attacks on NSL-KDD connection records "
                "using machine learning and neural network models.",
    "students": [
        {"name": "Vivek Sharma", "roll": "762/23", "univ_roll": "2302021"},
        {"name": "Tanish Khosla", "roll": "756/23", "univ_roll": "2302015"},
    ],
    "guide": "Er. Rohit Salota",
    "coordinator": "Dr. Navleen Singh Rekhi",
    "designation": "Project Supervisor",
    "dept": "Department of CSE (AI & ML)",
}

CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
html, body, [class*="css"], .stApp { font-family: 'Inter', sans-serif; }

.stApp {
    background:
        radial-gradient(1200px 600px at 8% -10%, rgba(56,189,248,.14), transparent 60%),
        radial-gradient(900px 500px at 100% 0%, rgba(167,139,250,.14), transparent 60%),
        #0b1020;
}
#MainMenu, footer { visibility: hidden; }
header[data-testid="stHeader"] { background: transparent; }
.block-container { padding-top: 1.6rem; padding-bottom: 3rem; max-width: 1400px; }

.stButton button {
    background: linear-gradient(135deg, #38bdf8, #818cf8);
    color: #06101f; font-weight: 700; border: 0; border-radius: 12px;
    padding: .6rem 1rem; transition: transform .15s ease, box-shadow .15s ease;
}
.stButton button:hover { transform: translateY(-1px); color: #06101f;
    box-shadow: 0 8px 24px rgba(56,189,248,.35); }

.hero {
    position: relative; overflow: hidden; padding: 34px 38px; border-radius: 24px;
    background: linear-gradient(135deg, rgba(56,189,248,.16), rgba(129,140,248,.14) 55%, rgba(244,114,182,.10));
    border: 1px solid rgba(148,163,184,.18); box-shadow: 0 20px 60px rgba(0,0,0,.35);
    margin-bottom: 22px;
}
.hero:after { content: ""; position: absolute; right: -80px; top: -80px; width: 280px; height: 280px;
    border-radius: 50%; background: radial-gradient(circle, rgba(56,189,248,.35), transparent 70%); }
.hero-badge { display: inline-block; font-size: 11px; font-weight: 700; letter-spacing: .16em;
    color: #7dd3fc; background: rgba(56,189,248,.12); border: 1px solid rgba(56,189,248,.35);
    padding: 5px 12px; border-radius: 999px; margin-bottom: 14px; }
.hero h1 { margin: 0; font-size: 2.6rem; font-weight: 800; line-height: 1.1; letter-spacing: -.02em;
    background: linear-gradient(90deg, #ffffff, #93c5fd 60%, #c4b5fd);
    -webkit-background-clip: text; background-clip: text; color: transparent; }
.hero p { margin: 10px 0 18px; color: #a9b7d6; font-size: 1.02rem; max-width: 760px; }
.chips { display: flex; flex-wrap: wrap; gap: 10px; position: relative; z-index: 2; }
.chip { font-size: 13px; color: #dbe4ff; padding: 7px 14px; border-radius: 12px;
    background: rgba(15,23,42,.55); border: 1px solid rgba(148,163,184,.2); }
.chip b { color: #fff; }
.chip span { color: #7dd3fc; font-weight: 600; margin-right: 6px; }

.section-title { font-size: 13px; font-weight: 700; letter-spacing: .14em; text-transform: uppercase;
    color: #8fa3cc; margin: 26px 0 12px; }
.panel { padding: 20px 22px; border-radius: 20px; background: rgba(18,26,51,.72);
    border: 1px solid rgba(148,163,184,.14); box-shadow: 0 10px 30px rgba(0,0,0,.25); }

div[data-testid="stMetric"] { padding: 16px 18px; border-radius: 18px;
    background: rgba(18,26,51,.78); border: 1px solid rgba(148,163,184,.14);
    transition: transform .18s ease, border-color .18s ease; }
div[data-testid="stMetric"]:hover { transform: translateY(-3px); border-color: rgba(125,211,252,.5); }
div[data-testid="stMetricLabel"] { color: #7dd3fc; font-weight: 700; letter-spacing: .06em; }
div[data-testid="stMetricValue"] { font-weight: 800; color: #fff; }

.footer { margin-top: 36px; padding: 20px 24px; border-radius: 18px; text-align: center;
    color: #8fa3cc; font-size: 13px; line-height: 1.8;
    background: rgba(18,26,51,.55); border: 1px solid rgba(148,163,184,.12); }
.footer b { color: #dbe4ff; }
</style>
"""

CLOCK = """
<div style="display:flex;justify-content:flex-end;align-items:center;gap:14px;font-family:Inter,Segoe UI,sans-serif;">
  <div style="text-align:right;line-height:1.3">
    <div id="d" style="font-size:13px;color:#8fa3cc;letter-spacing:.04em"></div>
    <div id="t" style="font-size:24px;font-weight:700;color:#fff"></div>
  </div>
  <svg width="76" height="76" viewBox="0 0 100 100">
    <circle cx="50" cy="50" r="47" fill="#121a33" stroke="#38bdf8" stroke-width="3"/>
    <g id="ticks"></g>
    <line id="hh" x1="50" y1="50" x2="50" y2="26" stroke="#fff" stroke-width="4" stroke-linecap="round"/>
    <line id="mm" x1="50" y1="50" x2="50" y2="16" stroke="#93c5fd" stroke-width="3" stroke-linecap="round"/>
    <line id="ss" x1="50" y1="56" x2="50" y2="12" stroke="#f472b6" stroke-width="1.6" stroke-linecap="round"/>
    <circle cx="50" cy="50" r="3.5" fill="#38bdf8"/>
  </svg>
</div>
<script>
  const ticks = document.getElementById('ticks');
  for (let i = 0; i < 12; i++) {
    const a = i * 30 * Math.PI / 180, big = i % 3 === 0, r1 = big ? 36 : 40, r2 = 44;
    const l = document.createElementNS('http://www.w3.org/2000/svg', 'line');
    l.setAttribute('x1', 50 + r1 * Math.sin(a)); l.setAttribute('y1', 50 - r1 * Math.cos(a));
    l.setAttribute('x2', 50 + r2 * Math.sin(a)); l.setAttribute('y2', 50 - r2 * Math.cos(a));
    l.setAttribute('stroke', big ? '#e2e8f0' : '#64748b'); l.setAttribute('stroke-width', big ? 2.4 : 1.4);
    ticks.appendChild(l);
  }
  function rot(id, deg) { document.getElementById(id).setAttribute('transform', 'rotate(' + deg + ' 50 50)'); }
  function tick() {
    const n = new Date();
    document.getElementById('d').textContent = n.toLocaleDateString('en-IN',
      {weekday: 'long', day: '2-digit', month: 'short', year: 'numeric'});
    document.getElementById('t').textContent = n.toLocaleTimeString('en-IN',
      {hour: '2-digit', minute: '2-digit', second: '2-digit'});
    const s = n.getSeconds(), m = n.getMinutes() + s / 60, h = (n.getHours() % 12) + m / 60;
    rot('ss', s * 6); rot('mm', m * 6); rot('hh', h * 30);
  }
  tick(); setInterval(tick, 1000);
</script>
"""


def apply_style():
    st.markdown(CSS, unsafe_allow_html=True)


def section(title):
    st.markdown(f'<div class="section-title">{title}</div>', unsafe_allow_html=True)


def render_clock():
    _spacer, clock = st.columns([3, 2])
    with clock:
        components.html(CLOCK, height=84)


def render_hero():
    p = PROJECT
    chips = "".join(
        f'<div class="chip"><b>{s["name"]}</b> · Roll No. {s["roll"]} · Univ. Roll No. {s["univ_roll"]}</div>'
        for s in p["students"]
    )
    st.markdown(
        '<div class="hero">'
        f'<div class="hero-badge">{p["badge"]}</div>'
        f'<h1>{p["title"]}</h1><p>{p["subtitle"]}</p>'
        f'<div class="chips">{chips}'
        f'<div class="chip"><span>Under the guidance of</span><b>{p["guide"]}</b>'
        f' · {p["designation"]}, {p["dept"]}</div>'
        f'<div class="chip"><span>Project Coordinator</span><b>{p["coordinator"]}</b></div>'
        "</div></div>",
        unsafe_allow_html=True,
    )


def render_footer():
    p = PROJECT
    st.markdown(
        '<div class="footer">'
        f'<b>{p["title"]}</b><br>'
        + "<br>".join(f'<b>{s["name"]}</b> · Roll No. {s["roll"]} · University Roll No. {s["univ_roll"]}'
                      for s in p["students"])
        + f'<br>Under the guidance of <b>{p["guide"]}</b>, {p["designation"]}, {p["dept"]}'
        f'<br>Project Coordinator - <b>{p["coordinator"]}</b></div>',
        unsafe_allow_html=True,
    )
