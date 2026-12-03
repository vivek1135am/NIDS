"""Shared styling and widgets. All dynamic text placed in HTML is escaped."""
from html import escape

import streamlit as st

CSS = """
<style>
[data-testid="stSidebar"] {border-right:1px solid #1e2d4a;}
.hdr {border-bottom:1px solid #1e2d4a; padding-bottom:.6rem; margin-bottom:1rem;}
.hdr h1 {font-size:1.7rem; margin:0; padding:0;}
.hdr p {color:#94a3b8; margin:.2rem 0 0;}
.cards {display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:.8rem; margin-bottom:1rem;}
.card {background:linear-gradient(160deg,#111f38,#0c1528); border:1px solid #1e2d4a;
       border-left:3px solid var(--accent); border-radius:10px; padding:.8rem 1rem; min-width:0;}
.card .l {color:#94a3b8; font-size:.75rem; text-transform:uppercase; letter-spacing:.05em;}
.card .v {font-size:1.55rem; font-weight:700; overflow-wrap:anywhere;}
.card .s {color:#64748b; font-size:.75rem;}
.pill {display:inline-block; padding:.1rem .55rem; border-radius:99px; font-size:.75rem;
       border:1px solid currentColor;}
</style>
"""
CYAN, RED, GREEN, AMBER = "#22d3ee", "#f43f5e", "#34d399", "#fbbf24"


def header(title: str):
    st.html(CSS + f'<div class="hdr"><h1>{escape(title)}</h1></div>')


def cards(items):
    """items: (label, value, sub-text, accent colour)."""
    body = "".join(
        f'<div class="card" style="--accent:{c}"><div class="l">{escape(l)}</div>'
        f'<div class="v">{escape(str(v))}</div><div class="s">{escape(s)}</div></div>'
        for l, v, s, c in items)
    st.html(CSS + f'<div class="cards">{body}</div>')


def pill(ok: bool, yes="ONLINE", no="UNAVAILABLE") -> str:
    return f'<span class="pill" style="color:{GREEN if ok else AMBER}">{yes if ok else no}</span>'


def show_messages(messages):
    for level, text in messages:
        if level == "warning":
            st.warning(text)
