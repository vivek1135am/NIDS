import importlib.util

import streamlit as st

from components.ui import CYAN, GREEN, RED, cards, header, pill
from utils import live_model
from utils.data import safe_csv

header("Live Network Monitoring")

if importlib.util.find_spec("scapy") is None:
    st.warning("Packet capture library missing. Run: python -m pip install -r requirements-live.txt")
    st.stop()
if not live_model.PATH.exists():
    st.warning("The live model is not trained yet. Run: python train_live.py")
    st.stop()

from utils import live  # noqa: E402


@st.cache_resource
def monitor():
    return live.Monitor()          # one capture per app process


@st.cache_resource
def model(stamp):
    return live_model.load()


try:
    mon, clf = monitor(), model(live_model.PATH.stat().st_mtime_ns)
    ifaces = live.interfaces()
except Exception as exc:
    st.error(f"Live monitoring is unavailable: {exc}")
    st.stop()

if not ifaces:
    st.error("No network interface found. On Windows, install Npcap and restart the terminal.")
    st.stop()
choice = st.selectbox("Network interface", list(ifaces), disabled=mon.running)
interval = st.select_slider("Update every (seconds)", [5, 10, 15, 20, 30], value=10)

threshold = st.slider("Alert threshold", 0.5, 1.0, 0.9, 0.05)

a, b = st.columns(2)
if a.button("Start Monitoring", type="primary", disabled=mon.running):
    try:
        mon.start(ifaces[choice])
        st.rerun()
    except Exception as exc:
        st.error(f"Could not start capture: {exc}. On Windows install Npcap (npcap.com) and, if needed, "
                 "run the terminal as Administrator.")
if b.button("Stop Monitoring", disabled=not mon.running):
    mon.stop()
    st.rerun()


@st.fragment(run_every=interval if mon.running else None)
def panel():
    try:
        mon.classify(clf)
    except Exception as exc:
        st.error(f"Classification failed: {exc}")
        return
    st.html(pill(mon.running, "CAPTURING", "STOPPED"))
    h = mon.history
    if not h.empty:     # an alert needs a score at or above the chosen threshold
        h = h.assign(verdict=(h["attack_score"] >= threshold - 1e-9).map({True: "ATTACK", False: "NORMAL"}))
    attacks = 0 if h.empty else int((h["verdict"] == "ATTACK").sum())
    cards([("Packets seen", f"{mon.packets:,}", "", CYAN),
           ("Connections", f"{len(h):,}", "", CYAN),
           ("Normal", f"{len(h) - attacks:,}", "", GREEN),
           ("Attack", f"{attacks:,}", "", RED)])
    if h.empty:
        st.info("Waiting for traffic...")
        return
    columns = ["time", "verdict", "attack_score", "source", "destination", "destination_port",
               "protocol_type", "service", "flag", "src_bytes", "dst_bytes", "count"]
    newest = h.iloc[::-1]
    alerts = newest[newest["verdict"] == "ATTACK"]
    st.subheader("Live alerts")
    if alerts.empty:
        st.success("No threats detected.")
    else:
        st.dataframe(alerts[columns].head(100), hide_index=True)
    st.subheader("Recent traffic")
    st.dataframe(newest[columns].head(200), hide_index=True)
    st.download_button("Export live log (CSV)", safe_csv(newest), "ids_live_log.csv", "text/csv")


panel()
