"""AI-Based Network Intrusion Detection System - Streamlit dashboard.

Run with:  streamlit run app.py
"""
import streamlit as st


st.set_page_config(page_title="AI Network IDS", page_icon="🛡️", layout="wide")

nav = st.navigation([
    st.Page("views/1_overview.py", title="AI-NIDS", icon="🛡️", default=True),
    st.Page("views/3_detection.py", title="Intrusion Detection", icon="🔍"),
    st.Page("views/5_alerts.py", title="Alerts", icon="🚨"),
    st.Page("views/4_manual.py", title="Manual Testing", icon="⌨️"),
    st.Page("views/2_dataset.py", title="Dataset", icon="🗂️"),
    st.Page("views/6_analytics.py", title="Attack Analytics", icon="📈"),
    st.Page("views/7_evaluation.py", title="Model Evaluation", icon="🧪"),
    st.Page("views/9_live.py", title="Live Monitoring", icon="📡"),
])
nav.run()
