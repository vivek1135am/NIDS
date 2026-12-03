import streamlit as st

from components.ui import header, pill

header("Live Network Monitoring", "Future enhancement: not implemented")
st.html(pill(False, no="NOT IMPLEMENTED"))
st.warning("This dashboard does not capture packets. Every result comes from files or manual input.")
st.markdown("""
**Why it is not included**

The models need all 41 NSL-KDD features for each *connection*:

- **Content features** such as `hot`, `num_failed_logins`, `root_shell` and `num_file_creations` need
  payload inspection or host logs, and are not readable from encrypted traffic.
- **Traffic features** such as `count` and `dst_host_serror_rate` need connection tracking over time and
  host windows, using the same definitions as the original 1998-99 extraction.
- Filling missing features with zeros would give predictions that look real but mean nothing.

**A sound route to adding it**

1. Choose a flow extractor (for example Zeek or an NFStream-based collector).
2. Define a feature set that can be computed both from live flows and from a labelled training corpus.
3. Train and evaluate new models on that feature set.
4. Add capture controls that run with the required permissions, on networks you are authorised to monitor.
""")
