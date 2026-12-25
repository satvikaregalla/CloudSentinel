import hmac
import os
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from cloudsentinel.store import DynamoStore, LocalStore  # noqa: E402

st.set_page_config(page_title="CloudSentinel", layout="wide")
st.title("CloudSentinel")
table = os.getenv("TABLE_NAME")
password = os.getenv("DASHBOARD_PASSWORD")
if table and not password:
    st.error("Set DASHBOARD_PASSWORD before showing real AWS data.")
    st.stop()
if password:
    typed = st.text_input("Password", type="password")
    if not hmac.compare_digest(typed.encode(), password.encode()):
        st.stop()

store = DynamoStore(table) if table else LocalStore(os.getenv("LOCAL_DATA", ROOT / "sample_data" / "local.json"))
st.caption(f"Reading from {'DynamoDB table ' + table if table else 'the local simulation file'}")
rows = store.all()
if not rows:
    st.info("No events yet. Run: python scripts/simulate.py")
    st.stop()
df = pd.DataFrame(rows).sort_values("event_time", ascending=False)
df["score"] = df["score"].astype(int)
df["date"] = pd.to_datetime(df["event_time"]).dt.date

with st.sidebar:
    st.header("Filters")
    dates = st.date_input("Date range (UTC)", (df.date.min(), df.date.max()))
    picks = {col: st.multiselect(label, sorted(df[col].unique())) for col, label in
             [("severity", "Severity"), ("event_name", "Event type"), ("event_source", "Source service"),
              ("origin", "Simulated or AWS"), ("status", "Status")]}
    search = st.text_input("Search actor, IP or reason")

view = df
if len(dates) == 2:
    view = view[view.date.between(*dates)]
for col, chosen in picks.items():
    if chosen:
        view = view[view[col].isin(chosen)]
if search:
    text = view.actor + " " + view.source_ip + " " + view.reasons
    view = view[text.str.contains(search, case=False, regex=False)]

incidents = view[view.score > 0]
for column, (label, value) in zip(st.columns(4), [
        ("Events", len(view)), ("Incidents", len(incidents)),
        ("Critical", int((view.severity == "Critical").sum())), ("High", int((view.severity == "High").sum()))]):
    column.metric(label, value)

if incidents.empty:
    st.info("No incidents match these filters.")
    st.stop()
left, right = st.columns(2)
left.subheader("Incidents by severity")
left.bar_chart(incidents.severity.value_counts())
right.subheader("Incidents by day")
right.bar_chart(incidents.date.astype(str).value_counts().sort_index())

st.subheader("Incidents, newest first")
st.dataframe(incidents[["event_time", "severity", "score", "event_name", "actor", "origin", "status"]],
             hide_index=True, width="stretch")

st.subheader("Incident details")
labels = {r.incident_id: f"{r.event_time}  {r.event_name}  ({r.severity})" for r in incidents.itertuples()}
key = st.selectbox("Incident", list(labels), format_func=labels.get)
item = incidents[incidents.incident_id == key].iloc[0]
st.write(item.reasons)
st.caption("A match is an indicator to investigate, not proof of malicious activity.")
st.json({k: str(item[k]) for k in ["incident_id", "actor", "event_source", "region", "origin"]})
options = ["Open", "Investigating", "Resolved"]
new = st.selectbox("Status", options, index=options.index(item.status), key=f"status-{key}")
if st.button("Save status"):
    store.update(key, status=new)
    st.rerun()
