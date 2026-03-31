import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import os
import time
from datetime import datetime

st.set_page_config(page_title="AI-NIDS Dashboard", layout="wide", page_icon="🛡️")

st.title("🛡️ AI Network Intrusion Detection System")
st.caption("Real-time Security Monitoring — Auto-refreshes every 5 seconds")

LOG_FILE = "alerts.log"

# Severity color map
SEVERITY_COLORS = {
    "CRITICAL": "#FF4B4B",
    "HIGH":     "#FF8C00",
    "MEDIUM":   "#FFD700",
    "LOW":      "#00CC88",
    "UNKNOWN":  "#AAAAAA",
}

ATTACK_ICONS = {
    "SYN Flood / DoS":                  "🔴",
    "UDP Amplification / DDoS":         "🔴",
    "Traffic Flood / DoS":              "🟠",
    "Brute Force Attack":               "🟠",
    "Port Scan / Reconnaissance":       "🟡",
    "Network Scan / Probe":             "🟡",
    "Data Exfiltration":                "🟠",
    "Large Payload / Possible Exfiltration": "🟡",
    "C2 Beaconing / Backdoor":          "🔴",
    "Slow Loris / Slow HTTP Attack":    "🟡",
    "Unknown Anomaly":                  "⚪",
}


# ===== PARSER =====
def load_alerts():
    if not os.path.exists(LOG_FILE):
        return []

    alerts = []
    current = {}

    with open(LOG_FILE, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if "| ALERT" in line:
                parts = line.split("|")
                current = {
                    "Timestamp": parts[0].strip(),
                    "Severity":  parts[2].strip() if len(parts) > 2 else "UNKNOWN",
                }
            elif line.startswith("Flow:"):
                raw = line.replace("Flow:", "").strip().strip("()")
                parts = [p.strip().strip("'") for p in raw.split(",")]
                current["Src IP"]   = parts[0] if len(parts) > 0 else ""
                current["Dst IP"]   = parts[1] if len(parts) > 1 else ""
                current["Src Port"] = parts[2] if len(parts) > 2 else ""
                current["Dst Port"] = parts[3] if len(parts) > 3 else ""
                current["Protocol"] = parts[4] if len(parts) > 4 else ""
            elif line.startswith("Details:"):
                details = line.replace("Details:", "").strip()
                current["Attack Type"] = details.split("|")[0].strip()
                current["Details"]     = details
                alerts.append(dict(current))

    return alerts


# ===== LOAD DATA =====
alerts = load_alerts()
df = pd.DataFrame(alerts) if alerts else pd.DataFrame()

# ===== TOP METRICS =====
col1, col2, col3, col4, col5 = st.columns(5)
col1.metric("System Status",   "🟢 ACTIVE")
col2.metric("Detection Mode",  "AI + XAI")
col3.metric("Total Alerts",    len(alerts))

if not df.empty and "Severity" in df.columns:
    critical = len(df[df["Severity"] == "CRITICAL"])
    high     = len(df[df["Severity"] == "HIGH"])
    col4.metric("Critical", critical, delta=None)
    col5.metric("High",     high,     delta=None)
else:
    col4.metric("Critical", 0)
    col5.metric("High",     0)

st.divider()

if df.empty:
    st.info("No alerts yet. Start `demo.py` to begin capturing traffic.")
    time.sleep(5)
    st.rerun()

# ===== ROW 1: Attack Summary + Severity Breakdown =====
row1_left, row1_right = st.columns([2, 1])

with row1_left:
    st.subheader("🚨 Attack Type Distribution")
    attack_counts = df["Attack Type"].value_counts().reset_index()
    attack_counts.columns = ["Attack Type", "Count"]
    fig_bar = px.bar(
        attack_counts, x="Count", y="Attack Type", orientation="h",
        color="Attack Type", text="Count",
        color_discrete_sequence=px.colors.qualitative.Bold,
    )
    fig_bar.update_layout(showlegend=False, height=320, margin=dict(l=0, r=0, t=10, b=0))
    st.plotly_chart(fig_bar, use_container_width=True)

with row1_right:
    st.subheader("🎯 Severity Breakdown")
    if "Severity" in df.columns:
        sev_counts = df["Severity"].value_counts().reset_index()
        sev_counts.columns = ["Severity", "Count"]
        fig_pie = px.pie(
            sev_counts, names="Severity", values="Count",
            color="Severity",
            color_discrete_map=SEVERITY_COLORS,
            hole=0.45,
        )
        fig_pie.update_layout(height=320, margin=dict(l=0, r=0, t=10, b=0))
        st.plotly_chart(fig_pie, use_container_width=True)

# ===== ROW 2: Timeline =====
st.subheader("📈 Alert Timeline")
if "Timestamp" in df.columns:
    df["Time"] = pd.to_datetime(df["Timestamp"], errors="coerce")
    timeline = df.dropna(subset=["Time"]).set_index("Time").resample("1min").size().reset_index()
    timeline.columns = ["Time", "Alerts"]
    fig_line = px.line(timeline, x="Time", y="Alerts", markers=True)
    fig_line.update_layout(height=220, margin=dict(l=0, r=0, t=10, b=0))
    st.plotly_chart(fig_line, use_container_width=True)

# ===== ROW 3: Top Talkers + Protocol Split =====
row3_left, row3_right = st.columns([2, 1])

with row3_left:
    st.subheader("🌐 Top Source IPs")
    if "Src IP" in df.columns:
        top_ips = df["Src IP"].value_counts().head(10).reset_index()
        top_ips.columns = ["Source IP", "Alert Count"]
        fig_ip = px.bar(top_ips, x="Alert Count", y="Source IP", orientation="h",
                        color="Alert Count", color_continuous_scale="Reds")
        fig_ip.update_layout(showlegend=False, height=280, margin=dict(l=0, r=0, t=10, b=0))
        st.plotly_chart(fig_ip, use_container_width=True)

with row3_right:
    st.subheader("🔌 Protocol Split")
    if "Protocol" in df.columns:
        proto = df["Protocol"].value_counts().reset_index()
        proto.columns = ["Protocol", "Count"]
        fig_proto = px.pie(proto, names="Protocol", values="Count", hole=0.4)
        fig_proto.update_layout(height=280, margin=dict(l=0, r=0, t=10, b=0))
        st.plotly_chart(fig_proto, use_container_width=True)

# ===== RECENT ALERTS TABLE =====
st.subheader("📋 Recent Alerts")
display_cols = [c for c in ["Timestamp", "Severity", "Attack Type", "Src IP", "Dst IP", "Protocol", "Details"] if c in df.columns]
st.dataframe(
    df[display_cols].iloc[::-1].head(50),
    use_container_width=True,
    hide_index=True,
)

# ===== LIVE FEED =====
st.subheader("📡 Live Alert Feed")
for alert in list(reversed(alerts))[:8]:
    sev  = alert.get("Severity", "UNKNOWN")
    atype = alert.get("Attack Type", "Unknown")
    icon = ATTACK_ICONS.get(atype, "⚪")
    color = SEVERITY_COLORS.get(sev, "#AAAAAA")
    src  = alert.get("Src IP", "?")
    dst  = alert.get("Dst IP", "?")
    ts   = alert.get("Timestamp", "")
    st.markdown(
        f'<div style="border-left:4px solid {color};padding:6px 12px;margin:4px 0;'
        f'background:#1a1a2e;border-radius:4px">'
        f'<b style="color:{color}">[{sev}]</b> {icon} {atype} &nbsp;|&nbsp; '
        f'<code>{src}</code> → <code>{dst}</code> &nbsp;|&nbsp; <small>{ts}</small>'
        f'</div>',
        unsafe_allow_html=True,
    )

# ===== AUTO REFRESH =====
time.sleep(5)
st.rerun()
