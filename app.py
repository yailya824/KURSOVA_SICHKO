
import streamlit as st
import pandas as pd
import numpy as np
import plotly.express as px
import plotly.graph_objects as go
from sklearn.ensemble import IsolationForest
from datetime import datetime
import random

st.set_page_config(
    page_title="Network Security Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

st.markdown("""
<style>
.main {
    background-color: #0f172a;
}
.stApp {
    background: linear-gradient(135deg, #0f172a 0%, #111827 100%);
    color: white;
}
.metric-card {
    background: rgba(255,255,255,0.05);
    padding: 20px;
    border-radius: 15px;
    border: 1px solid rgba(255,255,255,0.1);
}
h1, h2, h3 {
    color: #e2e8f0 !important;
}
[data-testid="stSidebar"] {
    background: #111827;
}
</style>
""", unsafe_allow_html=True)

@st.cache_data
def load_data(uploaded_file=None):
    if uploaded_file:
        return pd.read_csv(uploaded_file)
    return pd.read_csv("network_logs.csv")

def detect_anomalies(df):
    features = df[["requests", "bytes_sent", "failed_logins"]]
    model = IsolationForest(contamination=0.08, random_state=42)
    preds = model.fit_predict(features)
    df["anomaly"] = preds
    return df

st.title("🛡️ Dashboard моніторингу підозрілої активності")

st.sidebar.header("⚙️ Параметри")

uploaded_file = st.sidebar.file_uploader("Завантажити CSV", type=["csv"])

df = load_data(uploaded_file)

df["timestamp"] = pd.to_datetime(df["timestamp"])

protocol_filter = st.sidebar.multiselect(
    "Протоколи",
    options=df["protocol"].unique(),
    default=list(df["protocol"].unique())
)

severity_filter = st.sidebar.multiselect(
    "Рівень загрози",
    options=df["severity"].unique(),
    default=list(df["severity"].unique())
)

search_ip = st.sidebar.text_input("Пошук IP")

start_date = st.sidebar.date_input("Дата початку", df["timestamp"].min().date())
end_date = st.sidebar.date_input("Дата завершення", df["timestamp"].max().date())

filtered = df[
    (df["protocol"].isin(protocol_filter)) &
    (df["severity"].isin(severity_filter))
]

filtered = filtered[
    (filtered["timestamp"].dt.date >= start_date) &
    (filtered["timestamp"].dt.date <= end_date)
]

if search_ip:
    filtered = filtered[
        filtered["source_ip"].str.contains(search_ip) |
        filtered["destination_ip"].str.contains(search_ip)
    ]

filtered = detect_anomalies(filtered)

total_events = len(filtered)
anomalies = len(filtered[filtered["anomaly"] == -1])
critical = len(filtered[filtered["severity"] == "Critical"])
traffic = filtered["bytes_sent"].sum()

col1, col2, col3, col4 = st.columns(4)

col1.metric("📡 Події", total_events)
col2.metric("🚨 Аномалії", anomalies)
col3.metric("🔥 Critical", critical)
col4.metric("📦 Трафік", f"{traffic:,} B")

st.markdown("---")

left, right = st.columns((2,1))

with left:
    st.subheader("📈 Мережева активність у часі")
    timeline = filtered.groupby(filtered["timestamp"].dt.hour)["requests"].sum().reset_index()
    fig = px.line(
        timeline,
        x="timestamp",
        y="requests",
        markers=True
    )
    st.plotly_chart(fig, use_container_width=True)

with right:
    st.subheader("🧩 Розподіл протоколів")
    proto = filtered["protocol"].value_counts().reset_index()
    fig2 = px.pie(proto, names="protocol", values="count")
    st.plotly_chart(fig2, use_container_width=True)

colA, colB = st.columns(2)

with colA:
    st.subheader("🌍 Топ IP-адрес")
    top_ips = filtered["source_ip"].value_counts().head(10).reset_index()
    fig3 = px.bar(top_ips, x="source_ip", y="count")
    st.plotly_chart(fig3, use_container_width=True)

with colB:
    st.subheader("⚠️ Рівні загроз")
    sev = filtered["severity"].value_counts().reset_index()
    fig4 = px.bar(sev, x="severity", y="count")
    st.plotly_chart(fig4, use_container_width=True)

st.subheader("🕵️ Виявлені аномалії")

anomaly_df = filtered[filtered["anomaly"] == -1]

st.dataframe(
    anomaly_df.sort_values("requests", ascending=False),
    use_container_width=True,
    height=350
)

st.subheader("📋 Повний журнал подій")

st.dataframe(filtered, use_container_width=True, height=400)

csv = filtered.to_csv(index=False).encode("utf-8")

st.download_button(
    "⬇️ Завантажити результати",
    csv,
    "filtered_logs.csv",
    "text/csv"
)

st.markdown("---")
st.markdown("### ℹ️ Інформація")
st.info(
    "Дашборд реалізований засобами Python, Streamlit, Pandas, Plotly та Scikit-learn."
)
