"""Alert dashboard.  Run: streamlit run app.py"""
import joblib, pandas as pd, streamlit as st
from detect import ABOUT, COLS, HERE, explain, load, predict, train

st.set_page_config(page_title="Intrusion alerts", layout="wide")

@st.cache_resource
def get_model():
    f = HERE / "model.joblib"
    return joblib.load(f) if f.exists() else train()

@st.cache_data
def test_data():
    return load("KDDTest+.txt")

model, baseline = get_model()
st.title("Network intrusion alerts")
st.caption("Research prototype trained on NSL-KDD. It works on prepared connection records, not live traffic.")
upload = st.sidebar.file_uploader("CSV with the 41 NSL-KDD columns (header row)", type="csv")
threshold = st.sidebar.slider("Alert threshold (lower = more alerts)", 0.05, 0.95, 0.2, 0.05)
if upload:
    df = pd.read_csv(upload)
    missing = [c for c in COLS if c not in df]
    if missing:
        st.error(f"Missing columns: {', '.join(missing)}"); st.stop()
else:
    n = st.sidebar.slider("Replay sample size", 100, 5000, 1000, 100)
    df = test_data().sample(n, random_state=1)
df = df.reset_index(drop=True)

pred, risk = predict(model, df, threshold)
alerts = df.assign(predicted=pred, risk=risk.round(2))
alerts = alerts[alerts.predicted != "Normal"]
# "Unusual" alerts were not flagged by the attack model, so they have no attack risk score.
# Show them after the attack alerts, with the risk cell left blank.
alerts = alerts.assign(risk=alerts.risk.where(alerts.predicted != "Unusual"))
known = alerts[alerts.predicted != "Unusual"].sort_values("risk", ascending=False)
alerts = pd.concat([known, alerts[alerts.predicted == "Unusual"]])

a, b, c = st.columns(3)
a.metric("Connections", len(df)); b.metric("Alerts", len(alerts))
c.metric("High risk (0.9+)", int((alerts.risk >= 0.9).sum()))
if alerts.empty:
    st.info("No alerts at this threshold."); st.stop()

st.bar_chart(alerts.predicted.value_counts())
st.dataframe(
    alerts[["predicted", "risk", "protocol_type", "service", "flag", "src_bytes", "count"]],
    column_config={"risk": st.column_config.NumberColumn("attack risk", format="%.2f")},
)

i = st.selectbox("Explain alert (row number)", alerts.index)
row, fam = alerts.loc[i], alerts.loc[i, "predicted"]
what, action = ABOUT[fam]
if fam == "Unusual":
    st.subheader("Unusual traffic")
else:
    st.subheader(f"{fam}, attack risk {row.risk:.2f}")
st.write(what)
reasons = explain(model, baseline, row, fam)
if reasons:
    st.write("**What pushed the model to this class**")
    st.table(pd.DataFrame(reasons))
elif fam == "Unusual":
    st.write("This traffic is flagged for differing from typical normal traffic, not for matching an attack type, so no per-feature breakdown is shown.")
else:
    st.write("No single feature explains it; several act together. Review manually.")
st.write(f"**Suggested next step:** {action}")
if "label" in row:
    st.caption(f"True label in the dataset (demo only): {row['label']}")

st.download_button("Download alerts (CSV)", alerts.to_csv(index=False), "alerts.csv")
