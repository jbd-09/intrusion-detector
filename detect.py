"""Train on NSL-KDD, classify connections, explain each alert.  Run: python detect.py"""
from pathlib import Path
import joblib, numpy as np, pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OrdinalEncoder

HERE = Path(__file__).parent
COLS = """duration protocol_type service flag src_bytes dst_bytes land wrong_fragment urgent hot
num_failed_logins logged_in num_compromised root_shell su_attempted num_root num_file_creations
num_shells num_access_files num_outbound_cmds is_host_login is_guest_login count srv_count
serror_rate srv_serror_rate rerror_rate srv_rerror_rate same_srv_rate diff_srv_rate
srv_diff_host_rate dst_host_count dst_host_srv_count dst_host_same_srv_rate
dst_host_diff_srv_rate dst_host_same_src_port_rate dst_host_srv_diff_host_rate
dst_host_serror_rate dst_host_srv_serror_rate dst_host_rerror_rate dst_host_srv_rerror_rate""".split()
CAT = ["protocol_type", "service", "flag"]

FAMILY = {"normal": "Normal"}
for fam, names in {
    "DoS": "back land neptune pod smurf teardrop apache2 udpstorm processtable mailbomb worm",
    "Probe": "satan ipsweep nmap portsweep mscan saint",
    "R2L": "guess_passwd ftp_write imap phf multihop warezmaster warezclient spy xlock xsnoop "
           "snmpguess snmpgetattack httptunnel sendmail named",
    "U2R": "buffer_overflow loadmodule rootkit perl sqlattack xterm ps",
}.items():
    FAMILY.update({n: fam for n in names.split()})

# name -> (plain English, first thing to check)
ABOUT = {
    "DoS": ("Denial of service: traffic that tries to exhaust a host or service.",
            "Check target load; rate-limit or block the source."),
    "Probe": ("Scanning: someone is mapping hosts or ports.",
              "See what else this source touched; consider blocking it."),
    "R2L": ("Remote-to-local: an outsider trying to get access, e.g. password guessing.",
            "Review login logs; lock or reset targeted accounts."),
    "U2R": ("User-to-root: a local user trying to gain admin rights.",
            "Isolate the host and review privileged activity."),
}
ABOUT["Unusual"] = ("Unlike typical normal traffic, though it matches no known attack well.",
                    "Review manually; it may be harmless or a new kind of attack.")
MEANING = {
    "count": "connections to the same host in the last 2 s",
    "srv_count": "connections to the same service in the last 2 s",
    "serror_rate": "share of recent connections with SYN errors",
    "rerror_rate": "share of recent connections rejected",
    "same_srv_rate": "share of recent connections to the same service",
    "diff_srv_rate": "share of recent connections to different services",
    "src_bytes": "bytes sent by the source", "dst_bytes": "bytes sent back",
    "flag": "connection status (SF = normal close, S0 = no reply, REJ = rejected)",
    "service": "destination service", "protocol_type": "protocol",
    "logged_in": "successful login (1 = yes)", "num_failed_logins": "failed logins",
    "hot": "sensitive actions inside the session", "root_shell": "root shell obtained",
    "duration": "connection length in seconds",
    "dst_host_serror_rate": "share of the host's connections with SYN errors",
    "dst_host_srv_serror_rate": "share of the port's connections with SYN errors",
    "dst_host_rerror_rate": "share of the host's connections rejected",
    "dst_host_srv_rerror_rate": "share of the port's connections rejected",
    "srv_serror_rate": "share of same-service connections with SYN errors",
    "srv_rerror_rate": "share of same-service connections rejected",
    "srv_diff_host_rate": "share of same-service connections to other hosts",
    "dst_host_srv_diff_host_rate": "share of the port's connections from other hosts",
    "dst_host_count": "recent connections to this destination host",
    "dst_host_srv_count": "recent connections to this destination port",
    "dst_host_same_srv_rate": "share of the host's connections using this service",
    "dst_host_diff_srv_rate": "share of the host's connections using other services",
    "dst_host_same_src_port_rate": "share of connections from the same source port",
}

def load(name):
    df = pd.read_csv(HERE / "data" / name, header=None, names=COLS + ["label", "difficulty"])
    unknown = set(df.label) - set(FAMILY)
    if unknown:
        raise ValueError(f"unmapped labels: {unknown}")
    df["family"] = df.label.map(FAMILY)
    return df

def train():
    tr = load("KDDTrain+.txt")
    model = Pipeline([
        ("enc", ColumnTransformer(
            [("cat", OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1), CAT)],
            remainder="passthrough")),
        ("rf", RandomForestClassifier(n_estimators=150, class_weight="balanced_subsample",
                                      min_samples_leaf=2, n_jobs=-1, random_state=0)),
    ]).fit(tr[COLS], tr.family)
    normal = tr[tr.family == "Normal"]
    baseline = {c: normal[c].mode()[0] if c in CAT else normal[c].median() for c in COLS}
    seen = model.named_steps["enc"].transform(normal[COLS])
    model.iso = IsolationForest(n_estimators=200, random_state=0).fit(seen)
    model.iso_cut = np.quantile(-model.iso.score_samples(seen), 0.99)
    joblib.dump((model, baseline), HERE / "model.joblib", compress=3)
    return model, baseline

def predict(model, X, threshold=0.2):
    """Alert when 1 - P(Normal) >= threshold. Returns (class, risk) per row."""
    p = model.predict_proba(X[COLS])
    classes = model.classes_
    n = list(classes).index("Normal")
    risk = 1 - p[:, n]
    attacks = p.copy(); attacks[:, n] = -1
    pred = np.where(risk >= threshold, classes[attacks.argmax(1)], "Normal").astype(object)
    if hasattr(model, "iso"):
        score = -model.iso.score_samples(model.named_steps["enc"].transform(X[COLS]))
        pred[(pred == "Normal") & (score > model.iso_cut)] = "Unusual"
    return pred, risk

def explain(model, baseline, row, family, top=4):
    """Swap one feature at a time for its typical normal value; see how far the class score falls."""
    if family not in model.classes_:
        return []
    changed = [c for c in COLS if row[c] != baseline[c]]
    trials = pd.DataFrame([row[COLS].to_dict()] * (len(changed) + 1))
    for i, c in enumerate(changed, 1):
        trials.iloc[i, trials.columns.get_loc(c)] = baseline[c]
    score = model.predict_proba(trials)[:, list(model.classes_).index(family)]
    drops = sorted(zip(score[0] - score[1:], changed), reverse=True)[:top]
    return [{"feature": c, "meaning": MEANING.get(c, c.replace("_", " ")),
             "this connection": str(row[c]), "typical normal": str(baseline[c]),
             "score drop": round(float(d), 3)} for d, c in drops if d > 0.005]

if __name__ == "__main__":
    model, baseline = train()
    te = load("KDDTest+.txt")
    for t in (0.5, 0.2):
        pred, _ = predict(model, te, t)
        attack, flagged = te.family != "Normal", pred != "Normal"
        print(f"\n=== threshold {t} ===")
        print(f"attacks caught: {flagged[attack].mean():.1%}   false alarms: {flagged[~attack].mean():.1%}")
        print(classification_report(te.family, pred, digits=2, zero_division=0))
    pred, risk = predict(model, te)
    for fam in ABOUT:
        hit = np.where((pred == fam) & (te.family == fam))[0]
        if len(hit):
            r = te.iloc[hit[0]]
            print(fam, r.label, f"risk={risk[hit[0]]:.2f}", explain(model, baseline, r, fam)[:3])
