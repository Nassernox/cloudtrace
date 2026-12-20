from hashlib import sha256

import streamlit as st

from charts import pie_svg
from engine import analyze, audit_entry, export_results, group_events, read_log, train, write_audit

st.set_page_config(page_title="CloudTrace", layout="wide", initial_sidebar_state="collapsed")
st.markdown("""
<style>
.stApp { background:#f7f8f5; color:#20332e; }
[data-testid="stMainBlockContainer"] { max-width:1240px; padding-top:2rem; padding-bottom:3rem; }
.ct-brand { display:flex; justify-content:center; align-items:center; gap:12px;
  border-bottom:1px solid #d6dfd8; padding:0 0 19px; margin-bottom:22px; }
.ct-mark { width:36px; height:36px; display:grid; place-items:center; background:#176a59; border-radius:7px; }
.ct-name { font-family:Georgia,serif; font-size:32px; letter-spacing:-1.6px; line-height:1; color:#20332e; }
[data-testid="stMetric"] { border-top:2px solid #b9c9bf; padding-top:10px; }
[data-testid="stMetricValue"] { color:#176a59; font-variant-numeric:tabular-nums; }
h1, h2, h3 { letter-spacing:-0.035em; color:#20332e !important; }
[data-testid="stVerticalBlockBorderWrapper"] { border-color:#d6dfd8 !important; }
[data-testid="stFileUploaderDropzone"] { background:#edf2ed; border:1px dashed #9eb4a7; }
.stButton button, [data-testid="stDownloadButton"] button { border-radius:6px; }
[data-testid="stCaptionContainer"] { color:#52655e; }
</style>
<div class="ct-brand">
  <div class="ct-mark"><svg width="23" height="23" viewBox="0 0 24 24" fill="none" aria-hidden="true">
  <path d="M3 6h12l4 4H7L3 6Z M3 12h12l4 4H7l-4-4Z M3 18h12l3 3H6l-3-3Z" fill="#f1f6ef"/>
  </svg></div><div class="ct-name">CloudTrace</div>
</div>
""", unsafe_allow_html=True)


@st.cache_resource
def get_model():
    return train()


@st.cache_data
def process(raw):
    events = read_log(raw)
    return events, analyze(group_events(events), get_model())


st.title("Analyse des journaux")
uploaded = st.file_uploader("Importer un journal CloudTrail", type=["json", "gz"])
if uploaded is None:
    st.caption("Fichier JSON ou gzip, jusqu'à 10 Mo.")
    st.stop()

raw = uploaded.getvalue()
try:
    with st.spinner("Analyse du journal..."):
        events, windows = process(raw)
        digest = sha256(raw).hexdigest()
        if st.session_state.get("digest") != digest:
            entry = audit_entry(raw, windows)
            st.session_state["entry"] = entry
            st.session_state["digest"] = digest
            try:
                write_audit(entry)
            except OSError:
                st.warning("Le journal d'audit local n'a pas pu être écrit.")
        entry = st.session_state["entry"]
except ValueError as exc:
    st.error(str(exc))
    st.stop()

st.caption("Fenêtres de 15 minutes · UTC")
metrics = st.columns(4)
alerts = int(windows["alert"].sum())
normal = len(windows) - alerts
for column, label, value in zip(metrics,
    ["Événements", "Identités", "Fenêtres", "Fenêtres signalées"],
    [len(events), windows["identity"].nunique(), len(windows), alerts]):
    column.metric(label, value)

st.divider()
chart, summary = st.columns([1, 2], vertical_alignment="center")
with chart:
    st.image(pie_svg(alerts, normal), width=200)
with summary:
    st.subheader("Répartition des fenêtres")
    st.markdown(f'<span style="color:#176a59">●</span> Signalées · {alerts} ({100 * alerts / len(windows):.1f} %)', unsafe_allow_html=True)
    st.markdown(f'<span style="color:#90af9e">●</span> Normales · {normal} ({100 * normal / len(windows):.1f} %)', unsafe_allow_html=True)

st.divider()
heading, download = st.columns([2, 1], vertical_alignment="center")
with heading:
    st.subheader("Fenêtres d'activité")
with download:
    st.download_button("Exporter les résultats", export_results(events, windows, entry, get_model()),
                       "cloudtrace_resultats.zip", "application/zip", type="primary")

show_all = st.toggle("Afficher toutes les fenêtres", value=False)
visible = windows if show_all or not alerts else windows[windows["alert"]]
visible = visible.sort_values(["alert", "score", "window"], ascending=[False, False, True]).reset_index(drop=True)
table = visible[["window", "identity", "score", "rule_alert", "ml_alert"]].rename(columns={
    "window": "Début UTC", "identity": "Identité", "score": "Score / 100",
    "rule_alert": "Règles", "ml_alert": "Isolation Forest",
})
selection = st.dataframe(table, hide_index=True, width="stretch", on_select="rerun",
    selection_mode="single-row", key=f"rows_{digest}_{show_all}", height=min(350, 38 + 35 * len(table)))
selected = selection.selection.rows[0] if selection.selection.rows else 0
row = visible.iloc[selected]

st.subheader("Détail de la fenêtre")
st.caption(f"{row['identity']} · {row['window']:%Y-%m-%d %H:%M} UTC")
detail, timeline = st.columns([1, 2], gap="large")
with detail:
    st.write(f"Score d'isolement : {row['score']:.1f} / 100")
    if row["reasons"]:
        for reason in row["reasons"]:
            st.write(reason)
    else:
        st.write("Aucune règle déclenchée.")
with timeline:
    st.write("Chronologie")
    block = events[(events["identity"] == row["identity"]) & (events["window"] == row["window"])]
    st.dataframe(block[["time", "action", "target", "policy", "event_id", "failed"]].rename(columns={
        "time": "Heure UTC", "action": "Action", "target": "Cible", "policy": "Politique",
        "event_id": "ID événement", "failed": "Échec"
    }), hide_index=True, width="stretch")
