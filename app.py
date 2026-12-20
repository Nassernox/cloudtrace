from hashlib import sha256

import streamlit as st

from engine import (
    ROOT, analyze, audit_entry, export_results, group_events, read_log, train, write_audit,
)

st.set_page_config(page_title="CloudTrace", layout="wide", initial_sidebar_state="collapsed")
st.markdown("""
<style>
.stApp { background: #f7f8f5; color: #20332e; }
[data-testid="stMainBlockContainer"] { max-width: 1240px; padding-top: 2rem; padding-bottom: 3rem; }
.ct-brand { display:flex; align-items:center; gap:12px; border-bottom:1px solid #d6dfd8;
  padding:0 0 17px; margin-bottom:22px; }
.ct-mark { width:34px; height:34px; display:grid; place-items:center; background:#176a59; border-radius:7px; }
.ct-name { font-family:Georgia,serif; font-size:30px; letter-spacing:-1.6px; line-height:1; color:#20332e; }
.ct-meta { color:#52655e; font-size:13px; margin-left:auto; }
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
  </svg></div>
  <div class="ct-name">CloudTrace</div><div class="ct-meta">CloudTrail / Analyse IAM</div>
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
source, choice = st.columns([1, 2], vertical_alignment="bottom")
with source:
    mode = st.radio("Source", ["Exemple", "Fichier local"], horizontal=True)
with choice:
    if mode == "Exemple":
        example = st.selectbox("Journal de démonstration", [
            "Changement de droits", "Activité normale"
        ])
        name = "02_changement_droits.json" if example == "Changement de droits" else "01_activite_normale.json"
        raw = (ROOT / "data" / "examples" / name).read_bytes()
    else:
        uploaded = st.file_uploader("Importer un journal CloudTrail", type=["json", "gz"])
        if uploaded is None:
            st.info("Choisissez un fichier JSON ou gzip, jusqu'à 10 Mo.")
            st.stop()
        raw, name = uploaded.getvalue(), uploaded.name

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

file_info, file_download = st.columns([3, 1], vertical_alignment="center")
with file_info:
    st.caption(f"{name} · Fenêtres de 15 minutes · UTC")
with file_download:
    st.download_button("Télécharger le journal", raw, name, "application/octet-stream")
metrics = st.columns(4)
for column, label, value in zip(metrics,
    ["Événements", "Identités", "Fenêtres", "Fenêtres signalées"],
    [len(events), windows["identity"].nunique(), len(windows), int(windows["alert"].sum())]):
    column.metric(label, value)

st.divider()
tab_analysis, tab_methods = st.tabs(["Résultats", "Méthodes"])
with tab_analysis:
    left, right = st.columns([2, 1], vertical_alignment="center")
    with left:
        st.subheader("Fenêtres d'activité")
    with right:
        st.download_button("Exporter les résultats", export_results(events, windows, entry, get_model()),
                           "cloudtrace_resultats.zip", "application/zip", type="primary")
    show_all = st.toggle("Afficher toutes les fenêtres", value=False)
    visible = windows if show_all or not windows["alert"].any() else windows[windows["alert"]]
    if not windows["alert"].any():
        st.info("Aucune fenêtre signalée. Toutes les fenêtres sont affichées.")
    visible = visible.sort_values(["alert", "score", "window"], ascending=[False, False, True]).reset_index(drop=True)
    table = visible[["window", "identity", "score", "rule_alert", "ml_alert"]].rename(columns={
        "window": "Début UTC", "identity": "Identité", "score": "Score / 100",
        "rule_alert": "Règles", "ml_alert": "Isolation Forest"
    })
    selection = st.dataframe(table, hide_index=True, width="stretch",
        on_select="rerun", selection_mode="single-row", key=f"rows_{digest}_{show_all}",
        height=min(350, 38 + 35 * len(table)))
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
        st.caption("Le score compare la fenêtre aux activités normales de validation.")
    with timeline:
        st.write("Chronologie")
        block = events[(events["identity"] == row["identity"]) & (events["window"] == row["window"])]
        st.dataframe(block[["time", "action", "target", "policy", "event_id", "failed"]].rename(columns={
            "time": "Heure UTC", "action": "Action", "target": "Cible", "policy": "Politique",
            "event_id": "ID événement", "failed": "Échec"
        }), hide_index=True, width="stretch")

with tab_methods:
    st.subheader("Détection par règles")
    st.write("Les règles signalent une demande AdministratorAccess, une création de clé ou au moins quatre échecs de connexion dans une fenêtre.")
    st.subheader("Isolation Forest")
    st.write("Le modèle apprend les fenêtres normales du corpus. Il compare le nombre d'événements, d'actions, de sources et de changements. Les échecs et les demandes IAM font aussi partie des variables.")
    st.write("Le seuil vient du 97e percentile des scores bruts des fenêtres normales de validation. Le score affiché est un rang sur cette même référence.")
    st.caption("Une fenêtre est signalée si une règle se déclenche ou si le score brut dépasse le seuil.")
