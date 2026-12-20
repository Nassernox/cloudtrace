"""Evaluate both detectors on the held-out test period."""
import json

import pandas as pd
from sklearn.metrics import f1_score, precision_score, recall_score

from engine import ROOT, WINDOW, analyze, load_corpus, train


def evaluate():
    model = train()
    scored = analyze(load_corpus("test"), model)
    truth = scored["scenario"].ne("normal")
    summary, scenarios, identities = [], [], []
    for name, column in [("Règles", "rule_alert"), ("Isolation Forest", "ml_alert")]:
        alert = scored[column]
        summary.append({
            "méthode": name, "fenêtres": len(scored),
            "précision": round(precision_score(truth, alert, zero_division=0), 3),
            "rappel": round(recall_score(truth, alert, zero_division=0), 3),
            "F1": round(f1_score(truth, alert, zero_division=0), 3),
            "fausses_alertes": int((~truth & alert).sum()),
            "fenêtres_manquées": int((truth & ~alert).sum()),
        })
        for scenario, block in scored[truth].groupby("scenario"):
            detected = block[block[column]]
            delay = (detected["window"] + pd.Timedelta(WINDOW) - detected["debut_cas"]).dt.total_seconds() / 60
            scenarios.append({
                "méthode": name, "scénario": scenario, "cas": len(block),
                "détectés": len(detected), "rappel": round(len(detected) / len(block), 3),
                "délai_moyen_min": round(float(delay.mean()), 2) if len(delay) else None,
            })
        for identity, block in scored[~truth].groupby("identity"):
            count = int(block[column].sum())
            identities.append({
                "méthode": name, "identité": identity, "fenêtres_normales": len(block),
                "fausses_alertes": count, "taux": round(count / len(block), 3),
            })
    return pd.DataFrame(summary), pd.DataFrame(scenarios), pd.DataFrame(identities)


if __name__ == "__main__":
    output = ROOT / "results"
    output.mkdir(exist_ok=True)
    for name, frame in zip(["general", "scenarios", "identites"], evaluate()):
        frame.to_csv(output / f"{name}.csv", index=False, encoding="utf-8-sig")
        print(name)
        print(frame.to_string(index=False))
    (output / "method.json").write_text(json.dumps({
        "unit": "identity / 15-minute UTC window",
        "delay": "window end minus first injected event, detected cases only",
        "threshold": "97th percentile of normal validation raw scores, strict greater-than",
        "seed": 42,
    }, ensure_ascii=False, indent=2), encoding="utf-8")
