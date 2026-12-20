"""CloudTrail import, window analysis and result export."""
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile
import gzip
import json
import zlib

import numpy as np
import pandas as pd
from pydantic import AwareDatetime, BaseModel, ConfigDict, ValidationError
from sklearn.ensemble import IsolationForest

from rules import ADMIN_POLICY, RULES, event_rules, reasons_for, window_rules

ROOT = Path(__file__).resolve().parent
LIMIT = 10 * 1024 * 1024
WINDOW = "15min"
FEATURES = ["events", "actions", "sources", "login_failures", "admin_requests",
            "key_requests", "changes", "change_share", "failure_share"]


class Identity(BaseModel):
    model_config = ConfigDict(extra="ignore")
    type: str | None = None
    arn: str | None = None
    principalId: str | None = None
    accountId: str | None = None
    invokedBy: str | None = None
    userName: str | None = None

    def name(self):
        if self.arn:
            return self.arn
        if self.principalId:
            return f"{self.accountId or 'unknown'}:{self.principalId}"
        if self.type == "Root" and self.accountId:
            return f"root:{self.accountId}"
        if self.invokedBy:
            return f"service:{self.invokedBy}"
        raise ValueError("Identité sans ARN ni identifiant principal.")


class Event(BaseModel):
    model_config = ConfigDict(extra="ignore")
    eventID: str
    eventTime: AwareDatetime
    eventName: str
    eventSource: str
    userIdentity: Identity
    sourceIPAddress: str | None = None
    requestParameters: dict | None = None
    responseElements: dict | None = None
    additionalEventData: dict | None = None
    errorCode: str | None = None
    errorMessage: str | None = None


def read_log(raw: bytes) -> pd.DataFrame:
    if len(raw) > LIMIT:
        raise ValueError("Le fichier dépasse 10 Mo.")
    if raw.startswith(b"\x1f\x8b"):
        try:
            with gzip.GzipFile(fileobj=BytesIO(raw)) as stream:
                raw = stream.read(LIMIT + 1)
        except (OSError, EOFError, zlib.error) as exc:
            raise ValueError("Fichier gzip invalide.") from exc
        if len(raw) > LIMIT:
            raise ValueError("Le fichier décompressé dépasse 10 Mo.")
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("Le fichier doit contenir du JSON UTF-8 valide.") from exc
    if isinstance(data, dict):
        if "Records" in data:
            data = data["Records"]
        elif "Events" in data:
            data = data["Events"]
        else:
            data = [data]
    if not isinstance(data, list) or not data:
        raise ValueError("Aucun événement CloudTrail trouvé.")
    if len(data) > 20000:
        raise ValueError("Le journal dépasse 20 000 événements.")
    rows, seen = [], set()
    for index, item in enumerate(data, 1):
        try:
            if isinstance(item, dict) and "CloudTrailEvent" in item:
                item = json.loads(item["CloudTrailEvent"])
            event = Event.model_validate(item)
            identity = event.userIdentity.name()
            if not all((event.eventID, event.eventName, event.eventSource)):
                raise ValueError("Identifiant, action ou service vide.")
            if event.eventID in seen:
                raise ValueError("Identifiant d'événement en double.")
            seen.add(event.eventID)
            params = event.requestParameters or {}
            response = event.responseElements or {}
            failed = bool(event.errorCode or event.errorMessage or response.get("ConsoleLogin") == "Failure")
            iam = event.eventSource == "iam.amazonaws.com"
            rows.append({
                "time": pd.Timestamp(event.eventTime).tz_convert("UTC"),
                "identity": identity, "action": event.eventName, "service": event.eventSource,
                "ip": event.sourceIPAddress or "", "event_id": event.eventID,
                "target": str(params.get("userName") or params.get("roleName") or params.get("groupName") or ""),
                "policy": str(params.get("policyArn") or ""),
                "failed": failed,
                "denied": bool(event.errorCode and any(
                    term in event.errorCode.lower() for term in ("accessdenied", "unauthorized", "notauthorized")
                )),
                "rule_ids": event_rules(event, params, response, event.additionalEventData or {}),
                "login_failure": event.eventSource == "signin.amazonaws.com" and event.eventName == "ConsoleLogin" and failed,
                "admin": iam and event.eventName in ("AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy")
                         and params.get("policyArn") == ADMIN_POLICY,
                "key": iam and event.eventName == "CreateAccessKey",
                "change": iam and event.eventName.startswith(("Attach", "Detach", "Create", "Delete", "Put", "Update", "Add", "Remove")),
            })
        except (ValidationError, ValueError, TypeError, OverflowError) as exc:
            raise ValueError(f"Événement {index} invalide : vérifiez les champs CloudTrail et le fuseau horaire.") from exc
    frame = pd.DataFrame(rows).sort_values(["time", "event_id"]).reset_index(drop=True)
    frame["window"] = frame["time"].dt.floor(WINDOW)
    return frame


def group_events(events: pd.DataFrame) -> pd.DataFrame:
    grouped = events.groupby(["identity", "window"], sort=True).agg(
        events=("event_id", "size"), actions=("action", "nunique"), sources=("ip", lambda s: s[s != ""].nunique()),
        login_failures=("login_failure", "sum"), admin_requests=("admin", "sum"),
        key_requests=("key", "sum"), changes=("change", "sum"),
    ).reset_index()
    grouped["change_share"] = grouped["changes"] / grouped["events"]
    grouped["failure_share"] = events.groupby(["identity", "window"], sort=True)["failed"].mean().to_numpy()
    hits = {(identity, window): window_rules(block)
            for (identity, window), block in events.groupby(["identity", "window"], sort=True)}
    grouped["rule_ids"] = [hits[(row.identity, row.window)] for row in grouped.itertuples()]
    return grouped


def rule_reasons(row) -> list[str]:
    return reasons_for(row["rule_ids"])


def load_corpus(name: str) -> pd.DataFrame:
    folder = ROOT / "data" / "corpus"
    events = read_log((folder / f"{name}.json").read_bytes())
    labels = pd.read_csv(folder / f"{name}_etiquettes.csv")
    labels = labels.rename(columns={"identite": "identity", "fenetre": "window"})
    labels["window"] = pd.to_datetime(labels["window"], utc=True, format="mixed")
    labels["debut_cas"] = pd.to_datetime(labels["debut_cas"], utc=True, format="mixed")
    grouped = group_events(events)
    merged = grouped.merge(labels, on=["identity", "window"], how="outer", validate="one_to_one", indicator=True)
    if not merged["_merge"].eq("both").all() or merged["scenario"].isna().any():
        raise ValueError("Les étiquettes ne correspondent pas aux fenêtres.")
    return merged.drop(columns="_merge")


@dataclass
class Model:
    forest: IsolationForest
    reference: np.ndarray
    threshold: float


def train() -> Model:
    training = load_corpus("apprentissage")
    validation = load_corpus("validation")
    normal = training[training["scenario"] == "normal"]
    normal_validation = validation[validation["scenario"] == "normal"]
    forest = IsolationForest(n_estimators=150, random_state=42, n_jobs=1)
    forest.fit(normal[FEATURES])
    reference = np.sort(-forest.score_samples(normal_validation[FEATURES]))
    threshold = float(np.quantile(reference, 0.97, method="higher"))
    return Model(forest, reference, threshold)


def analyze(windows: pd.DataFrame, model: Model) -> pd.DataFrame:
    result = windows.copy()
    raw = -model.forest.score_samples(result[FEATURES])
    result["score"] = np.round(100 * np.searchsorted(model.reference, raw, side="right") / len(model.reference), 1)
    result["ml_alert"] = raw > model.threshold
    result["reasons"] = result["rule_ids"].map(reasons_for)
    result["rule_alert"] = result["reasons"].map(bool)
    result["alert"] = result["rule_alert"] | result["ml_alert"]
    return result


def safe_csv(frame: pd.DataFrame) -> bytes:
    clean = frame.copy()
    for column in clean.select_dtypes(include=["object", "string"]).columns:
        clean[column] = clean[column].map(
            lambda v: "'" + v if isinstance(v, str) and v.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")) else v
        )
    return clean.to_csv(index=False).encode("utf-8-sig")


def audit_entry(raw: bytes, windows: pd.DataFrame) -> dict:
    flagged = windows[windows["alert"]]
    decisions = [{
        "identity": row["identity"], "window": row["window"].isoformat(),
        "score": float(row["score"]), "rule_alert": bool(row["rule_alert"]),
        "ml_alert": bool(row["ml_alert"]), "reasons": row["reasons"],
    } for _, row in flagged.iterrows()]
    return {"analyzed_at": datetime.now(timezone.utc).isoformat(),
            "sha256": sha256(raw).hexdigest(), "windows": len(windows),
            "flagged_windows": len(flagged), "window_minutes": 15,
            "decisions": decisions}


def write_audit(entry: dict) -> None:
    folder = ROOT / "var"
    folder.mkdir(exist_ok=True)
    with (folder / "audit.jsonl").open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(entry, ensure_ascii=False) + "\n")


def export_results(events: pd.DataFrame, windows: pd.DataFrame, audit: dict, model: Model) -> bytes:
    table = windows.copy()
    table["reasons"] = table["reasons"].map(" | ".join)
    columns = ["identity", "window", *FEATURES, "score", "rule_alert", "ml_alert", "alert", "reasons"]
    table = table[columns]
    timeline = events[["time", "identity", "action", "service", "ip", "target", "policy", "event_id", "failed", "window", "rule_ids"]].copy()
    timeline["rule_ids"] = timeline["rule_ids"].map(", ".join)
    settings = {"window_minutes": 15, "model": "IsolationForest", "seed": 42,
                "trees": 150, "rule_count": len(RULES), "raw_threshold": model.threshold,
                "score": "Percentile du score brut parmi les fenêtres normales de validation",
                "alert": "Règle ou score brut supérieur au seuil"}
    output = BytesIO()
    with ZipFile(output, "w", ZIP_DEFLATED) as archive:
        archive.writestr("windows.csv", safe_csv(table))
        archive.writestr("alerts.csv", safe_csv(table[table["alert"]]))
        archive.writestr("timeline.csv", safe_csv(timeline))
        archive.writestr("audit.json", json.dumps(audit, ensure_ascii=False, indent=2))
        archive.writestr("settings.json", json.dumps(settings, ensure_ascii=False, indent=2))
    return output.getvalue()
