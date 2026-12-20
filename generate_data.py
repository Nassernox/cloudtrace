"""Generate the synthetic CloudTrail corpus and its separate window labels."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5
import csv
import json
import random

from engine import ADMIN_POLICY, ROOT

IDENTITIES = ["ops-prod", "ops-secours", "svc-backup", "admin-cloud",
              "audit-lecture", "svc-inventaire", "deploy-role", "support"]
READS = ["GetUser", "ListUsers", "ListRoles", "ListPolicies", "GetRole",
         "GetPolicy", "ListGroups", "ListAccessKeys"]
SCENARIOS = ["droits_admin", "nouvelle_cle", "echecs_connexion"]
ACCOUNT = "123456789012"


def make_event(identity, action, when, rng, params=None, failure=False):
    arn = f"arn:aws:iam::{ACCOUNT}:user/{identity}"
    signin = action == "ConsoleLogin"
    event_id = str(uuid5(NAMESPACE_URL, f"{identity}/{when.isoformat()}/{action}"))
    return {
        "eventVersion": "1.09",
        "userIdentity": {"type": "IAMUser", "arn": arn, "accountId": ACCOUNT,
                         "principalId": f"AIDALAB{identity.upper().replace('-', '')}"},
        "eventTime": when.isoformat().replace("+00:00", "Z"),
        "eventSource": "signin.amazonaws.com" if signin else "iam.amazonaws.com",
        "eventName": action, "awsRegion": "us-east-1",
        "sourceIPAddress": f"192.0.2.{rng.choice([10, 11, 12])}",
        "requestParameters": params,
        "responseElements": {"ConsoleLogin": "Failure" if failure else "Success"} if signin else None,
        "eventID": event_id, "eventType": "AwsConsoleSignIn" if signin else "AwsApiCall",
        "recipientAccountId": ACCOUNT,
    }


def generate_split(name, start, count, seed):
    rng = random.Random(seed)
    records, labels = [], []
    for index in range(count):
        window = start + timedelta(minutes=15 * index)
        identity = rng.choice(IDENTITIES)
        scenario = rng.choice(SCENARIOS) if rng.random() < 0.22 else "normal"
        offsets = sorted(rng.sample(range(0, 540), rng.randint(2, 10)))
        block = []
        for offset in offsets:
            action = rng.choice(READS[:5] if identity.startswith("svc") else READS)
            block.append(make_event(identity, action, window + timedelta(seconds=offset), rng))
        # Some legitimate windows contain sensitive actions.
        if scenario == "normal" and rng.random() < 0.07:
            block.append(make_event(identity, "CreateAccessKey", window + timedelta(seconds=570),
                                    rng, {"userName": identity}))
        if scenario == "normal" and rng.random() < 0.04:
            block.append(make_event(identity, "AttachUserPolicy", window + timedelta(seconds=600),
                                    rng, {"userName": identity, "policyArn": ADMIN_POLICY}))
        case_start = None
        if scenario != "normal":
            case_start = window + timedelta(seconds=600)
            if scenario == "droits_admin":
                actions = [("AttachUserPolicy", {"userName": identity, "policyArn": ADMIN_POLICY}, False)]
            elif scenario == "nouvelle_cle":
                actions = [("CreateAccessKey", {"userName": identity}, False)]
            else:
                actions = [("ConsoleLogin", None, True)] * rng.randint(4, 8)
            for step, (action, params, failure) in enumerate(actions):
                block.append(make_event(identity, action, case_start + timedelta(seconds=step),
                                        rng, params, failure))
        records.extend(block)
        labels.append({
            "identite": f"arn:aws:iam::{ACCOUNT}:user/{identity}",
            "fenetre": window.isoformat(), "scenario": scenario,
            "debut_cas": case_start.isoformat() if case_start else "",
        })
    folder = ROOT / "data" / "corpus"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{name}.json").write_text(json.dumps({"Records": records}, indent=2), encoding="utf-8")
    with (folder / f"{name}_etiquettes.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=["identite", "fenetre", "scenario", "debut_cas"])
        writer.writeheader()
        writer.writerows(labels)


if __name__ == "__main__":
    for name, day, count, seed in [
        ("apprentissage", 1, 360, 42), ("validation", 6, 120, 43), ("test", 9, 180, 44)
    ]:
        generate_split(name, datetime(2026, 1, day, tzinfo=timezone.utc), count, seed)
