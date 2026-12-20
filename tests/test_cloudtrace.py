import gzip
import json
from io import BytesIO
from pathlib import Path
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import pandas as pd
from streamlit.testing.v1 import AppTest

from engine import (ROOT, analyze, audit_entry, export_results, group_events,
                    read_log, safe_csv, train)


class CloudTraceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = (ROOT / "data/examples/02_changement_droits.json").read_bytes()
        cls.events = read_log(cls.raw)
        cls.model = train()
        cls.windows = analyze(group_events(cls.events), cls.model)

    def test_import_formats(self):
        pd.testing.assert_frame_equal(self.events, read_log(gzip.compress(self.raw)))
        records = json.loads(self.raw)["Records"]
        history = {"Events": [{"CloudTrailEvent": json.dumps(event)} for event in records]}
        pd.testing.assert_frame_equal(self.events, read_log(json.dumps(history).encode()))
        pd.testing.assert_frame_equal(self.events, read_log(json.dumps(records).encode()))

    def test_invalid_input(self):
        for raw in [b"{", b'{"Records":[]}', b"not json", b"\x1f\x8bgarbage"]:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                read_log(raw)
        record = json.loads(self.raw)["Records"][0]
        with self.assertRaises(ValueError):
            read_log(json.dumps([record, record]).encode())
        record["eventTime"] = "2026-01-01T10:00:00"
        with self.assertRaises(ValueError):
            read_log(json.dumps(record).encode())

    def test_windows_and_detection(self):
        self.assertEqual(self.windows["events"].sum(), len(self.events))
        self.assertEqual(len(self.windows), 2)
        self.assertFalse(bool(self.windows.iloc[0]["rule_alert"]))
        self.assertTrue(bool(self.windows.iloc[1]["rule_alert"]))
        self.assertTrue(self.windows["score"].between(0, 100).all())
        self.assertTrue(self.windows.iloc[1]["reasons"])

    def test_normal_example(self):
        raw = (ROOT / "data/examples/01_activite_normale.json").read_bytes()
        windows = analyze(group_events(read_log(raw)), self.model)
        self.assertFalse(windows["rule_alert"].any())

    def test_export(self):
        entry = audit_entry(self.raw, self.windows)
        payload = export_results(self.events, self.windows, entry, self.model)
        with ZipFile(BytesIO(payload)) as archive:
            self.assertEqual(set(archive.namelist()), {
                "windows.csv", "alerts.csv", "timeline.csv", "audit.json", "settings.json"})
            self.assertEqual(json.loads(archive.read("audit.json"))["sha256"], entry["sha256"])
            alerts = pd.read_csv(BytesIO(archive.read("alerts.csv")))
            self.assertGreater(len(alerts), 0)

    def test_csv_formula_escape(self):
        output = safe_csv(pd.DataFrame({"value": ["=1+1", "normal"]})).decode("utf-8-sig")
        self.assertIn("'=1+1", output)

    def test_interface(self):
        with patch("engine.write_audit"):
            app = AppTest.from_file(str(ROOT / "app.py"), default_timeout=90).run()
        self.assertFalse(app.exception)
        self.assertEqual(app.title[0].value, "Analyse des journaux")
        self.assertEqual(len(app.dataframe), 0)
        self.assertEqual(len(app.get("file_uploader")), 1)
        self.assertEqual(len(app.tabs), 0)

    def test_uploaded_interface(self):
        class Upload:
            def getvalue(inner):
                return self.raw
        with patch("streamlit.file_uploader", return_value=Upload()), patch("engine.write_audit"):
            app = AppTest.from_file(str(ROOT / "app.py"), default_timeout=90).run()
        self.assertFalse(app.exception, str(app.exception))
        self.assertEqual(len(app.dataframe), 2)
        self.assertEqual(len(app.get("imgs")), 1)
        self.assertEqual(len(app.tabs), 0)

    def test_evaluation(self):
        from evaluate import evaluate
        summary, scenarios, identities = evaluate()
        self.assertEqual(len(summary), 2)
        self.assertEqual(len(scenarios), 6)
        self.assertFalse(identities.empty)
        self.assertTrue(summary["F1"].between(0, 1).all())


if __name__ == "__main__":
    unittest.main()
