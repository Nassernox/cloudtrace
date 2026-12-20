import asyncio
import json
import unittest
from unittest.mock import patch

from fastapi import HTTPException

from api import analyze_upload
from engine import ROOT


class RequestBody:
    def __init__(self, chunks):
        self.chunks = chunks

    async def stream(self):
        for chunk in self.chunks:
            yield chunk


class ApiTests(unittest.TestCase):
    def test_analysis(self):
        raw = (ROOT / "data/examples/02_changement_droits.json").read_bytes()
        with patch("api.write_audit") as audit:
            result = asyncio.run(analyze_upload(RequestBody([raw[:20], raw[20:]])))
        self.assertTrue(result["events"])
        self.assertTrue(any(row["alert"] for row in result["windows"]))
        self.assertEqual(result["audit"]["flagged_windows"], sum(row["alert"] for row in result["windows"]))
        audit.assert_called_once()

    def test_invalid_and_oversized(self):
        for chunks, status in [([b"{"], 422), ([b"x" * (10 * 1024 * 1024 + 1)], 413)]:
            with self.subTest(status=status), self.assertRaises(HTTPException) as error:
                asyncio.run(analyze_upload(RequestBody(chunks)))
            self.assertEqual(error.exception.status_code, status)


if __name__ == "__main__":
    unittest.main()
