#!/usr/bin/env python3
"""Candidate draft recovery protocol checks."""
import base64
import hashlib
import importlib
import io
from pathlib import Path
import ssl
import subprocess
import tempfile
import unittest
import zipfile

reservation = importlib.import_module("candidate-reservation")


class ReservationTests(unittest.TestCase):
    def test_exact_terminal_step_conclusions(self):
        def step(name, conclusion, status="completed"):
            return {"name": name, "status": status, "conclusion": conclusion, "started_at": "2026-01-01T00:00:00Z"}

        reserved = step(reservation.RESERVE, "success")
        skipped = step(reservation.COPY, "skipped")
        self.assertTrue(reservation.prior_reservation({"steps": [reserved, skipped]}))
        self.assertFalse(reservation.prior_reservation({"conclusion": "skipped", "steps": []}))
        self.assertFalse(reservation.prior_reservation({"steps": [step(reservation.RESERVE, "skipped"), skipped]}))
        for steps in ([reserved], [reserved, step(reservation.COPY, "failure")],
                      [reserved, step(reservation.COPY, "skipped", "queued")], [reserved, skipped, skipped]):
            with self.subTest(steps=steps), self.assertRaises(ValueError):
                reservation.prior_reservation({"steps": steps})

    def test_job_inventory_must_have_exact_run_attempt_and_complete_pages(self):
        job = {"id": 4, "name": reservation.JOB, "run_id": 108, "run_attempt": 2, "status": "completed"}
        page = {"total_count": 1, "jobs": [job]}
        self.assertEqual(reservation.only_job([page], 108, 2), job)
        with self.assertRaises(ValueError):
            reservation.only_job([{"total_count": 2, "jobs": [job]}], 108, 2)
        with self.assertRaises(ValueError):
            reservation.only_job([page], 108, 1)

    def test_artifact_zip_requires_digest_and_exact_receipt_members(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            data = io.BytesIO()
            with zipfile.ZipFile(data, "w") as archive:
                archive.writestr(reservation.RECEIPT, "{}")
                archive.writestr(reservation.BUNDLE, "{}")
            raw = data.getvalue()
            digest = "sha256:" + hashlib.sha256(raw).hexdigest()
            with self.assertRaises(ValueError):
                reservation.unpack_artifact(raw, "sha256:" + "0" * 64, directory)
            self.assertEqual(list(directory.iterdir()), [])
            reservation.unpack_artifact(raw, digest, directory)
            self.assertEqual(sorted(path.name for path in directory.iterdir()),
                             sorted([reservation.RECEIPT, reservation.BUNDLE]))

    def test_actual_leaf_extension_binds_the_run_and_attempt(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            uri = f"https://github.com/{reservation.REPO}/actions/runs/108/attempts/2"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-subj", "/CN=temporary receipt signer", "-keyout", str(root / "test.key"),
                            "-out", str(root / "leaf.pem"), "-addext", f"{reservation.INVOCATION_OID}=ASN1:UTF8String:{uri}"],
                           capture_output=True, check=True, timeout=15)
            raw = ssl.PEM_cert_to_DER_cert((root / "leaf.pem").read_text())
            encoded = base64.b64encode(raw).decode()
            bundle = {"verificationMaterial": {"certificate": {"rawBytes": encoded}}}
            reservation.verify_invocation(bundle, 108, 2)
            with self.assertRaisesRegex(ValueError, "invocation differs"):
                reservation.verify_invocation(bundle, 108, 1)


if __name__ == "__main__":
    unittest.main()
