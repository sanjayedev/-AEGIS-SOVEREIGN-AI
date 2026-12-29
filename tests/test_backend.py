"""Unit and integration tests for AEGIS Sovereign AI backend."""
from __future__ import annotations

import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path

from backend.core import AegisCore, AegisError
from backend.security import decrypt_bytes, encrypt_bytes, redact_sensitive_text

ROOT = Path(__file__).resolve().parents[1]


class TestSecurityPrimitives(unittest.TestCase):
    def test_encryption_roundtrip_and_tamper_detection(self) -> None:
        key = b"\x11" * 32
        wrong_key = b"\x22" * 32
        plaintext = b"Confidential engineering report: ESD-4107 test open."
        envelope, cipher = encrypt_bytes(plaintext, key, context=b"doc-1")
        self.assertIn(cipher, {"AES-256-GCM", "HMAC-SHA256-CTR"})
        self.assertNotIn(plaintext, envelope)
        self.assertEqual(decrypt_bytes(envelope, key, context=b"doc-1"), plaintext)

        with self.assertRaises(Exception):
            decrypt_bytes(envelope, wrong_key, context=b"doc-1")

        # Context mismatch must fail authentication.
        with self.assertRaises(Exception):
            decrypt_bytes(envelope, key, context=b"doc-2")

        # Flipping a ciphertext byte must fail authentication.
        tampered = bytearray(envelope)
        tampered[-1] ^= 0xFF
        with self.assertRaises(Exception):
            decrypt_bytes(bytes(tampered), key, context=b"doc-1")

    def test_dlp_redaction_masks_sensitive_entities(self) -> None:
        sample = (
            "Contact maya@meridian-ops.example or +1 415-555-0194 from 10.42.18.77. "
            "Token sk-stagingDemoKey00001234567890 and password=supersecretvalue."
        )
        res = redact_sensitive_text(sample)
        self.assertGreaterEqual(res.total, 5)
        self.assertNotIn("maya@meridian-ops.example", res.text)
        self.assertNotIn("10.42.18.77", res.text)
        self.assertNotIn("sk-stagingDemoKey00001234567890", res.text)
        self.assertNotIn("supersecretvalue", res.text)
        self.assertIn("[REDACTED:EMAIL]", res.text)
        self.assertIn("[REDACTED:IPV4]", res.text)
        self.assertIn("[REDACTED:API_KEY]", res.text)


class TestAegisCore(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="aegis-test-"))
        self.core = AegisCore(ROOT, data_dir=self.tmp)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_auth_vault_isolation_and_audit_chain(self) -> None:
        self.assertTrue(self.core.setup_required())
        alice = self.core.register("Alice Vance", "alice", "strongpass123")
        bob = self.core.register("Bob Singh", "bob", "strongpass456")
        self.assertFalse(self.core.setup_required())

        alice_docs = self.core.list_documents(alice["user"]["id"])
        bob_docs = self.core.list_documents(bob["user"]["id"])
        self.assertGreaterEqual(len(alice_docs), 3)
        self.assertEqual(len(bob_docs), 0)

        # Bob must not access or delete Alice's document.
        target_id = alice_docs[0]["id"]
        with self.assertRaises(AegisError) as ctx:
            self.core.get_document_detail(bob["user"]["id"], target_id)
        self.assertEqual(ctx.exception.status, 404)
        with self.assertRaises(AegisError):
            self.core.delete_document(bob["user"]["id"], target_id)

        # Verify Alice's encrypted sample blob decrypts cleanly.
        detail = self.core.get_document_detail(alice["user"]["id"], target_id)
        self.assertTrue(detail["blob_verified"])

        # Audit chain starts valid.
        check = self.core.verify_audit_chain(alice["user"]["id"])
        self.assertTrue(check["valid"])
        self.assertGreaterEqual(check["checked"], 1)

    def test_custom_document_bm25_and_abstention(self) -> None:
        user = self.core.register("Maya Nair", "maya", "securepass99")["user"]
        custom = (
            "SOLAR INVERTER MAINTENANCE BRIEF\n\n"
            "1. FIELD NOTE\n"
            "Inverter INV-902 experienced thermal derating at 64C ambient temperature. "
            "Field contact: ops@grid.example.\n"
        ).encode("utf-8")
        uploaded = self.core.upload_document(user["id"], "solar_brief.txt", custom)
        self.assertEqual(uploaded["sensitive_count"], 1)

        # Relevant query cites custom document (never leaks P-4107 findings!).
        res = self.core.chat(
            user["id"],
            "What happened to inverter INV-902?",
            [uploaded["id"]],
            redact_pii=True,
            allow_ollama=False,
        )
        self.assertIn("INV-902", res["answer"])
        self.assertNotIn("P-4107", res["answer"])
        self.assertNotIn("ops@grid.example", res["answer"])
        self.assertEqual(res["redacted"]["total"], 1)
        self.assertGreater(res["grounding_score"], 50)
        self.assertEqual(res["egress_bytes"], 0)
        self.assertIn("policy_ms", res["timings"])

        # Unrelated query abstains honestly.
        abstain = self.core.chat(
            user["id"],
            "What is the submarine torpedo launch depth?",
            [uploaded["id"]],
            redact_pii=True,
            allow_ollama=False,
        )
        self.assertIn("Insufficient supporting evidence", abstain["answer"])

    def test_audit_chain_detects_tampering(self) -> None:
        user = self.core.register("Dev Operator", "devop", "password1234")["user"]
        self.core.chat(user["id"], "Identify critical safety risks", allow_ollama=False)
        self.assertTrue(self.core.verify_audit_chain(user["id"])["valid"])

        # Tamper directly with a SQLite audit row.
        conn = sqlite3.connect(self.core.db_path)
        conn.execute("UPDATE audit SET result='BYPASSED' WHERE action='AGENT_QUERY'")
        conn.commit()
        conn.close()

        after = self.core.verify_audit_chain(user["id"])
        self.assertFalse(after["valid"])
        self.assertIsNotNone(after["broken_at_id"])
        self.assertIn("mismatch", after["reason"].lower())

    def test_risk_register_and_delete_document(self) -> None:
        user = self.core.register("Sec Lead", "seclead", "password5678")["user"]
        reg = self.core.risk_register(user["id"])
        self.assertGreaterEqual(reg["summary"]["total"], 8)
        self.assertGreaterEqual(reg["summary"]["high"], 4)

        doc = self.core.upload_document(user["id"], "temp_note.md", b"Note: temporary verification file.")
        self.core.delete_document(user["id"], doc["id"])
        ids = [d["id"] for d in self.core.list_documents(user["id"])]
        self.assertNotIn(doc["id"], ids)


if __name__ == "__main__":
    unittest.main()
