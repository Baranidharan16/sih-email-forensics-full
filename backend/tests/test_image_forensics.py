from __future__ import annotations

import io
import os
import sys
import unittest
from pathlib import Path

from PIL import Image

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from image_forensics.engine import ImageForensicsEngine  # noqa: E402
from image_forensics.models import FindingStatus, JobStatus  # noqa: E402
from image_forensics.storage import AnalysisStore, sanitize_filename  # noqa: E402


def _make_png_bytes(width: int = 32, height: int = 32) -> bytes:
    img = Image.new("RGB", (width, height), color=(64, 128, 192))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


class TestImageForensicsEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.store = AnalysisStore(retention_seconds=3600)
        self.engine = ImageForensicsEngine(store=self.store)

    def test_valid_png_analysis(self) -> None:
        data = _make_png_bytes()
        aid = self.engine.analyze_bytes(data, "sample.png")
        rec = self.store.get(aid)
        self.assertIsNotNone(rec)
        self.assertEqual(rec.status, JobStatus.COMPLETED)
        self.assertIsNotNone(rec.metadata)
        self.assertEqual(rec.metadata.format, "PNG")
        self.assertEqual(rec.metadata.width, 32)
        self.assertEqual(rec.metadata.height, 32)
        self.assertEqual(len(rec.visuals.rgb_channels), 3)
        self.assertEqual(len(rec.visuals.bit_plane_entropy), 8)
        self.assertGreaterEqual(len(rec.completed_stages), 9)
        self.assertIsNotNone(rec.risk_assessment)

    def test_embedded_zip_detection(self) -> None:
        data = _make_png_bytes() + b"PK\x03\x04dummy_zip_payload"
        aid = self.engine.analyze_bytes(data, "polyglot.png")
        rec = self.store.get(aid)
        self.assertEqual(rec.status, JobStatus.COMPLETED)
        emb = next(f for f in rec.findings if f.id == "embedded_content")
        self.assertEqual(emb.status, FindingStatus.DETECTED)
        self.assertGreater(rec.risk_assessment.score, 40)

    def test_unsupported_or_corrupted_file(self) -> None:
        aid = self.engine.analyze_bytes(b"not an image at all", "bad.txt")
        rec = self.store.get(aid)
        self.assertEqual(rec.status, JobStatus.FAILED)
        self.assertIn("image_ingestion", rec.failed_stages)

    def test_path_traversal_sanitization(self) -> None:
        self.assertEqual(sanitize_filename("../../etc/passwd.png"), "passwd.png")
        self.assertEqual(sanitize_filename("..\\..\\secret\\img.jpg"), "img.jpg")


if __name__ == "__main__":
    unittest.main()
