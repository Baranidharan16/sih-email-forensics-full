"""Image Forensics API — Python Example."""
import os
import time
import requests

BASE_URL = os.getenv("FORENSICS_API_BASE_URL", "http://127.0.0.1:8000")
API_KEY = os.getenv("IMAGE_FORENSICS_API_KEY", "")
HEADERS = {"X-API-Key": API_KEY} if API_KEY else {}


def analyze_image(image_path: str) -> dict:
    with open(image_path, "rb") as f:
        resp = requests.post(
            f"{BASE_URL}/api/forensics/analyze",
            params={"async_mode": "true"},
            headers=HEADERS,
            files={"file": (os.path.basename(image_path), f)},
            timeout=30,
        )
    resp.raise_for_status()
    analysis_id = resp.json()["analysis_id"]

    while True:
        st = requests.get(f"{BASE_URL}/api/forensics/status/{analysis_id}", headers=HEADERS, timeout=10).json()
        if st["status"] in ("completed", "failed"):
            break
        time.sleep(0.5)

    report = requests.get(f"{BASE_URL}/api/forensics/report/{analysis_id}", headers=HEADERS, timeout=10)
    report.raise_for_status()
    return report.json()
