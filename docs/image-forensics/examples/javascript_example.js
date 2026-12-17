// Image Forensics API — Node.js / JavaScript Example
const fs = require("fs");
const path = require("path");

const BASE_URL = process.env.FORENSICS_API_BASE_URL || "http://127.0.0.1:8000";
const API_KEY = process.env.IMAGE_FORENSICS_API_KEY || "";

async function analyzeImage(filePath) {
  const form = new FormData();
  const blob = new Blob([fs.readFileSync(filePath)]);
  form.append("file", blob, path.basename(filePath));

  const submitRes = await fetch(`${BASE_URL}/api/forensics/analyze?async_mode=true`, {
    method: "POST",
    headers: API_KEY ? { "X-API-Key": API_KEY } : {},
    body: form,
  });
  const { analysis_id } = await submitRes.json();

  while (true) {
    const stRes = await fetch(`${BASE_URL}/api/forensics/status/${analysis_id}`, {
      headers: API_KEY ? { "X-API-Key": API_KEY } : {},
    });
    const status = await stRes.json();
    if (status.status === "completed" || status.status === "failed") break;
    await new Promise((r) => setTimeout(r, 500));
  }

  const reportRes = await fetch(`${BASE_URL}/api/forensics/report/${analysis_id}`, {
    headers: API_KEY ? { "X-API-Key": API_KEY } : {},
  });
  return reportRes.json();
}

module.exports = { analyzeImage };
