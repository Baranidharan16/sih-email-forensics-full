#!/usr/bin/env bash
# Image Forensics API — cURL Examples
BASE_URL="${FORENSICS_API_BASE_URL:-http://127.0.0.1:8000}"
API_KEY="${IMAGE_FORENSICS_API_KEY:-}"

# 1. Submit image for async analysis
SUBMIT_RESP=$(curl -s -X POST "$BASE_URL/api/forensics/analyze?async_mode=true" \
  -H "X-API-Key: $API_KEY" \
  -F "file=@sample.png")
echo "Submit: $SUBMIT_RESP"

ANALYSIS_ID=$(echo "$SUBMIT_RESP" | python3 -c "import sys, json; print(json.load(sys.stdin)['analysis_id'])")

# 2. Check status
curl -s -H "X-API-Key: $API_KEY" "$BASE_URL/api/forensics/status/$ANALYSIS_ID"

# 3. Get events
curl -s -H "X-API-Key: $API_KEY" "$BASE_URL/api/forensics/events/$ANALYSIS_ID"

# 4. Get results
curl -s -H "X-API-Key: $API_KEY" "$BASE_URL/api/forensics/results/$ANALYSIS_ID"

# 5. Get final report
curl -s -H "X-API-Key: $API_KEY" "$BASE_URL/api/forensics/report/$ANALYSIS_ID"
