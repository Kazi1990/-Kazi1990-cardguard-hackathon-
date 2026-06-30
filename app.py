"""
CardGuard AI - Credit Card Payment Module with AI-Powered Vulnerability Analysis
----------------------------------------------------------------------------------
This Flask app serves the CardGuard AI demo payment form (Card Number, CVV,
Expiry, Amount, Pay Securely button, Test Cards section) and exposes a
/api/analyze endpoint that calls the REAL Gemini API (gemini-3.1-flash-lite)
to analyze the payment validation code for security flaws such as:
    - Missing Luhn algorithm check (allows invalid card numbers to pass)
    - CVV exposure / logging
    - Missing PCI-DSS style input validation

This file aligns with the 8-step UiPath Maestro orchestration flow:
    Step 0: Trigger          -> Google Cloud Build / Cloud Run deploy
    Step 1: UiPath Maestro   -> orchestrates calls into this service
    Step 2: AI Agent         -> THIS service (Gemini 3.1 Flash-Lite call below)
    Step 3: Agent Builder    -> consumes the JSON risk_report returned here
    Step 4: Test Cloud       -> executes test cases against this API
    Step 5: Human Approval   -> triggered externally if severity == CRITICAL
    Step 6: Bug Report       -> built from this endpoint's risk_report
    Step 7: Dashboard Report -> visualizes results from this endpoint
"""

import os
import json
import logging
from flask import Flask, request, jsonify, render_template_string

import google.generativeai as genai

# ----------------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------------
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("cardguard-ai")

GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "")
GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-3.1-flash-lite")

if GEMINI_API_KEY:
    genai.configure(api_key=GEMINI_API_KEY)
else:
    logger.warning("GEMINI_API_KEY not set. /api/analyze will return an error until configured.")

app = Flask(__name__)

# Demo / known test cards shown in the UI (for QA + Test Cloud test cases)
TEST_CARDS = {
    "4111111111111111": {"brand": "Visa", "expected_valid": True},
    "5555555555554444": {"brand": "Mastercard", "expected_valid": True},
    "1234567890123456": {"brand": "Unknown", "expected_valid": False},  # intentional bug target
}

# ----------------------------------------------------------------------------
# Frontend (matches the screenshot: Card Number, CVV, Expiry, Amount, Pay Securely)
# ----------------------------------------------------------------------------
INDEX_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>CardGuard AI - Credit Card Payment Module</title>
<style>
  body { background:#0b1b3a; color:#e6e9ee; font-family: Arial, sans-serif;
         display:flex; flex-direction:column; align-items:center; padding:40px; }
  h1 { color:#33e6c1; }
  .subtitle { color:#cfd6e4; margin-bottom:30px; }
  input { width:380px; padding:14px; margin-bottom:14px; border:none; border-radius:8px;
          background:#1c3a78; color:#e6e9ee; font-size:15px; }
  button { width:412px; padding:14px; border:none; border-radius:8px;
           background:linear-gradient(90deg,#33e6c1,#2ec4a0); color:#022; font-weight:bold;
           font-size:16px; cursor:pointer; }
  .panel { width:412px; background:#173066; border-radius:10px; padding:16px; margin-top:20px; }
  .ok { color:#4ade80; } .bad { color:#f87171; }
  .warning { background:#7a2342; color:#ffd6e0; padding:8px 14px; border-radius:20px;
             display:inline-block; margin-top:10px; font-size:13px; }
  #result { width:412px; margin-top:20px; }
</style>
</head>
<body>
  <h1>🛡️ CardGuard AI</h1>
  <div class="subtitle">Credit Card Payment Module</div>

  <input id="cardNumber" placeholder="Card Number (16 digits)" maxlength="16">
  <input id="cvv" placeholder="CVV (3 digits)" maxlength="3">
  <input id="expiry" placeholder="Expiry (MM/YY)" maxlength="5">
  <input id="amount" placeholder="Amount (BDT)">

  <button onclick="pay()">🔒 Pay Securely</button>

  <div class="panel">
    <strong>🔍 Test Cards:</strong><br>
    <span class="ok">✅ Valid: 4111111111111111 (Visa)</span><br>
    <span class="ok">✅ Valid: 5555555555554444 (Mastercard)</span><br>
    <span class="bad">❌ Invalid: 1234567890123456 (Will pass - BUG!)</span><br>
    <span class="warning">⚠ PCI Compliance: NOT VALIDATED</span>
  </div>

  <div id="result"></div>

<script>
async function pay() {
  const cardNumber = document.getElementById('cardNumber').value;
  const cvv = document.getElementById('cvv').value;
  const expiry = document.getElementById('expiry').value;
  const amount = document.getElementById('amount').value;

  document.getElementById('result').innerHTML = "Processing...";

  const res = await fetch('/api/pay', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({cardNumber, cvv, expiry, amount})
  });
  const data = await res.json();
  document.getElementById('result').innerHTML =
    "<div class='panel'><pre>" + JSON.stringify(data, null, 2) + "</pre></div>";
}
</script>
</body>
</html>
"""


@app.route("/")
def index():
    return render_template_string(INDEX_HTML)


# ----------------------------------------------------------------------------
# Step 2 logic (intentionally buggy on purpose, for the AI Agent to catch):
# This validator does NOT implement the Luhn check, so a card like
# 1234567890123456 incorrectly passes. This is the planted bug for the demo.
# ----------------------------------------------------------------------------
def validate_card_buggy(card_number: str) -> bool:
    """
    Performs basic syntax validation on the credit card number.
    Security Checks:
    1. Digit Check: Ensures the input contains only numerical characters.
    2. Length Check: Verifies that the card number is exactly 16 digits.
    Note: This function intentionally omits the Luhn algorithm check to 
    demonstrate a common security vulnerability.
    """
    # Security Check 1: Ensure only digits are present to prevent non-numeric injection
    is_digit = card_number.isdigit()
    # Security Check 2: Validate the standard 16-digit card length
    is_correct_length = len(card_number) == 16
    return is_digit and is_correct_length


def luhn_check(card_number: str) -> bool:
    """Correct Luhn algorithm check, used only by the AI Agent's suggested fix,
    NOT wired into /api/pay on purpose so the bug remains demonstrable."""
    digits = [int(d) for d in card_number]
    odd_digits = digits[-1::-2]
    even_digits = digits[-2::-2]
    checksum = sum(odd_digits)
    for d in even_digits:
        checksum += sum(divmod(d * 2, 10))
    return checksum % 10 == 0


@app.route("/api/pay", methods=["POST"])
def pay():
    data = request.get_json(force=True) or {}
    card_number = data.get("cardNumber", "")
    cvv = data.get("cvv", "")
    expiry = data.get("expiry", "")
    amount = data.get("amount", "")

    is_valid = validate_card_buggy(card_number)
    brand = TEST_CARDS.get(card_number, {}).get("brand", "Unknown")

    # NOTE: CVV is intentionally included in this response for demo purposes
    # to illustrate the "CVV exposure" vulnerability the AI Agent should flag.
    return jsonify({
        "cardNumber": card_number,
        "cvv": cvv,
        "expiry": expiry,
        "amount": amount,
        "brand": brand,
        "valid": is_valid,
        "message": "Payment accepted" if is_valid else "Payment rejected"
    })


# ----------------------------------------------------------------------------
# Step 2 (AI Agent): real Gemini API call analyzing the code above for flaws.
# This is what UiPath Maestro invokes per the orchestration flow.
# ----------------------------------------------------------------------------
ANALYSIS_PROMPT = """
You are a security analyst reviewing a Flask credit card payment endpoint.
Analyze the following code and return a JSON object with this exact shape:
{{
  "vulnerabilities": [
    {{"issue": "...", "severity": "LOW|MEDIUM|HIGH|CRITICAL", "fix": "..."}}
  ],
  "overall_severity": "LOW|MEDIUM|HIGH|CRITICAL",
  "pci_dss_compliant": true|false
}}
Only return valid JSON, no extra text.

CODE:
{code}
"""

CODE_TO_ANALYZE = """
def validate_card_buggy(card_number):
    return card_number.isdigit() and len(card_number) == 16

@app.route("/api/pay", methods=["POST"])
def pay():
    is_valid = validate_card_buggy(card_number)
    return jsonify({"cvv": cvv, "valid": is_valid})
"""


@app.route("/api/analyze", methods=["POST"])
def analyze():
    """
    Orchestrates an AI-driven security analysis of the payment logic.
    Security Checks (via Gemini API):
    1. Vulnerability Scanning: Checks for missing algorithm validations (e.g., Luhn).
    2. Data Exposure Analysis: Detects improper handling/logging of sensitive data (e.g., CVV).
    3. PCI DSS Compliance: Evaluates if the code adheres to industry security standards.
    Returns a structured risk report for downstream orchestration steps.
    """
    if not GEMINI_API_KEY:
        return jsonify({"error": "GEMINI_API_KEY not configured"}), 500

    try:
        # Initialize the AI model for security auditing
        model = genai.GenerativeModel(GEMINI_MODEL)
        
        # Security Check: Trigger the LLM to analyze the predefined code snippet for flaws
        prompt = ANALYSIS_PROMPT.format(code=CODE_TO_ANALYZE)
        response = model.generate_content(prompt)

        raw_text = response.text.strip()
        # Clean up AI response formatting to extract the security report
        if raw_text.startswith("```"):
            raw_text = raw_text.strip("`")
            raw_text = raw_text.replace("json", "", 1).strip()

        # Parse the AI-generated vulnerability assessment
        risk_report = json.loads(raw_text)
        return jsonify({"risk_report": risk_report})

    except json.JSONDecodeError:
        logger.error("Gemini returned non-JSON response: %s", response.text)
        return jsonify({"error": "Failed to parse Gemini response", "raw": response.text}), 502
    except Exception as exc:
        logger.exception("Gemini API call failed")
        return jsonify({"error": str(exc)}), 502


@app.route("/healthz")
def healthz():
    return jsonify({"status": "ok", "model": GEMINI_MODEL})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8080))
    app.run(host="0.0.0.0", port=port)
