<p align="center">
  <img src="static/logo.svg" alt="TERMIII Logo" width="84" />
</p>

<h1 align="center">TERMIII</h1>

<p align="center">
  <strong>Short, plain-English summaries for Terms &amp; Conditions and Privacy Policies.</strong><br/>
  Zero external dependencies · Hybrid rule + ML clause detector · Local-first &amp; hardened
</p>

![TERMIII Main Page](assets/screenshot.png)

---

## What TERMIII Does

Upload any Terms & Conditions or Privacy Policy document (`.pdf`, `.docx`, `.html`, `.txt`, `.md`, `.rtf`), paste any website URL (even an app's homepage URL — TERMIII automatically discovers Terms & Privacy links), or paste raw legal text to get an instant **4-paragraph short summary**:

1. **Will They Sell Your Data to Third Parties?** — Flags data selling, licensing, data brokers, and affiliate/merger sharing vs. explicit no-sell promises.
2. **Will They Show You Ads or Track You for Ads?** — Checks for targeted/behavioral ad tracking, tracking pixels, and opt-out controls.
3. **AI Training, Legal Traps & Your Rights** — Highlights AI model training on user content, binding arbitration / class-action waivers, unilateral changes, auto-renewals, and GDPR/CCPA deletion & E2E encryption protections.
4. **Overall Review Summary** — Gives a `0–100` fairness score, letter grade (`A`–`F`), reading time saved, category breakdown, and verbatim clause-by-clause evidence.

## Quick Start

Requires Python 3.10+ (pure Python standard library — no `pip install` needed).

```bash
python app.py
```

Then open **http://127.0.0.1:8080** in your browser.

## Project Structure

- `app.py` — HTTP server, REST API (`/api/analyze`, `/api/reviews`, `/api/health`), and security headers.
- `analyzer/` — Document parsers (`.pdf`, `.docx`, `.html`, `.rtf`, `.txt`), SSRF-hardened URL fetcher, deterministic legal rules (`engine.py`), and trained TF-IDF + Logistic Regression clause classifier (`ml_model.py`, `model_weights.json`).
- `static/` — Minimalist dark UI with a pure-black 3D space particle backdrop (`index.html`, `styles.css`, `app.js`, `space.js`, `logo.svg`).
- `assets/screenshot.png` — Main page preview.
