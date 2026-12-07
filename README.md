# BioTap

Privacy-first NFC emergency medical identification system.

**Live Deployment:** https://biotap-ostw.onrender.com

---

## Architecture & Two-Tier Privacy Model

- **Tier 1 — Vital Triage (Immediate Read)**: Name, Age, Blood Group, Critical Allergies, Medical Conditions, Emergency Contact (1-tap `tel:` call), and Last Updated timestamp (with doctor attribution).
- **Tier 2 — Protected Vault (AES-256-GCM Encrypted)**: Home Address, Full Prescriptions & Dosages, Medical/Surgical History, and Primary Physician. Omitted from initial HTML and decrypted only after an audited Break-Glass unlock (`Badge ID` + `Reason`).

---

## Pages & Access

1. **Read / Scan (`/read` or `/t/<tag_id>`)**

   - `/read` opens a minimal NFC scan interface supporting **Web NFC (`NDEFReader.scan()`)** on Android Chrome and manual Tag ID lookup.
   - Scanning a physical tag (e.g., `/t/BT-8942-X`) loads Tier 1 immediately and keeps Tier 2 encrypted behind **Unlock Medical History**.

2. **Authorized Doctor Write (`/write`)**

   - Protected by **PBKDF2-HMAC-SHA256** authentication and **HMAC-SHA256 signed `HttpOnly` sessions**.
   - Doctor accounts are created, disabled, and managed by an admin from the dashboard.
   - Supports editing existing tags (`/write?tag=<tag_id>`), tracking `Last Updated` + `updated_by`, and writing directly to an NFC coin via **Web NFC** or **NFC Tools**.

3. **Admin & Accountability Portal (`/admin`)**

   - Protected admin dashboard. Credentials are configured through environment variables (see Configuration).
   - Displays live metrics, Registered Tags with a **Lost-Tag Killswitch** (`Lock` / `Unlock`), Authorized Doctors management, **SHA-256 hash-chained audit log** (`VERIFIED` / `BROKEN`) with real client IP (`X-Forwarded-For`) and User-Agent, and JSON export (`/admin/export.json`).

---

## Tech Stack

- **NFC Hardware**: NXP MIFARE Ultralight EV1 (`ISO 14443-3A`, 128-byte NDEF URI) + Web NFC API (`NDEFReader`)
- **Backend**: Python, FastAPI, Uvicorn, Pydantic, Jinja2
- **Database**: SQLite (`PRAGMA journal_mode=WAL`)
- **Cryptography**: AES-256-GCM (96-bit random nonce), PBKDF2-HMAC-SHA256, HMAC-SHA256 sessions, SHA-256 audit hash chain
- **Frontend**: HTML5, CSS3, Vanilla JS
- **Hosting**: Render (`render.yaml`)

---

## Configuration

Secrets are never stored in the repository. Set these environment variables locally or in the Render dashboard:

| Variable | Purpose |
| --- | --- |
| `ADMIN_USER` | Admin portal username |
| `ADMIN_PASS` | Admin portal password (use a long, unique value) |

---

 