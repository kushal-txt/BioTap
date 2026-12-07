import sqlite3
import json
import os
import threading
from datetime import datetime, timezone
from cryptography.exceptions import InvalidTag
from crypto import (
    encrypt_vault_payload,
    decrypt_vault_payload,
    compute_log_hash,
    hash_password,
    verify_password,
)

DB_PATH = os.path.join(os.path.dirname(__file__), "biotap.db")
_AUDIT_LOCK = threading.Lock()

def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn

def init_db():
    with get_db() as conn:
        cursor = conn.cursor()
        
        # 1. Patients Table
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS patients (
            id TEXT PRIMARY KEY,
            tag_id TEXT UNIQUE NOT NULL,
            display_name TEXT NOT NULL,
            date_of_birth TEXT NOT NULL,
            age INTEGER,
            is_active INTEGER DEFAULT 1,
            created_at TEXT NOT NULL,
            updated_at TEXT,
            updated_by TEXT
        )
        """)

        # Safe column migration for existing databases
        cursor.execute("PRAGMA table_info(patients)")
        existing_cols = {row["name"] for row in cursor.fetchall()}
        if "age" not in existing_cols:
            cursor.execute("ALTER TABLE patients ADD COLUMN age INTEGER")
        if "updated_at" not in existing_cols:
            cursor.execute("ALTER TABLE patients ADD COLUMN updated_at TEXT")
        if "updated_by" not in existing_cols:
            cursor.execute("ALTER TABLE patients ADD COLUMN updated_by TEXT")
        
        # 2. Tier 1: Public Triage Table (Instant Offline & Emergency Access)
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS triage_records (
            patient_id TEXT PRIMARY KEY,
            blood_group TEXT NOT NULL,
            allergies TEXT NOT NULL,
            conditions TEXT NOT NULL,
            emergency_contact_name TEXT NOT NULL,
            emergency_contact_phone TEXT NOT NULL,
            emergency_contact_relation TEXT NOT NULL,
            organ_donor INTEGER DEFAULT 1,
            FOREIGN KEY (patient_id) REFERENCES patients(id)
        )
        """)
        
        # 3. Tier 2: Protected Vault (AES-256-GCM Encrypted)
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS secure_vault (
            patient_id TEXT PRIMARY KEY,
            nonce_b64 TEXT NOT NULL,
            ciphertext_b64 TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (patient_id) REFERENCES patients(id)
        )
        """)
        
        # 4. Access Logs Table (Tamper-Resistant Hash-Chained Audit Trail)
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS access_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patient_id TEXT NOT NULL,
            tag_id TEXT NOT NULL,
            access_type TEXT NOT NULL,
            responder_badge TEXT,
            responder_agency TEXT,
            reason TEXT,
            latitude REAL,
            longitude REAL,
            ip_address TEXT,
            user_agent TEXT,
            timestamp TEXT NOT NULL,
            prev_hash TEXT,
            entry_hash TEXT
        )
        """)

        cursor.execute("PRAGMA table_info(access_logs)")
        log_cols = {row["name"] for row in cursor.fetchall()}
        if "prev_hash" not in log_cols:
            cursor.execute("ALTER TABLE access_logs ADD COLUMN prev_hash TEXT")
        if "entry_hash" not in log_cols:
            cursor.execute("ALTER TABLE access_logs ADD COLUMN entry_hash TEXT")
        
        # 5. Simulated Emergency Contact SMS Notifications Table
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patient_id TEXT NOT NULL,
            recipient_phone TEXT NOT NULL,
            message TEXT NOT NULL,
            timestamp TEXT NOT NULL
        )
        """)
        
        # 6. Authorized Doctors / Writers Table
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL,
            full_name TEXT,
            is_active INTEGER DEFAULT 1,
            created_at TEXT NOT NULL
        )
        """)
        
        conn.commit()
        
    seed_demo_patient()
    seed_default_users()

def seed_default_users():
    now = datetime.now(timezone.utc).isoformat()
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT username FROM users WHERE username = 'doctor1'")
        if not cursor.fetchone():
            cursor.execute("""
            INSERT INTO users (username, password_hash, role, full_name, is_active, created_at)
            VALUES (?, ?, ?, ?, 1, ?)
            """, ("doctor1", hash_password("doctor1"), "doctor", "Dr. Doctor One", now))
            conn.commit()

def seed_demo_patient():
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT id, age, created_at, updated_at, updated_by FROM patients WHERE tag_id = 'BT-8942-X'")
        existing = cursor.fetchone()
        if existing:
            if existing["age"] is None or existing["updated_at"] is None or existing["updated_by"] is None:
                cursor.execute(
                    "UPDATE patients SET age = COALESCE(age, 38), updated_at = COALESCE(updated_at, created_at), updated_by = COALESCE(updated_by, 'SYSTEM') WHERE id = ?",
                    (existing["id"],),
                )
                conn.commit()
            return  # Already seeded
        
        patient_id = "patient-alex-8942"
        now = datetime.now(timezone.utc).isoformat()
        
        # Insert Patient
        cursor.execute("""
        INSERT INTO patients (id, tag_id, display_name, date_of_birth, age, is_active, created_at, updated_at, updated_by)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (patient_id, "BT-8942-X", "Alexander Vance", "1988-04-12", 38, 1, now, now, "SYSTEM"))
        
        # Insert Tier 1 Triage
        allergies = json.dumps(["Penicillin (Fatal Anaphylaxis)", "Latex"])
        conditions = json.dumps(["Type 1 Diabetes (Insulin Dependent)", "Pacemaker (St. Jude Medical)"])
        cursor.execute("""
        INSERT INTO triage_records (
            patient_id, blood_group, allergies, conditions,
            emergency_contact_name, emergency_contact_phone, emergency_contact_relation, organ_donor
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            patient_id, "O-Negative", allergies, conditions,
            "Sarah Vance", "+1 (555) 019-2834", "Spouse", 1
        ))
        
        # Encrypt & Insert Tier 2 Sensitive Vault
        sensitive_data = {
            "patient_full_name": "Alexander James Vance",
            "date_of_birth": "1988-04-12",
            "address": "742 Evergreen Terrace, Apt 4B, New York, NY 10012",
            "insurance_provider": "BlueCross BlueShield",
            "policy_number": "BXC-8839210-A",
            "primary_physician": {
                "name": "Dr. Eleanor Miller, MD",
                "clinic": "Metro Trauma & Cardiac Center",
                "phone": "+1 (555) 014-9921"
            },
            "prescriptions": [
                {"name": "Humalog (Insulin Lispro)", "dosage": "10 units subcutaneously before meals", "prescriber": "Dr. Miller"},
                {"name": "Metoprolol Succinate", "dosage": "50mg once daily oral", "prescriber": "Dr. Chen"},
                {"name": "Glucagon Emergency Kit", "dosage": "1mg IM as directed for hypoglycemia", "prescriber": "Dr. Miller"}
            ],
            "surgeries": [
                {"procedure": "Coronary Artery Bypass Graft (CABG)", "year": "2022", "notes": "Dual-vessel bypass at Metro General"},
                {"procedure": "Appendectomy", "year": "2014", "notes": "Uncomplicated laparoscopy"}
            ],
            "full_diagnoses": [
                "Type 1 Diabetes Mellitus with Peripheral Neuropathy",
                "Coronary Artery Disease (Post-CABG)",
                "Mild Exercise-Induced Asthma"
            ]
        }
        
        nonce_b64, ciphertext_b64 = encrypt_vault_payload(sensitive_data)
        cursor.execute("""
        INSERT INTO secure_vault (patient_id, nonce_b64, ciphertext_b64, updated_at)
        VALUES (?, ?, ?, ?)
        """, (patient_id, nonce_b64, ciphertext_b64, now))
        
        # Seed an initial hash-chained log entry
        init_hash = compute_log_hash(
            "GENESIS", patient_id, "BT-8942-X", "TAG_PROVISIONED",
            "SYSTEM", "Initial NFC Tag Provisioning", "127.0.0.1", now
        )
        cursor.execute("""
        INSERT INTO access_logs (
            patient_id, tag_id, access_type, responder_badge, responder_agency,
            reason, latitude, longitude, ip_address, user_agent, timestamp, prev_hash, entry_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            patient_id, "BT-8942-X", "TAG_PROVISIONED", "SYSTEM", "BioTap Admin",
            "Initial NFC Tag Provisioning", 40.7128, -74.0060, "127.0.0.1", "BioTap Provisioner 1.0",
            now, "GENESIS", init_hash
        ))
        
        conn.commit()

def get_patient_by_tag(tag_id: str):
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("""
        SELECT p.*, t.blood_group, t.allergies, t.conditions,
               t.emergency_contact_name, t.emergency_contact_phone,
               t.emergency_contact_relation, t.organ_donor,
               s.updated_at AS vault_updated_at
        FROM patients p
        JOIN triage_records t ON p.id = t.patient_id
        LEFT JOIN secure_vault s ON p.id = s.patient_id
        WHERE p.tag_id = ?
        """, (tag_id,))
        row = cursor.fetchone()
        if not row:
            return None
        
        data = dict(row)
        data["allergies"] = json.loads(data["allergies"])
        data["conditions"] = json.loads(data["conditions"])
        raw_ts = data.get("updated_at") or data.get("vault_updated_at") or data.get("created_at") or ""
        data["updated_at_iso"] = raw_ts
        data["updated_by"] = data.get("updated_by") or "SYSTEM"
        try:
            dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
            data["last_updated_at"] = dt.strftime("%Y-%m-%d %H:%M UTC")
        except Exception:
            data["last_updated_at"] = raw_ts[:16].replace("T", " ") if raw_ts else "—"
        return data

def log_access_event(patient_id: str, tag_id: str, access_type: str, badge: str = None,
                     agency: str = None, reason: str = None, lat: float = None,
                     lon: float = None, ip: str = None, ua: str = None):
    now = datetime.now(timezone.utc).isoformat()
    with _AUDIT_LOCK:
        with get_db() as conn:
            conn.isolation_level = None
            cursor = conn.cursor()
            cursor.execute("BEGIN IMMEDIATE")
            try:
                cursor.execute("SELECT entry_hash FROM access_logs ORDER BY id DESC LIMIT 1")
                last_row = cursor.fetchone()
                prev_hash = (last_row["entry_hash"] if last_row and last_row["entry_hash"] else "GENESIS")
                entry_hash = compute_log_hash(prev_hash, patient_id, tag_id, access_type, badge, reason, ip, now)
                cursor.execute("""
                INSERT INTO access_logs (
                    patient_id, tag_id, access_type, responder_badge, responder_agency,
                    reason, latitude, longitude, ip_address, user_agent, timestamp, prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (patient_id, tag_id, access_type, badge, agency, reason, lat, lon, ip, ua, now, prev_hash, entry_hash))
                cursor.execute("COMMIT")
            except Exception:
                cursor.execute("ROLLBACK")
                raise

def verify_audit_chain() -> dict:
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM access_logs ORDER BY id ASC")
        rows = [dict(r) for r in cursor.fetchall()]

    expected_prev = "GENESIS"
    checked = 0
    for row in rows:
        if not row.get("entry_hash"):
            continue
        if checked > 0 and row.get("prev_hash") != expected_prev:
            return {"valid": False, "checked": checked, "total": len(rows)}
        recomputed = compute_log_hash(
            row.get("prev_hash") or "GENESIS",
            row.get("patient_id"),
            row.get("tag_id"),
            row.get("access_type"),
            row.get("responder_badge"),
            row.get("reason"),
            row.get("ip_address"),
            row.get("timestamp"),
        )
        if recomputed != row.get("entry_hash"):
            return {"valid": False, "checked": checked, "total": len(rows)}
        expected_prev = row["entry_hash"]
        checked += 1

    return {"valid": True, "checked": checked, "total": len(rows)}

def get_all_patients():
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("""
        SELECT p.*, t.blood_group, t.allergies, t.conditions,
               t.emergency_contact_name, t.emergency_contact_phone, t.emergency_contact_relation,
               (SELECT COUNT(*) FROM access_logs a WHERE a.tag_id = p.tag_id AND a.access_type = 'TRIAGE_SCAN') AS scan_count,
               (SELECT COUNT(*) FROM access_logs a WHERE a.tag_id = p.tag_id AND a.access_type = 'BREAK_GLASS') AS unlock_count
        FROM patients p
        JOIN triage_records t ON p.id = t.patient_id
        ORDER BY COALESCE(p.updated_at, p.created_at) DESC
        """)
        rows = []
        for r in cursor.fetchall():
            d = dict(r)
            d["allergies"] = json.loads(d["allergies"])
            d["conditions"] = json.loads(d["conditions"])
            raw_ts = d.get("updated_at") or d.get("created_at") or ""
            d["updated_at_iso"] = raw_ts
            d["updated_by"] = d.get("updated_by") or "SYSTEM"
            d["last_updated_at"] = raw_ts[:16].replace("T", " ") + " UTC" if raw_ts else "—"
            rows.append(d)
        return rows

def get_all_logs(limit: int = 200):
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM access_logs ORDER BY id DESC LIMIT ?", (limit,))
        return [dict(r) for r in cursor.fetchall()]

def get_admin_stats() -> dict:
    with get_db() as conn:
        cursor = conn.cursor()
        total_tags = cursor.execute("SELECT COUNT(*) FROM patients").fetchone()[0]
        active_tags = cursor.execute("SELECT COUNT(*) FROM patients WHERE is_active = 1").fetchone()[0]
        total_scans = cursor.execute("SELECT COUNT(*) FROM access_logs WHERE access_type = 'TRIAGE_SCAN'").fetchone()[0]
        total_unlocks = cursor.execute("SELECT COUNT(*) FROM access_logs WHERE access_type = 'BREAK_GLASS'").fetchone()[0]
        blocked_scans = cursor.execute("SELECT COUNT(*) FROM access_logs WHERE access_type IN ('BLOCKED_SCAN', 'BLOCKED_UNLOCK', 'UNKNOWN_TAG_SCAN')").fetchone()[0]
        return {
            "total_tags": total_tags,
            "active_tags": active_tags,
            "locked_tags": total_tags - active_tags,
            "total_scans": total_scans,
            "total_unlocks": total_unlocks,
            "blocked_scans": blocked_scans,
        }

def toggle_tag_active(tag_id: str) -> bool | None:
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT id, is_active FROM patients WHERE tag_id = ?", (tag_id,))
        row = cursor.fetchone()
        if not row:
            return None
        new_state = 0 if row["is_active"] else 1
        cursor.execute("UPDATE patients SET is_active = ? WHERE id = ?", (new_state, row["id"]))
        conn.commit()
        return bool(new_state)

def create_emergency_alert(patient_id: str, recipient_phone: str, message: str):
    now = datetime.now(timezone.utc).isoformat()
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("""
        INSERT INTO notifications (patient_id, recipient_phone, message, timestamp)
        VALUES (?, ?, ?, ?)
        """, (patient_id, recipient_phone, message, now))
        conn.commit()

def get_patient_logs(patient_id: str):
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("""
        SELECT * FROM access_logs WHERE patient_id = ? ORDER BY id DESC LIMIT 50
        """, (patient_id,))
        return [dict(r) for r in cursor.fetchall()]

def get_recent_notifications(patient_id: str):
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("""
        SELECT * FROM notifications WHERE patient_id = ? ORDER BY id DESC LIMIT 10
        """, (patient_id,))
        return [dict(r) for r in cursor.fetchall()]

def get_vault_data(patient_id: str):
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT nonce_b64, ciphertext_b64 FROM secure_vault WHERE patient_id = ?", (patient_id,))
        row = cursor.fetchone()
        if not row:
            return None
        try:
            return decrypt_vault_payload(row["nonce_b64"], row["ciphertext_b64"])
        except (InvalidTag, ValueError, json.JSONDecodeError):
            return None

def toggle_patient_active(patient_id: str, is_active: bool):
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE patients SET is_active = ? WHERE id = ?", (1 if is_active else 0, patient_id))
        conn.commit()


def save_or_update_patient(data: dict, updated_by: str = "SYSTEM") -> str:
    """
    Saves a complete patient profile:
    - Tier 1 stored in triage_records (unencrypted for instant emergency access)
    - Tier 2 encrypted with AES-256-GCM and stored in secure_vault
    Returns the tag_id.
    """
    tag_id = data.get("tag_id", "").strip().upper()
    if not tag_id:
        raise ValueError("Tag ID is required")
        
    patient_id = f"patient-{tag_id.lower().replace(' ', '-')}"
    now = datetime.now(timezone.utc).isoformat()
    
    with get_db() as conn:
        cursor = conn.cursor()
        
        age_raw = data.get("age")
        try:
            age_val = int(age_raw) if age_raw not in (None, "") else None
        except (TypeError, ValueError):
            age_val = None

        # 1. Upsert Patient
        cursor.execute("""
        INSERT INTO patients (id, tag_id, display_name, date_of_birth, age, is_active, created_at, updated_at, updated_by)
        VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?)
        ON CONFLICT(tag_id) DO UPDATE SET
            display_name = excluded.display_name,
            date_of_birth = excluded.date_of_birth,
            age = excluded.age,
            updated_at = excluded.updated_at,
            updated_by = excluded.updated_by
        """, (
            patient_id,
            tag_id,
            data.get("display_name", "Anonymous"),
            data.get("date_of_birth", "1990-01-01"),
            age_val,
            now,
            now,
            updated_by
        ))
        
        # Fetch actual patient_id if it existed
        cursor.execute("SELECT id FROM patients WHERE tag_id = ?", (tag_id,))
        actual_id = cursor.fetchone()["id"]
        
        # 2. Upsert Tier 1 (Triage)
        allergies_json = json.dumps(data.get("allergies", []))
        conditions_json = json.dumps(data.get("conditions", []))
        
        cursor.execute("""
        INSERT INTO triage_records (
            patient_id, blood_group, allergies, conditions,
            emergency_contact_name, emergency_contact_phone, emergency_contact_relation, organ_donor
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(patient_id) DO UPDATE SET
            blood_group = excluded.blood_group,
            allergies = excluded.allergies,
            conditions = excluded.conditions,
            emergency_contact_name = excluded.emergency_contact_name,
            emergency_contact_phone = excluded.emergency_contact_phone,
            emergency_contact_relation = excluded.emergency_contact_relation,
            organ_donor = excluded.organ_donor
        """, (
            actual_id,
            data.get("blood_group", "Unknown"),
            allergies_json,
            conditions_json,
            data.get("emergency_contact_name", ""),
            data.get("emergency_contact_phone", ""),
            data.get("emergency_contact_relation", "Contact"),
            1 if data.get("organ_donor") else 0
        ))
        
        # 3. Encrypt & Upsert Tier 2 (Vault)
        vault_payload = data.get("vault", {})
        nonce_b64, ciphertext_b64 = encrypt_vault_payload(vault_payload)
        
        cursor.execute("""
        INSERT INTO secure_vault (patient_id, nonce_b64, ciphertext_b64, updated_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(patient_id) DO UPDATE SET
            nonce_b64 = excluded.nonce_b64,
            ciphertext_b64 = excluded.ciphertext_b64,
            updated_at = excluded.updated_at
        """, (actual_id, nonce_b64, ciphertext_b64, now))
        
        conn.commit()
        return tag_id


def verify_doctor_user(username: str, password: str) -> dict | None:
    clean_user = (username or "").strip()
    if not clean_user or not password:
        return None
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE username = ?", (clean_user,))
        row = cursor.fetchone()
        if not row or not row["is_active"]:
            return None
        if verify_password(password, row["password_hash"]):
            return {"username": row["username"], "role": row["role"], "full_name": row["full_name"] or row["username"]}
        return None

def create_doctor_user(username: str, password: str, full_name: str = "") -> None:
    clean_user = (username or "").strip()
    if not clean_user or not password:
        raise ValueError("Username and password are required")
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters")
    now = datetime.now(timezone.utc).isoformat()
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("""
        INSERT INTO users (username, password_hash, role, full_name, is_active, created_at)
        VALUES (?, ?, 'doctor', ?, 1, ?)
        ON CONFLICT(username) DO UPDATE SET
            password_hash = excluded.password_hash,
            full_name = excluded.full_name,
            is_active = 1
        """, (clean_user, hash_password(password), (full_name or clean_user).strip(), now))
        conn.commit()

def get_all_doctors() -> list[dict]:
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("""
        SELECT u.username, u.role, u.full_name, u.is_active, u.created_at,
               (SELECT COUNT(*) FROM access_logs a WHERE a.responder_badge = u.username AND a.access_type = 'PROFILE_SAVED') AS write_count
        FROM users u
        ORDER BY u.created_at DESC
        """)
        return [dict(r) for r in cursor.fetchall()]

def toggle_doctor_active(username: str) -> bool | None:
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT is_active FROM users WHERE username = ?", (username,))
        row = cursor.fetchone()
        if not row:
            return None
        new_state = 0 if row["is_active"] else 1
        cursor.execute("UPDATE users SET is_active = ? WHERE username = ?", (new_state, username))
        conn.commit()
        return bool(new_state)
