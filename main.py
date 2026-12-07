import hmac
import os
import re
import threading
import time
from collections import defaultdict, deque
from typing import Optional
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field, field_validator
import crypto
import database

app = FastAPI(title="BioTap", version="1.2.0")

TEMPLATES_DIR = os.path.join(os.path.dirname(__file__), "templates")
templates = Jinja2Templates(directory=TEMPLATES_DIR)

ADMIN_USER = os.getenv("BIOTAP_ADMIN_USER", "admin")
ADMIN_PASS = os.getenv("BIOTAP_ADMIN_PASS", "7892809022")
ADMIN_COOKIE = "biotap_admin"
WRITER_COOKIE = "biotap_writer"

_RATE_LOCK = threading.Lock()
_RATE_BUCKETS: dict[str, deque[float]] = defaultdict(deque)
_IP_SAFE_RE = re.compile(r"^[0-9a-fA-F:.]+$")


def _check_rate_limit(bucket: str, key: str, max_attempts: int = 10, window_seconds: int = 300) -> None:
    now = time.monotonic()
    full_key = f"{bucket}:{key}"
    with _RATE_LOCK:
        q = _RATE_BUCKETS[full_key]
        cutoff = now - window_seconds
        while q and q[0] < cutoff:
            q.popleft()
        if len(q) >= max_attempts:
            raise HTTPException(status_code=429, detail="Too many attempts. Please wait and try again.")
        q.append(now)


def _is_https(request: Request) -> bool:
    proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    return proto == "https" or request.url.scheme == "https"


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(self), interest-cohort=()"
    if request.url.path.startswith(("/admin", "/write", "/api/")):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.on_event("startup")
def on_startup():
    database.init_db()


class BreakGlassRequest(BaseModel):
    badge_id: str = Field(..., min_length=1, max_length=100)
    agency: Optional[str] = Field(default="First Responder", max_length=120)
    reason: str = Field(..., min_length=1, max_length=300)
    latitude: Optional[float] = None
    longitude: Optional[float] = None

    @field_validator("badge_id", "reason")
    @classmethod
    def must_not_be_blank(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("Field cannot be blank")
        return cleaned


def get_client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for")
    if xff:
        candidate = xff.split(",")[0].strip()[:45]
        if candidate and _IP_SAFE_RE.match(candidate):
            return candidate
    return request.client.host if request.client else "unknown"

def get_admin_user(request: Request) -> Optional[str]:
    sess = crypto.verify_session(request.cookies.get(ADMIN_COOKIE))
    if sess and sess.get("role") == "admin":
        return sess["username"]
    return None

def get_writer_session(request: Request) -> Optional[dict]:
    writer_sess = crypto.verify_session(request.cookies.get(WRITER_COOKIE))
    if writer_sess and writer_sess.get("role") in ("doctor", "admin"):
        if writer_sess["role"] == "doctor":
            # Confirm doctor account is still active
            with database.get_db() as conn:
                row = conn.execute("SELECT is_active FROM users WHERE username = ?", (writer_sess["username"],)).fetchone()
                if not row or not row["is_active"]:
                    return None
        return writer_sess
    admin_sess = crypto.verify_session(request.cookies.get(ADMIN_COOKIE))
    if admin_sess and admin_sess.get("role") == "admin":
        return admin_sess
    return None

def render_read_tag(request: Request, tag_id: str):
    ip = get_client_ip(request)
    ua = request.headers.get("user-agent", "unknown")
    clean_tag = tag_id.strip().upper()
    patient = database.get_patient_by_tag(clean_tag)
    if not patient:
        database.log_access_event(
            patient_id="UNKNOWN",
            tag_id=clean_tag,
            access_type="UNKNOWN_TAG_SCAN",
            badge="Scanner",
            agency="Web Scan",
            reason="Attempted scan of unregistered tag",
            ip=ip,
            ua=ua,
        )
        raise HTTPException(status_code=404, detail="Tag not registered.")

    event_type = "TRIAGE_SCAN" if patient["is_active"] else "BLOCKED_SCAN"
    event_reason = "Tier 1 triage viewed" if patient["is_active"] else "Scan blocked (tag locked)"
    database.log_access_event(
        patient_id=patient["id"],
        tag_id=patient["tag_id"],
        access_type=event_type,
        badge="Responder / Bystander",
        agency="NFC / Web Scan",
        reason=event_reason,
        ip=ip,
        ua=ua,
    )
    return templates.TemplateResponse(request=request, name="read.html", context={"patient": patient})

# --- Write (Protected: Authorized Doctors / Admin Only) & Read ---

@app.get("/")
async def root():
    return RedirectResponse(url="/write")

@app.get("/write", response_class=HTMLResponse)
async def write_view(request: Request, tag: Optional[str] = None):
    """Write medical data onto a tag (requires doctor or admin login)"""
    writer = get_writer_session(request)
    if not writer:
        return templates.TemplateResponse(request=request, name="write_login.html", context={})
    existing = None
    existing_vault = None
    if tag:
        existing = database.get_patient_by_tag(tag.strip().upper())
        if existing:
            existing_vault = database.get_vault_data(existing["id"])
    return templates.TemplateResponse(
        request=request,
        name="write.html",
        context={"writer": writer, "existing": existing, "existing_vault": existing_vault},
    )

@app.post("/write/login")
async def write_login(request: Request):
    ip = get_client_ip(request)
    _check_rate_limit("write_login", ip, max_attempts=10, window_seconds=300)
    body = await request.json()
    username = str(body.get("username", "")).strip()
    password = str(body.get("password", ""))
    ua = request.headers.get("user-agent", "unknown")

    role = None
    doc = database.verify_doctor_user(username, password)
    if doc:
        role = doc["role"]
    else:
        user_ok = hmac.compare_digest(username.encode("utf-8"), ADMIN_USER.encode("utf-8"))
        pass_ok = hmac.compare_digest(password.encode("utf-8"), ADMIN_PASS.encode("utf-8"))
        if user_ok and pass_ok:
            role = "admin"

    if not role:
        database.log_access_event(
            patient_id="SYSTEM",
            tag_id="WRITE",
            access_type="DOCTOR_LOGIN_FAILED",
            badge=username or "unknown",
            agency="Doctor Write Portal",
            reason="Invalid or disabled writer credentials",
            ip=ip,
            ua=ua,
        )
        raise HTTPException(status_code=401, detail="Invalid credentials or account disabled")

    database.log_access_event(
        patient_id="SYSTEM",
        tag_id="WRITE",
        access_type="DOCTOR_LOGIN",
        badge=username,
        agency="Doctor Write Portal",
        reason=f"Authorized {role} signed in",
        ip=ip,
        ua=ua,
    )

    token = crypto.sign_session(username, role)
    resp = JSONResponse({"status": "ok", "role": role})
    resp.set_cookie(
        key=WRITER_COOKIE,
        value=token,
        httponly=True,
        secure=_is_https(request),
        samesite="lax",
        path="/",
        max_age=86400,
    )
    return resp

@app.get("/write/logout")
async def write_logout():
    resp = RedirectResponse(url="/write", status_code=303)
    resp.delete_cookie(WRITER_COOKIE)
    return resp

@app.get("/read", response_class=HTMLResponse)
async def read_view_default(request: Request, tag: Optional[str] = None):
    """Empty NFC scan interface if no tag is provided; otherwise read that tag"""
    if not tag or not tag.strip():
        return templates.TemplateResponse(request=request, name="read_scan.html", context={})
    return render_read_tag(request, tag)

@app.get("/t/{tag_id}", response_class=HTMLResponse)
async def read_view_tag(request: Request, tag_id: str):
    """Direct NFC scan endpoint"""
    return render_read_tag(request, tag_id)

# --- APIs ---

@app.post("/api/patient/save")
async def save_patient_api(request: Request):
    """Saves profile: Tier 1 cleartext, Tier 2 AES-256-GCM (Authorized doctors/admin only)"""
    ip = get_client_ip(request)
    ua = request.headers.get("user-agent", "unknown")
    writer = get_writer_session(request)
    if not writer:
        database.log_access_event(
            patient_id="SYSTEM",
            tag_id="WRITE",
            access_type="UNAUTHORIZED_WRITE_ATTEMPT",
            badge="Unauthenticated",
            agency="Web Write API",
            reason="Blocked unauthenticated write attempt",
            ip=ip,
            ua=ua,
        )
        raise HTTPException(status_code=401, detail="Authorized doctor login required to write records.")

    payload = await request.json()
    try:
        tag_id = database.save_or_update_patient(payload, updated_by=writer["username"])
        patient = database.get_patient_by_tag(tag_id)
        database.log_access_event(
            patient_id=patient["id"] if patient else tag_id,
            tag_id=tag_id,
            access_type="PROFILE_SAVED",
            badge=writer["username"],
            agency=f"Authorized {writer['role'].title()} Portal",
            reason=f"Profile created or updated by {writer['username']}",
            ip=ip,
            ua=ua,
        )
        return {
            "status": "success",
            "tag_id": tag_id,
            "last_updated_at": patient["last_updated_at"] if patient else "",
            "updated_at_iso": patient["updated_at_iso"] if patient else "",
            "updated_by": patient["updated_by"] if patient else writer["username"],
        }
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.post("/api/t/{tag_id}/break-glass")
async def unlock_vault_api(tag_id: str, payload: BreakGlassRequest, request: Request):
    """Decrypts protected medical vault and logs access"""
    ip = get_client_ip(request)
    _check_rate_limit("break_glass", ip, max_attempts=15, window_seconds=300)
    ua = request.headers.get("user-agent", "unknown")
    clean_tag = tag_id.strip().upper()
    patient = database.get_patient_by_tag(clean_tag)
    if not patient:
        raise HTTPException(status_code=404, detail="Tag not registered.")

    if not patient["is_active"]:
        database.log_access_event(
            patient_id=patient["id"],
            tag_id=patient["tag_id"],
            access_type="BLOCKED_UNLOCK",
            badge=payload.badge_id,
            agency=payload.agency,
            reason=payload.reason,
            lat=payload.latitude,
            lon=payload.longitude,
            ip=ip,
            ua=ua,
        )
        raise HTTPException(status_code=403, detail="Tag has been locked by the administrator.")

    vault_data = database.get_vault_data(patient["id"])
    if not vault_data:
        raise HTTPException(status_code=500, detail="Decryption failed.")

    database.log_access_event(
        patient_id=patient["id"],
        tag_id=patient["tag_id"],
        access_type="BREAK_GLASS",
        badge=payload.badge_id,
        agency=payload.agency,
        reason=payload.reason,
        lat=payload.latitude,
        lon=payload.longitude,
        ip=ip,
        ua=ua,
    )

    return {"status": "success", "vault": vault_data}

# --- Admin Accountability Portal ---

@app.get("/admin", response_class=HTMLResponse)
async def admin_view(request: Request):
    if not get_admin_user(request):
        return templates.TemplateResponse(request=request, name="admin_login.html", context={})

    return templates.TemplateResponse(
        request=request,
        name="admin.html",
        context={
            "stats": database.get_admin_stats(),
            "chain": database.verify_audit_chain(),
            "patients": database.get_all_patients(),
            "doctors": database.get_all_doctors(),
            "logs": database.get_all_logs(200),
        },
    )

@app.post("/admin/login")
async def admin_login(request: Request):
    ip = get_client_ip(request)
    _check_rate_limit("admin_login", ip, max_attempts=10, window_seconds=300)
    body = await request.json()
    username = str(body.get("username", ""))
    password = str(body.get("password", ""))
    ua = request.headers.get("user-agent", "unknown")

    user_ok = hmac.compare_digest(username.encode("utf-8"), ADMIN_USER.encode("utf-8"))
    pass_ok = hmac.compare_digest(password.encode("utf-8"), ADMIN_PASS.encode("utf-8"))

    if not (user_ok and pass_ok):
        database.log_access_event(
            patient_id="SYSTEM",
            tag_id="ADMIN",
            access_type="ADMIN_LOGIN_FAILED",
            badge=username or "unknown",
            agency="Admin Portal",
            reason="Invalid admin credentials",
            ip=ip,
            ua=ua,
        )
        raise HTTPException(status_code=401, detail="Invalid username or password")

    database.log_access_event(
        patient_id="SYSTEM",
        tag_id="ADMIN",
        access_type="ADMIN_LOGIN",
        badge=username,
        agency="Admin Portal",
        reason="Admin signed in",
        ip=ip,
        ua=ua,
    )

    token = crypto.sign_session(username, "admin")
    resp = JSONResponse({"status": "ok"})
    resp.set_cookie(
        key=ADMIN_COOKIE,
        value=token,
        httponly=True,
        secure=_is_https(request),
        samesite="lax",
        path="/",
        max_age=86400,
    )
    return resp

@app.get("/admin/logout")
async def admin_logout():
    resp = RedirectResponse(url="/admin", status_code=303)
    resp.delete_cookie(ADMIN_COOKIE)
    return resp

@app.post("/admin/tag/{tag_id}/toggle")
async def admin_toggle_tag(tag_id: str, request: Request):
    admin_user = get_admin_user(request)
    if not admin_user:
        raise HTTPException(status_code=401, detail="Unauthorized")

    clean_tag = tag_id.strip().upper()
    new_state = database.toggle_tag_active(clean_tag)
    if new_state is None:
        raise HTTPException(status_code=404, detail="Tag not found")

    patient = database.get_patient_by_tag(clean_tag)
    database.log_access_event(
        patient_id=patient["id"] if patient else clean_tag,
        tag_id=clean_tag,
        access_type="TAG_UNLOCKED" if new_state else "TAG_LOCKED",
        badge=admin_user,
        agency="Admin Portal",
        reason="Admin toggled tag status",
        ip=get_client_ip(request),
        ua=request.headers.get("user-agent", "unknown"),
    )
    return {"status": "ok", "is_active": new_state}

@app.post("/admin/doctor/create")
async def admin_create_doctor(request: Request):
    admin_user = get_admin_user(request)
    if not admin_user:
        raise HTTPException(status_code=401, detail="Unauthorized")

    body = await request.json()
    username = str(body.get("username", "")).strip()
    password = str(body.get("password", ""))
    full_name = str(body.get("full_name", "")).strip()
    try:
        database.create_doctor_user(username, password, full_name)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

    database.log_access_event(
        patient_id="SYSTEM",
        tag_id="DOCTOR",
        access_type="DOCTOR_CREATED",
        badge=admin_user,
        agency="Admin Portal",
        reason=f"Authorized doctor account created/updated: {username}",
        ip=get_client_ip(request),
        ua=request.headers.get("user-agent", "unknown"),
    )
    return {"status": "ok", "username": username}

@app.post("/admin/doctor/{username}/toggle")
async def admin_toggle_doctor(username: str, request: Request):
    admin_user = get_admin_user(request)
    if not admin_user:
        raise HTTPException(status_code=401, detail="Unauthorized")

    new_state = database.toggle_doctor_active(username)
    if new_state is None:
        raise HTTPException(status_code=404, detail="Doctor not found")

    database.log_access_event(
        patient_id="SYSTEM",
        tag_id="DOCTOR",
        access_type="DOCTOR_ENABLED" if new_state else "DOCTOR_DISABLED",
        badge=admin_user,
        agency="Admin Portal",
        reason=f"Doctor {username} {'enabled' if new_state else 'disabled'}",
        ip=get_client_ip(request),
        ua=request.headers.get("user-agent", "unknown"),
    )
    return {"status": "ok", "is_active": new_state}

@app.get("/admin/export.json")
async def admin_export_json(request: Request):
    if not get_admin_user(request):
        raise HTTPException(status_code=401, detail="Unauthorized")
    return {
        "chain_integrity": database.verify_audit_chain(),
        "stats": database.get_admin_stats(),
        "logs": database.get_all_logs(500),
    }

@app.get("/api/health")
async def health():
    return {"status": "ok"}

if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run("main:app", host="0.0.0.0", port=port, reload=True)
