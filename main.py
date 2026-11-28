import hmac
import os
from typing import Optional
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
import crypto
import database

app = FastAPI(title="BioTap", version="1.1.0")

TEMPLATES_DIR = os.path.join(os.path.dirname(__file__), "templates")
templates = Jinja2Templates(directory=TEMPLATES_DIR)

ADMIN_USER = os.getenv("BIOTAP_ADMIN_USER", "admin")
ADMIN_PASS = os.getenv("BIOTAP_ADMIN_PASS", "7892809022")
ADMIN_COOKIE = "biotap_admin"

@app.on_event("startup")
def on_startup():
    database.init_db()

class BreakGlassRequest(BaseModel):
    badge_id: str
    agency: Optional[str] = "First Responder"
    reason: str
    latitude: Optional[float] = None
    longitude: Optional[float] = None

def get_client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "unknown"

def get_admin_user(request: Request) -> Optional[str]:
    token = request.cookies.get(ADMIN_COOKIE)
    return crypto.verify_admin_session(token)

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

# --- Write & Read ---

@app.get("/")
async def root():
    return RedirectResponse(url="/write")

@app.get("/write", response_class=HTMLResponse)
async def write_view(request: Request):
    """Write medical data onto a tag"""
    return templates.TemplateResponse(request=request, name="write.html", context={})

@app.get("/read", response_class=HTMLResponse)
async def read_view_default(request: Request, tag: Optional[str] = "BT-8942-X"):
    """Read medical data from a scanned tag"""
    return render_read_tag(request, tag or "BT-8942-X")

@app.get("/t/{tag_id}", response_class=HTMLResponse)
async def read_view_tag(request: Request, tag_id: str):
    """Direct NFC scan endpoint"""
    return render_read_tag(request, tag_id)

# --- APIs ---

@app.post("/api/patient/save")
async def save_patient_api(request: Request):
    """Saves profile: Tier 1 cleartext, Tier 2 AES-256-GCM"""
    payload = await request.json()
    try:
        tag_id = database.save_or_update_patient(payload)
        patient = database.get_patient_by_tag(tag_id)
        database.log_access_event(
            patient_id=patient["id"] if patient else tag_id,
            tag_id=tag_id,
            access_type="PROFILE_SAVED",
            badge="Patient / Writer",
            agency="Web Write Portal",
            reason="Profile created or updated",
            ip=get_client_ip(request),
            ua=request.headers.get("user-agent", "unknown"),
        )
        return {"status": "success", "tag_id": tag_id}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.post("/api/t/{tag_id}/break-glass")
async def unlock_vault_api(tag_id: str, payload: BreakGlassRequest, request: Request):
    """Decrypts protected medical vault and logs access"""
    ip = get_client_ip(request)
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
            "logs": database.get_all_logs(200),
        },
    )

@app.post("/admin/login")
async def admin_login(request: Request):
    body = await request.json()
    username = str(body.get("username", ""))
    password = str(body.get("password", ""))
    ip = get_client_ip(request)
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

    token = crypto.sign_admin_session(username)
    resp = JSONResponse({"status": "ok"})
    resp.set_cookie(key=ADMIN_COOKIE, value=token, httponly=True, samesite="lax", max_age=86400)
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
