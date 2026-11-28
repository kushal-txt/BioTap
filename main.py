import os
from typing import Optional
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
import database

app = FastAPI(title="BioTap", version="1.0.0")

TEMPLATES_DIR = os.path.join(os.path.dirname(__file__), "templates")
templates = Jinja2Templates(directory=TEMPLATES_DIR)

@app.on_event("startup")
def on_startup():
    database.init_db()

class BreakGlassRequest(BaseModel):
    badge_id: str
    agency: Optional[str] = "First Responder"
    reason: str
    latitude: Optional[float] = None
    longitude: Optional[float] = None

# --- Minimal Routes: Only Write and Read ---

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
    patient = database.get_patient_by_tag(tag)
    if not patient:
        raise HTTPException(status_code=404, detail="Tag not registered.")
    return templates.TemplateResponse(request=request, name="read.html", context={"patient": patient})

@app.get("/t/{tag_id}", response_class=HTMLResponse)
async def read_view_tag(request: Request, tag_id: str):
    """Direct NFC scan endpoint"""
    patient = database.get_patient_by_tag(tag_id)
    if not patient:
        raise HTTPException(status_code=404, detail="Tag not registered.")
    return templates.TemplateResponse(request=request, name="read.html", context={"patient": patient})

# --- APIs ---

@app.post("/api/patient/save")
async def save_patient_api(request: Request):
    """Saves profile: Tier 1 cleartext, Tier 2 AES-256-GCM"""
    payload = await request.json()
    try:
        tag_id = database.save_or_update_patient(payload)
        return {"status": "success", "tag_id": tag_id}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.post("/api/t/{tag_id}/break-glass")
async def unlock_vault_api(tag_id: str, payload: BreakGlassRequest, request: Request):
    """Decrypts protected medical vault and logs access"""
    patient = database.get_patient_by_tag(tag_id)
    if not patient:
        raise HTTPException(status_code=404, detail="Tag not registered.")
    
    vault_data = database.get_vault_data(patient["id"])
    if not vault_data:
        raise HTTPException(status_code=500, detail="Decryption failed.")
    
    client_ip = request.client.host if request.client else "unknown"
    database.log_access_event(
        patient_id=patient["id"],
        tag_id=tag_id,
        access_type="BREAK_GLASS",
        badge=payload.badge_id,
        agency=payload.agency,
        reason=payload.reason,
        lat=payload.latitude,
        lon=payload.longitude,
        ip=client_ip,
        ua=request.headers.get("user-agent", "unknown")
    )
    
    return {"status": "success", "vault": vault_data}

@app.get("/api/health")
async def health():
    return {"status": "ok"}

if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run("main:app", host="0.0.0.0", port=port, reload=True)
