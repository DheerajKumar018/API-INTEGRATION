from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse
from models import Base
from regex_rules import check_regex_rules, update_regex_rules
from incident_logger import log_incident, list_incidents, mark_incident_handled
from rag_client import check_with_rag
from owasp_rules import OWASP_RULES  
import json
from db import Base, engine


# create DB tables if not exist
Base.metadata.create_all(bind=engine)

app = FastAPI()
ADMIN_KEY = "supersecretadminkey"

def admin_auth(key: str):
    if key != ADMIN_KEY:
        raise HTTPException(status_code=401, detail="Unauthorized")
    return True

@app.middleware("http")
async def owasp_shield(request: Request, call_next):
    body = await request.body()
    payload = body.decode("utf-8") if body else ""
    query_params = str(request.query_params)
    full_payload = (payload + " " + query_params).strip()

    client_ip = request.client.host if request.client else "unknown"

    # Step 1: OWASP rules (synchronous functions)
    for rule_name, rule_func in OWASP_RULES.items():
        try:
            if rule_func(full_payload):
                log_incident(full_payload, "BLOCKED", "OWASP", rule_name)
                return JSONResponse(status_code=403, content={"detail": f"Blocked by OWASP rule: {rule_name}"})
        except Exception:
            continue

    # Step 2: Regex rules (static + dynamic)
    triggered_regex = check_regex_rules(full_payload)
    if triggered_regex:
        for r in triggered_regex:
            log_incident(full_payload, "BLOCKED", "Validator", r)
        return JSONResponse(status_code=403, content={"detail": f"Blocked by Regex rule(s): {', '.join(triggered_regex)}"})

    # Step 3: Unknown -> call RAG
    rag_result = await check_with_rag(full_payload)
    if rag_result.get("malicious"):
        # update dynamic rules and log
        update_regex_rules(full_payload, source="RAG", confidence=float(rag_result.get("confidence", 1.0)))
        log_incident(full_payload, "BLOCKED", "RAG", rag_result.get("reason"))
        return JSONResponse(status_code=403, content={"detail": "Blocked by RAG", "reason": rag_result.get("reason")})

    # allow request
    return await call_next(request)

# Admin endpoints
@app.get("/admin/incidents")
def admin_list_incidents(key: str):
    admin_auth(key)
    rows = list_incidents()
    # return JSON-friendly list
    return [{"id": r.id, "timestamp": r.timestamp.isoformat(), "payload": r.payload, "status": r.status, "source": r.source, "reason": r.reason} for r in rows]

@app.post("/admin/incidents/{incident_id}/handle")
def admin_handle_incident(incident_id: int, key: str):
    admin_auth(key)
    if mark_incident_handled(incident_id):
        return {"message": f"Incident {incident_id} marked as handled"}
    raise HTTPException(status_code=404, detail="Incident not found")

# Example backend route (the backend you protect)
@app.post("/submit")
async def submit_data(data: dict):
    return {"message": "Request passed OWASP + Regex Shield", "data": data}

@app.get("/health")
def health():
    return {"status": "ok"}