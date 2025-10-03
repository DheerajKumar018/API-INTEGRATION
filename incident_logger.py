from db import SessionLocal
from models import Incident

def log_incident(payload: str, status: str, source: str = "Validator", reason: str = None):
    db = SessionLocal()
    try:
        inc = Incident(payload=payload, status=status, source=source, reason=reason or "")
        db.add(inc)
        db.commit()
        db.refresh(inc)
        return inc.id
    finally:
        db.close()

def list_incidents(limit: int = 100):
    db = SessionLocal()
    try:
        rows = db.query(Incident).order_by(Incident.id.desc()).limit(limit).all()
        return rows
    finally:
        db.close()

def mark_incident_handled(incident_id: int):
    db = SessionLocal()
    try:
        inc = db.query(Incident).filter_by(id=incident_id).first()
        if not inc:
            return False
        inc.status = "HANDLED"
        db.commit()
        return True
    finally:
        db.close()
