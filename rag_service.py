from fastapi import FastAPI
from pydantic import BaseModel
from vector_db import search_similar, add_payload
from llm_model import classify_payload
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from rag_models import Base, Incident, MaliciousPattern  # we'll create rag_models.py below
import os

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:////data/rag.db")

# SQLAlchemy local DB (same SQLite file)
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False)

# create tables
Base.metadata.create_all(bind=engine)

app = FastAPI()

class PayloadIn(BaseModel):
    payload: str

@app.post("/check")
def check(payload_in: PayloadIn):
    payload = payload_in.payload

    # 1) vector DB similarity
    try:
        res = search_similar(payload, n_results=3)
        metadatas = res.get("metadatas", [])
        distances = res.get("distances", [])
        # look for malicious label with small distance
        if metadatas and len(metadatas) > 0:
            for idx, meta in enumerate(metadatas[0]):
                if meta.get("label") == "malicious":
                    dist = distances[0][idx] if distances and distances[0] and idx < len(distances[0]) else 0.0
                    if dist < 0.35:
                        # log to DB
                        db = SessionLocal()
                        try:
                            db.add(Incident(payload=payload, status="BLOCKED", source="RAG-vector", reason="vector-similar"))
                            db.commit()
                        finally:
                            db.close()
                        return {"malicious": True, "reason": "vector-similar", "confidence": 1.0}
    except Exception:
        pass

    # 2) classifier
    label, confidence = classify_payload(payload)

    db = SessionLocal()
    try:
        if label == "malicious" or (label == "suspicious" and confidence > 0.90):
            # add to vector DB and mark in DB
            add_payload(payload, "malicious", metadata={"confidence": confidence})
            # store pattern
            mp = MaliciousPattern(pattern=payload, source="RAG-LLM", confidence=confidence, occurrences=1)
            db.add(mp)
            db.add(Incident(payload=payload, status="BLOCKED", source="RAG-LLM", reason=f"{label}:{confidence}"))
            db.commit()
            return {"malicious": True, "reason": "llm", "confidence": float(confidence)}
        else:
            add_payload(payload, "benign", metadata={"confidence": confidence})
            db.add(Incident(payload=payload, status="ALLOWED", source="RAG-LLM", reason=f"{label}:{confidence}"))
            db.commit()
            return {"malicious": False, "reason": label, "confidence": float(confidence)}
    finally:
        db.close()
