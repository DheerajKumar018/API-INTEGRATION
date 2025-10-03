from sqlalchemy import Column, Integer, String, Text, DateTime, Float
from sqlalchemy.sql import func
from db import Base

class Incident(Base):
    __tablename__ = "incidents"
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), server_default=func.now())
    payload = Column(Text)
    status = Column(String)    # 'BLOCKED' / 'ALLOWED' / 'HANDLED'
    source = Column(String)    # 'Validator' / 'RAG' / 'Suricata'
    reason = Column(String)

class MaliciousPattern(Base):
    __tablename__ = "malicious_patterns"
    id = Column(Integer, primary_key=True, index=True)
    pattern = Column(Text, unique=True, nullable=False)
    source = Column(String)
    confidence = Column(Float, default=1.0)
    occurrences = Column(Integer, default=1)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
