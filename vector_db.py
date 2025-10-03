from sentence_transformers import SentenceTransformer
import chromadb
from chromadb.config import Settings
import hashlib
import os

CHROMA_DIR = os.getenv("CHROMA_DB_DIR", "/chroma_db")

# Use Chroma client with persistent directory
chroma_client = chromadb.Client(Settings(persist_directory=CHROMA_DIR, chroma_db_impl="duckdb+parquet"))
collection = chroma_client.get_or_create_collection("malicious_payloads")

EMBED_MODEL = SentenceTransformer("all-MiniLM-L6-v2")

def _id(payload: str):
    return hashlib.sha256(payload.encode()).hexdigest()

def add_payload(payload: str, label: str, metadata: dict = None):
    try:
        collection.add(
            ids=[_id(payload)],
            documents=[payload],
            embeddings=[EMBED_MODEL.encode(payload).tolist()],
            metadatas=[{"label": label, **(metadata or {})}]
        )
    except Exception:
        # ignore duplicates / insertion errors
        pass

def search_similar(payload: str, n_results: int = 3):
    vec = EMBED_MODEL.encode(payload).tolist()
    res = collection.query(query_embeddings=[vec], n_results=n_results, include=['documents','metadatas','distances'])
    return res
