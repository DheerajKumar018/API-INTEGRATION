import os
import httpx
RAG_URL = os.getenv("RAG_URL", "http://rag:9100/check")

async def check_with_rag(payload: str, timeout: float = 6.0):
    async with httpx.AsyncClient() as client:
        try:
            r = await client.post(RAG_URL, json={"payload": payload}, timeout=timeout)
            return r.json()
        except Exception as e:
            # policy: if RAG is down, allow to avoid downtime;
            # consider changing to block if you prefer safe-fail mode.
            return {"malicious": False, "error": str(e)}
