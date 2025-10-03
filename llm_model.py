# Minimal local classification helper - tune for production
from transformers import pipeline

# small classifier (for demo); replace with custom fine-tuned security model in production
classifier = pipeline("text-classification", model="distilbert-base-uncased-finetuned-sst-2-english")

def classify_payload(payload: str):
    # fast heuristics
    lower = payload.lower()
    if any(k in lower for k in ("select ", "drop ", "union ", "insert ", "exec(", "xp_cmdshell")):
        return "malicious", 0.99
    res = classifier(payload[:512], truncation=True)[0]
    label = res['label'].lower()
    score = float(res['score'])
    if label == "negative" and score > 0.9:
        return "malicious", score
    if score > 0.6:
        return "benign", score
    return "suspicious", score
