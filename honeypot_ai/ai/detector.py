#!/usr/bin/env python3
"""
Honeypot AI Detector — IsolationForest sur logs Cowrie
Usage : python detector.py [--train] [--threshold 0.1] [--watch]
"""

import os
import json
import time
import argparse
import logging
from datetime import datetime, timedelta
from collections import defaultdict

import numpy as np
import joblib
from elasticsearch import Elasticsearch
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

# ── Configuration ────────────────────────────────────────────────
ES_HOST  = os.getenv("ES_HOST", "localhost")
ES_PORT  = int(os.getenv("ES_PORT", 9200))
ES_INDEX = os.getenv("ES_INDEX", "cowrie-logs-*")
MODEL_PATH  = "models/isolation_forest.joblib"
SCALER_PATH = "models/scaler.joblib"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("honeypot_ai")


# ── Connexion Elasticsearch ───────────────────────────────────────
def connect_es(retries: int = 10, delay: int = 6) -> Elasticsearch:
    for attempt in range(1, retries + 1):
        try:
            es = Elasticsearch(f"http://{ES_HOST}:{ES_PORT}")
            if es.ping():
                log.info("Connecté à Elasticsearch (%s:%s)", ES_HOST, ES_PORT)
                return es
        except Exception as exc:
            log.warning("Tentative %d/%d — %s", attempt, retries, exc)
        time.sleep(delay)
    raise RuntimeError("Impossible de joindre Elasticsearch après %d tentatives" % retries)


# ── Extraction des logs ───────────────────────────────────────────
def fetch_events(es: Elasticsearch, hours: int = 24) -> list[dict]:
    since = (datetime.utcnow() - timedelta(hours=hours)).isoformat()
    query = {
        "size": 5000,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {
            "bool": {
                "filter": [
                    {"range": {"@timestamp": {"gte": since}}}
                ]
            }
        },
    }
    resp = es.search(index=ES_INDEX, body=query)
    hits = resp["hits"]["hits"]
    log.info("Récupéré %d événements depuis %s", len(hits), since)
    return [h["_source"] for h in hits]


# ── Feature engineering ──────────────────────────────────────────
def build_features(events: list[dict]) -> tuple[np.ndarray, list[str]]:
    """
    Agrège les événements par IP source sur une fenêtre glissante de 10 min
    et produit un vecteur de features par (ip, fenêtre).

    Features :
      0 — nb_total_events       : volume total d'activité
      1 — nb_login_attempts     : tentatives d'authentification
      2 — nb_login_success      : connexions réussies
      3 — nb_commands           : commandes exécutées
      4 — nb_downloads          : fichiers téléchargés
      5 — success_rate          : taux de réussite des logins
      6 — unique_passwords      : diversité des mots de passe testés
      7 — unique_usernames      : diversité des usernames testés
      8 — avg_session_duration  : durée moyenne de session
    """
    buckets: dict[str, defaultdict] = {}

    for ev in events:
        src_ip = ev.get("src_ip", "unknown")
        ts_str = ev.get("@timestamp", "")
        try:
            ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
            bucket_key = ts.replace(second=0, microsecond=0,
                                     minute=(ts.minute // 10) * 10)
        except ValueError:
            continue

        key = f"{src_ip}|{bucket_key.isoformat()}"
        if key not in buckets:
            buckets[key] = defaultdict(float)
            buckets[key]["_ip"] = src_ip
            buckets[key]["_ts"] = bucket_key.isoformat()
            buckets[key]["passwords"] = set()
            buckets[key]["usernames"] = set()
            buckets[key]["durations"] = []

        b = buckets[key]
        eventid = ev.get("eventid", "")

        b["nb_total_events"] += 1

        if "login" in eventid:
            b["nb_login_attempts"] += 1
        if eventid == "cowrie.login.success":
            b["nb_login_success"] += 1
        if eventid == "cowrie.command.input":
            b["nb_commands"] += 1
        if "download" in eventid:
            b["nb_downloads"] += 1
        if ev.get("password"):
            b["passwords"].add(ev["password"])
        if ev.get("username"):
            b["usernames"].add(ev["username"])
        if ev.get("duration"):
            b["durations"].append(float(ev["duration"]))

    if not buckets:
        return np.empty((0, 9)), []

    rows, labels = [], []
    for key, b in buckets.items():
        attempts = b["nb_login_attempts"]
        success  = b["nb_login_success"]
        durations = b["durations"]
        rows.append([
            b["nb_total_events"],
            attempts,
            success,
            b["nb_commands"],
            b["nb_downloads"],
            success / attempts if attempts > 0 else 0.0,
            float(len(b["passwords"])),
            float(len(b["usernames"])),
            float(np.mean(durations)) if durations else 0.0,
        ])
        labels.append(key)

    return np.array(rows, dtype=float), labels


# ── Entraînement ─────────────────────────────────────────────────
def train(X: np.ndarray, contamination: float = 0.05) -> tuple:
    log.info("Entraînement IsolationForest sur %d vecteurs (contamination=%.2f)",
             len(X), contamination)
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    model = IsolationForest(
        n_estimators=200,
        contamination=contamination,
        max_samples="auto",
        random_state=42,
        n_jobs=-1,
    )
    model.fit(X_scaled)

    os.makedirs("models", exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    joblib.dump(scaler, SCALER_PATH)
    log.info("Modèle sauvegardé → %s", MODEL_PATH)
    return model, scaler


def load_model() -> tuple:
    model  = joblib.load(MODEL_PATH)
    scaler = joblib.load(SCALER_PATH)
    log.info("Modèle chargé depuis %s", MODEL_PATH)
    return model, scaler


# ── Détection & rapport ───────────────────────────────────────────
FEATURE_NAMES = [
    "nb_total_events", "nb_login_attempts", "nb_login_success",
    "nb_commands", "nb_downloads", "success_rate",
    "unique_passwords", "unique_usernames", "avg_session_duration",
]

def detect(model, scaler, X: np.ndarray, labels: list[str],
           threshold: float = 0.0) -> list[dict]:
    if X.shape[0] == 0:
        log.warning("Aucun vecteur à analyser.")
        return []

    X_scaled = scaler.transform(X)
    predictions = model.predict(X_scaled)       # -1 = anomalie, 1 = normal
    scores      = model.score_samples(X_scaled) # plus bas = plus anormal

    anomalies = []
    for i, (pred, score) in enumerate(zip(predictions, scores)):
        if pred == -1 and score <= threshold:
            ip, ts = labels[i].split("|", 1)
            entry = {
                "ip": ip,
                "window": ts,
                "score": round(float(score), 4),
                "features": dict(zip(FEATURE_NAMES, X[i].tolist())),
            }
            anomalies.append(entry)
            log.warning(
                "ANOMALIE | ip=%-18s score=%6.3f | logins=%d cmds=%d dls=%d",
                ip, score,
                int(X[i][1]), int(X[i][3]), int(X[i][4])
            )

    log.info("%d anomalie(s) sur %d vecteurs analysés.", len(anomalies), len(X))
    return anomalies


def save_report(anomalies: list[dict]) -> None:
    path = f"models/report_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.json"
    with open(path, "w") as f:
        json.dump(anomalies, f, indent=2, ensure_ascii=False)
    log.info("Rapport sauvegardé → %s", path)


# ── CLI ───────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(description="Honeypot AI Detector")
    parser.add_argument("--train",     action="store_true",
                        help="Entraîne le modèle sur les logs existants")
    parser.add_argument("--hours",     type=int,   default=24,
                        help="Fenêtre temporelle en heures (défaut: 24)")
    parser.add_argument("--threshold", type=float, default=0.0,
                        help="Score max pour qu'une anomalie soit reportée (défaut: 0)")
    parser.add_argument("--contamination", type=float, default=0.05,
                        help="Proportion estimée d'anomalies pour l'entraînement")
    parser.add_argument("--watch",     action="store_true",
                        help="Mode continu : relance la détection toutes les 60 s")
    args = parser.parse_args()

    es = connect_es()

    def run_once():
        events = fetch_events(es, hours=args.hours)
        if not events:
            log.warning("Aucun événement récupéré.")
            return

        X, labels = build_features(events)
        if X.shape[0] == 0:
            log.warning("Features vides, vérifiez le format des logs.")
            return

        if args.train or not os.path.exists(MODEL_PATH):
            model, scaler = train(X, contamination=args.contamination)
        else:
            model, scaler = load_model()

        anomalies = detect(model, scaler, X, labels, threshold=args.threshold)
        if anomalies:
            save_report(anomalies)

    if args.watch:
        log.info("Mode watch activé — détection toutes les 60 secondes. Ctrl+C pour arrêter.")
        while True:
            run_once()
            time.sleep(60)
    else:
        run_once()


if __name__ == "__main__":
    main()
