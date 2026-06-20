#!/usr/bin/env python3
"""
Honeypot Evader — détection de honeypot côté ATTAQUANT
Combine un RandomForest (IA) + scoring par règles pour classifier la cible SSH.
Usage : python honeypot_evader.py --host <ip> --port <port> [--output rapport.json]
"""

import re
import socket
import time 
import argparse
import json
import logging
import numpy as np
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

try:
    import paramiko
    HAS_PARAMIKO = True
except ImportError:
    HAS_PARAMIKO = False
    print("[!] paramiko manquant : pip install paramiko")

try:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.preprocessing import StandardScaler
    from sklearn.model_selection import cross_val_score
    HAS_SKLEARN = True
except ImportError:
    HAS_SKLEARN = False
    print("[!] scikit-learn manquant : pip install scikit-learn")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("honeypot_evader")

# ── Signatures connues de Cowrie ─────────────────────────────────────────────
COWRIE_BANNERS = {
    "SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2",
    "SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.8",
    "SSH-2.0-OpenSSH_5.9p1 Debian-5ubuntu1.4",
    "SSH-2.0-OpenSSH_7.4p1 Debian-10+deb9u7",
    "SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.8",
}

COWRIE_HOSTNAMES = {"svr04", "homepi", "raspberrypi", "ubuntu", "localhost"}

DEFAULT_CREDS = [
    ("root", "123456"),
    ("admin", "admin"),
    ("root", "password"),
    ("root", "root"),
    ("ubuntu", "ubuntu"),
    ("pi", "raspberry"),
]

SCORE_PROBABLE = 5
SCORE_CERTAIN  = 9

# Features utilisées par le modèle RandomForest
FEATURE_NAMES = [
    "rtt_variance",         # variance du RTT entre plusieurs connexions (float)
    "rtt_mean",             # RTT moyen en secondes (float)
    "banner_suspicious",    # 1 si bannière Cowrie connue ou version SSH antique
    "credentials_accepted", # 1 si credentials triviaux acceptés
    "hostname_suspicious",  # 1 si hostname = valeur Cowrie par défaut
    "proc_count",           # nombre de PIDs dans /proc (int)
    "kernel_old",           # 1 si noyau Linux < 4.4
    "shell_limited",        # 1 si commandes shell standard échouent
    "outbound_blocked",     # 1 si pas de connectivité sortante
    "disk_suspicious",      # 1 si statistiques disque incohérentes
    "login_history_empty",  # 1 si aucune connexion précédente dans lastlog
]


@dataclass
class Check:
    name: str
    score: int
    result: str = ""
    triggered: bool = False
    detail: str = ""
    value: float = 0.0  # valeur numérique extraite pour le vecteur ML


# ── Phase 1 : vérifications réseau (sans authentification) ──────────────────

def check_banner(host: str, port: int, timeout: float = 5.0) -> Check:
    c = Check("Bannière SSH suspecte", score=4)
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        banner = s.recv(256).decode(errors="replace").strip()
        s.close()
        c.result = banner
        if banner in COWRIE_BANNERS:
            c.triggered = True
            c.value = 1.0
            c.detail = f"Bannière Cowrie exacte connue : {banner}"
        elif "OpenSSH_5." in banner or "OpenSSH_6." in banner:
            c.triggered = True
            c.value = 1.0
            c.detail = f"Version SSH antique (Cowrie par défaut) : {banner}"
    except Exception as e:
        c.result = f"Erreur : {e}"
    return c


def check_response_timing(host: str, port: int, samples: int = 5) -> Check:
    """
    Cowrie répond de façon quasi-constante (code Python synchrone).
    Un vrai serveur a des RTT variables selon la charge CPU / I/O.
    """
    c = Check("Timing trop uniforme (faible variance RTT)", score=2)
    times = []
    for _ in range(samples):
        try:
            t0 = time.perf_counter()
            s = socket.create_connection((host, port), timeout=3)
            s.recv(256)
            s.close()
            times.append(time.perf_counter() - t0)
        except Exception:
            break
        time.sleep(0.2)

    if len(times) >= 3:
        mean = sum(times) / len(times)
        variance = sum((t - mean) ** 2 for t in times) / len(times)
        c.result = f"variance={variance:.6f}s  mean={mean:.3f}s"
        c.value = variance  # valeur brute transmise au modèle
        if variance < 0.0001:
            c.triggered = True
            c.detail = f"RTT quasi-constant ({variance:.8f}s) — serveur simulé"
    return c


def check_easy_credentials(host: str, port: int) -> tuple:
    """Cowrie accepte volontairement des credentials triviaux pour piéger l'attaquant."""
    c = Check("Credentials triviaux acceptés", score=3)
    if not HAS_PARAMIKO:
        c.result = "paramiko non disponible"
        return None, "", "", c

    for user, password in DEFAULT_CREDS:
        try:
            ssh = paramiko.SSHClient()
            ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            ssh.connect(
                host, port=port, username=user, password=password,
                timeout=8, banner_timeout=10,
                look_for_keys=False, allow_agent=False,
            )
            c.triggered = True
            c.value = 1.0
            c.result = f"{user}:{password}"
            c.detail = f"Login réussi avec '{user}:{password}' — serveur trop permissif"
            log.info("Connexion réussie : %s:%s", user, password)
            return ssh, user, password, c
        except paramiko.AuthenticationException:
            continue
        except Exception as e:
            log.debug("Erreur connexion : %s", e)
            break

    c.result = "Aucun credential par défaut accepté"
    return None, "", "", c


# ── Phase 2 : vérifications post-authentification ───────────────────────────

def _exec(ssh, cmd: str, timeout: float = 6.0) -> str:
    """Cowrie ferme exec_command sans PTY — on passe par un shell interactif."""
    try:
        shell = ssh.invoke_shell(width=220, height=50)
        shell.settimeout(timeout)
        time.sleep(0.6)
        shell.recv(4096)
        shell.send(cmd + "\n")
        time.sleep(1.5)
        output = b""
        while shell.recv_ready():
            output += shell.recv(4096)
            time.sleep(0.2)
        shell.close()
        raw = output.decode(errors="replace")
        raw = re.sub(r"\x1b\[[0-9;]*[a-zA-Z]", "", raw)
        lines = raw.splitlines()
        lines = [l for l in lines if cmd not in l and "$" not in l and "#" not in l]
        return "\n".join(lines).strip()
    except Exception:
        return ""


def check_hostname(ssh) -> Check:
    c = Check("Hostname Cowrie par défaut", score=3)
    out = _exec(ssh, "hostname")
    c.result = out
    if out.lower() in COWRIE_HOSTNAMES:
        c.triggered = True
        c.value = 1.0
        c.detail = f"Hostname '{out}' = valeur par défaut de Cowrie"
    return c


def check_process_count(ssh) -> Check:
    """Cowrie simule /proc avec ~2-20 PIDs. Un vrai Linux en a 80 à 300+."""
    c = Check("Nombre de processus anormalement bas (/proc)", score=3)
    out = _exec(ssh, "ls /proc")
    entries = [e for e in out.split() if e.isdigit()]
    count = len(entries)
    c.value = float(count)
    c.result = f"{count} PIDs dans /proc"
    if count == 0:
        c.triggered = True
        c.detail = "Aucun PID dans /proc — filesystem non simulé ou vide"
    elif count < 25:
        c.triggered = True
        c.detail = f"Seulement {count} processus — /proc simulé (Cowrie)"
    return c


def check_kernel_version(ssh) -> Check:
    c = Check("Version noyau trop ancienne", score=2)
    out = _exec(ssh, "uname -r")
    c.result = out
    try:
        parts = out.split(".")
        major = int(parts[0])
        minor = int(parts[1].split("-")[0].split("+")[0])
        if major < 4 or (major == 4 and minor < 4):
            c.triggered = True
            c.value = 1.0
            c.detail = f"Noyau {out} antérieur à 4.4 — peu plausible en 2024+"
    except Exception:
        pass
    return c


def check_shell_limitations(ssh) -> Check:
    """Cowrie émule un sous-ensemble de bash — certaines options standard échouent."""
    c = Check("Shell avec commandes limitées (Cowrie)", score=4)
    errors = []
    # head -3 échoue dans Cowrie ("invalid option -- '3'") mais head -n 1 passe
    # df retourne "Exec format error" car le binaire est pour une autre architecture
    tests = [
        ("head -3 /etc/passwd 2>&1",         "invalid option"),
        ("tail -c 10 /etc/passwd 2>&1",       "invalid option"),
        ("df --output=size / 2>&1",           "unrecognized option"),
    ]
    for cmd, bad_pattern in tests:
        out = _exec(ssh, cmd)
        if bad_pattern and bad_pattern.lower() in out.lower():
            errors.append(f"'{cmd}' → {out[:60]}")
    if errors:
        c.triggered = True
        c.value = 1.0
        c.result = " | ".join(errors)
        c.detail = "Commandes shell standard retournent des erreurs — shell simulé Cowrie"
    return c


def check_outbound_connectivity(ssh) -> Check:
    """Les honeypots isolent les connexions sortantes pour contenir l'attaquant."""
    c = Check("Connectivité sortante bloquée", score=3)
    ping = _exec(ssh, "ping -c 1 1.1.1.1 2>&1")
    curl = _exec(ssh, "curl -s --max-time 3 http://1.1.1.1 2>&1")
    c.result = f"ping={ping[:50]}  curl={curl[:30]}"
    # Cowrie : ping ne comprend pas -c ("bad number of packets")
    # curl ne comprend pas --max-time ("option --max-time")
    no_ping = (not ping
               or "100% packet loss" in ping
               or "unreachable" in ping.lower()
               or "unknown" in ping.lower()
               or "bad number of packets" in ping.lower()
               or "invalid option" in ping.lower())
    no_curl = (not curl
               or "timed out" in curl
               or "Connection refused" in curl
               or "option --max-time" in curl
               or "option" in curl.lower())
    if no_ping and no_curl:
        c.triggered = True
        c.value = 1.0
        c.detail = "Aucune connectivité sortante — isolation réseau typique d'un honeypot"
    return c


def check_disk_usage(ssh) -> Check:
    c = Check("Statistiques disque incohérentes", score=1)
    out = _exec(ssh, "df -h / 2>&1")
    c.result = out[:80]
    # Cowrie : df est un binaire pour une autre architecture → "Exec format error"
    if "cannot execute binary file" in out.lower() or "exec format error" in out.lower():
        c.triggered = True
        c.value = 1.0
        c.detail = "df ne peut pas s'exécuter — binaire simulé (Exec format error)"
        return c
    lines = [l for l in out.splitlines() if "/" in l]
    if lines:
        parts = lines[-1].split()
        if len(parts) >= 4 and (parts[2] == "0" or parts[3] == "0"):
            c.triggered = True
            c.value = 1.0
            c.detail = f"Disque : utilisé={parts[2]} dispo={parts[3]} — valeurs simulées"
    return c


def check_login_history(ssh) -> Check:
    c = Check("Historique de connexion vide", score=2)
    out = _exec(ssh, "last 2>/dev/null")
    c.result = out[:100]
    real_lines = [l for l in out.splitlines() if l and "wtmp" not in l and "reboot" not in l]
    if len(real_lines) < 2:
        c.triggered = True
        c.value = 1.0
        c.detail = "Aucune connexion précédente — machine jamais utilisée ou simulée"
    return c


def check_os_release(ssh) -> Check:
    c = Check("Distribution OS obsolète", score=1)
    out = _exec(ssh, "cat /etc/issue 2>/dev/null || cat /etc/os-release 2>/dev/null | head -3")
    c.result = out[:80]
    OLD = ["Ubuntu 12", "Ubuntu 14", "Debian 6", "Debian 7", "CentOS 5", "CentOS 6"]
    for d in OLD:
        if d in out:
            c.triggered = True
            c.value = 1.0
            c.detail = f"Distribution ancienne : '{out.strip()}'"
            break
    return c


# ── IA — RandomForest ────────────────────────────────────────────────────────

def _generate_training_data(n: int = 1600, random_state: int = 42):
    """
    Données synthétiques basées sur les caractéristiques connues de Cowrie vs systèmes réels.
    Labels : 1 = honeypot, 0 = système réel.
    """
    rng = np.random.default_rng(random_state)
    half = n // 2

    honeypot = np.column_stack([
        rng.uniform(0, 5e-6, half),               # rtt_variance : quasi-nul
        rng.uniform(0.001, 0.015, half),           # rtt_mean : rapide et stable
        rng.choice([0, 1], half, p=[0.30, 0.70]), # banner_suspicious
        rng.choice([0, 1], half, p=[0.05, 0.95]), # credentials_accepted
        rng.choice([0, 1], half, p=[0.10, 0.90]), # hostname_suspicious
        rng.integers(0, 20, half).astype(float),  # proc_count : très bas
        rng.choice([0, 1], half, p=[0.30, 0.70]), # kernel_old
        rng.choice([0, 1], half, p=[0.20, 0.80]), # shell_limited
        rng.choice([0, 1], half, p=[0.10, 0.90]), # outbound_blocked
        rng.choice([0, 1], half, p=[0.30, 0.70]), # disk_suspicious
        rng.choice([0, 1], half, p=[0.05, 0.95]), # login_history_empty
    ])

    real = np.column_stack([
        rng.uniform(5e-4, 0.05, half),            # rtt_variance : variable
        rng.uniform(0.01, 0.5, half),              # rtt_mean : plus élevé
        rng.choice([0, 1], half, p=[0.97, 0.03]), # banner_suspicious
        rng.choice([0, 1], half, p=[0.98, 0.02]), # credentials_accepted
        rng.choice([0, 1], half, p=[0.99, 0.01]), # hostname_suspicious
        rng.integers(60, 350, half).astype(float),# proc_count : élevé
        rng.choice([0, 1], half, p=[0.92, 0.08]), # kernel_old
        rng.choice([0, 1], half, p=[0.98, 0.02]), # shell_limited
        rng.choice([0, 1], half, p=[0.80, 0.20]), # outbound_blocked
        rng.choice([0, 1], half, p=[0.97, 0.03]), # disk_suspicious
        rng.choice([0, 1], half, p=[0.60, 0.40]), # login_history_empty
    ])

    X = np.vstack([honeypot, real])
    y = np.array([1] * half + [0] * half)
    return X, y


def train_model():
    """Entraîne le RandomForest, retourne (model, scaler, accuracy_cv)."""
    log.info("Entraînement du modèle RandomForest (données synthétiques)...")
    X, y = _generate_training_data()

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    model = RandomForestClassifier(
        n_estimators=200,
        max_depth=8,
        min_samples_leaf=5,
        random_state=42,
        class_weight="balanced",
    )
    cv_scores = cross_val_score(model, X_scaled, y, cv=5, scoring="accuracy")
    model.fit(X_scaled, y)

    acc = cv_scores.mean()
    log.info("Précision cross-validation 5-fold : %.1f%%", acc * 100)
    return model, scaler, acc


def extract_features(checks: list, timing_check: Check) -> np.ndarray:
    """Construit le vecteur de features à partir des résultats des checks."""
    check_map = {c.name: c for c in checks}

    rtt_variance = timing_check.value
    rtt_mean = 0.0
    if "mean=" in timing_check.result:
        try:
            rtt_mean = float(timing_check.result.split("mean=")[1].replace("s", ""))
        except Exception:
            pass

    def val(name: str) -> float:
        return check_map[name].value if name in check_map else 0.0

    features = np.array([
        rtt_variance,
        rtt_mean,
        val("Bannière SSH suspecte"),
        val("Credentials triviaux acceptés"),
        val("Hostname Cowrie par défaut"),
        val("Nombre de processus anormalement bas (/proc)"),
        val("Version noyau trop ancienne"),
        val("Shell avec commandes limitées (Cowrie)"),
        val("Connectivité sortante bloquée"),
        val("Statistiques disque incohérentes"),
        val("Historique de connexion vide"),
    ], dtype=float)

    return features.reshape(1, -1)


def ai_predict(model, scaler, features: np.ndarray) -> tuple:
    """Retourne (label, probabilité_honeypot)."""
    X = scaler.transform(features)
    label = int(model.predict(X)[0])
    proba = float(model.predict_proba(X)[0][1])
    return label, proba


def _ai_verdict(proba: float) -> str:
    if proba >= 0.80:
        return "HONEYPOT CERTAIN    ← abandonner l'opération"
    if proba >= 0.50:
        return "HONEYPOT PROBABLE   ← prudence maximale"
    return "SYSTÈME RÉEL        ← pas de honeypot détecté"


def _rule_verdict(score: int) -> str:
    if score >= SCORE_CERTAIN:
        return "HONEYPOT CERTAIN    ← abandonner l'opération"
    if score >= SCORE_PROBABLE:
        return "HONEYPOT PROBABLE   ← prudence maximale"
    return "SYSTÈME RÉEL        ← pas de honeypot détecté"


# ── Rapport ──────────────────────────────────────────────────────────────────

def print_report(
    checks: list,
    score: int,
    creds: tuple,
    ai_proba: Optional[float] = None,
    model_acc: Optional[float] = None,
) -> None:
    total_max = sum(c.score for c in checks)
    print("\n" + "=" * 62)
    print("  RAPPORT — Honeypot Evader (perspective attaquant)")
    print("=" * 62)
    if creds[0]:
        print(f"  Credentials : {creds[0]} / {creds[1]}")
    print()

    for c in checks:
        tag = "[ALERTE]" if c.triggered else "[  OK  ]"
        pts = f"+{c.score}pts" if c.triggered else "     "
        print(f"  {tag} {pts}  {c.name}")
        if c.result:
            print(f"              Résultat : {c.result[:75]}")
        if c.triggered and c.detail:
            print(f"              ► {c.detail}")

    print()
    print(f"  ── Scoring par règles {'─'*36}")
    print(f"  Score  : {score} / {total_max} pts")
    print(f"  Verdict: {_rule_verdict(score)}")

    if ai_proba is not None:
        acc_str = f"précision modèle : {model_acc*100:.1f}%" if model_acc else ""
        filled = int(ai_proba * 30)
        bar = "█" * filled + "░" * (30 - filled)
        print()
        print(f"  ── Détection IA — RandomForest ({acc_str})")
        print(f"  P(honeypot) : {ai_proba*100:.1f}%  [{bar}]")
        print(f"  Verdict IA  : {_ai_verdict(ai_proba)}")

    print("=" * 62 + "\n")


def save_report(
    checks: list,
    score: int,
    host: str,
    port: int,
    creds: tuple,
    path: str,
    ai_proba: Optional[float] = None,
) -> None:
    report = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "target": f"{host}:{port}",
        "rule_score": score,
        "rule_verdict": _rule_verdict(score),
        "ai_honeypot_probability": round(ai_proba, 4) if ai_proba is not None else None,
        "ai_verdict": _ai_verdict(ai_proba) if ai_proba is not None else None,
        "credentials_used": {"user": creds[0], "password": creds[1]},
        "checks": [
            {
                "name": c.name,
                "triggered": c.triggered,
                "score_added": c.score if c.triggered else 0,
                "result": c.result,
                "detail": c.detail,
            }
            for c in checks
        ],
    }
    with open(path, "w") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    log.info("Rapport JSON → %s", path)


# ── CLI ──────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Honeypot Evader — détecte si une cible SSH est un honeypot (règles + IA)"
    )
    parser.add_argument("--host",   default="localhost", help="IP / hostname cible")
    parser.add_argument("--port",   type=int, default=2222, help="Port SSH (défaut: 2222)")
    parser.add_argument("--output", help="Sauvegarder le rapport JSON (ex: rapport.json)")
    parser.add_argument("--no-ai",  action="store_true", help="Désactiver la détection IA")
    args = parser.parse_args()

    log.info("Cible : %s:%d", args.host, args.port)
    checks: list[Check] = []

    # Phase 1 — réseau sans authentification
    log.info("Phase 1 — Vérifications réseau (sans authentification)")
    banner_check = check_banner(args.host, args.port)
    timing_check = check_response_timing(args.host, args.port)
    checks.append(banner_check)
    checks.append(timing_check)

    # Phase 2 — post-authentification
    ssh, user, password, cred_check = check_easy_credentials(args.host, args.port)
    checks.append(cred_check)

    if ssh:
        log.info("Phase 2 — Vérifications post-authentification")
        checks.append(check_hostname(ssh))
        checks.append(check_process_count(ssh))
        checks.append(check_kernel_version(ssh))
        checks.append(check_shell_limitations(ssh))
        checks.append(check_outbound_connectivity(ssh))
        checks.append(check_disk_usage(ssh))
        checks.append(check_login_history(ssh))
        checks.append(check_os_release(ssh))
        ssh.close()
    else:
        log.warning("Connexion SSH échouée — seules les vérifications réseau disponibles.")

    rule_score = sum(c.score for c in checks if c.triggered)

    # Phase 3 — IA RandomForest
    ai_proba = None
    model_acc = None
    if HAS_SKLEARN and not args.no_ai:
        model, scaler, model_acc = train_model()
        features = extract_features(checks, timing_check)
        _, ai_proba = ai_predict(model, scaler, features)
        log.info("IA — P(honeypot) = %.1f%%", ai_proba * 100)

    print_report(checks, rule_score, (user, password), ai_proba, model_acc)

    if args.output:
        save_report(checks, rule_score, args.host, args.port,
                    (user, password), args.output, ai_proba)


if __name__ == "__main__":
    main()
