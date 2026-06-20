# Honeypot AI — Cowrie + ELK + IsolationForest

Projet scolaire : deux perspectives d'IA sur un honeypot SSH —
**détection d'attaques** (côté défenseur) et **détection du honeypot lui-même** (côté attaquant).

---

## Les deux perspectives IA du projet

Ce projet implémente **deux rôles opposés** pour illustrer la course aux armements en cybersécurité :

| | `detector.py` | `honeypot_evader.py` |
|---|---|---|
| **Qui l'utilise ?** | Le défenseur | L'attaquant |
| **Objectif** | Détecter les attaques sur le honeypot | Détecter que la cible EST un honeypot |
| **Données d'entrée** | Logs Cowrie dans Elasticsearch | Bannière SSH + réponses aux commandes |
| **Algorithme** | IsolationForest (ML non supervisé) | Score par règles + seuils |
| **Quand tourne-t-il ?** | En continu sur le serveur défenseur | Côté attaquant avant d'agir |
| **Résultat** | Rapport d'anomalies + alertes | Verdict : honeypot ou système réel |

```
┌─────────────────────────────────────────────────────────────┐
│                        ATTAQUANT                            │
│                                                             │
│  honeypot_evader.py ──► "C'est un piège ! Je me retire."   │
│         │                                                   │
│         │  analyse : bannière, timing, hostname, /proc…     │
└─────────┼───────────────────────────────────────────────────┘
          │ connexion SSH
          ▼
    ┌──────────┐   Cowrie — faux serveur SSH
    │  PIÈGE   │   (laisse entrer intentionnellement)
    └──────────┘
          │ logs JSON
          ▼
┌─────────────────────────────────────────────────────────────┐
│                       DÉFENSEUR                             │
│                                                             │
│  detector.py ──► "Anomalie détectée sur IP x.x.x.x !"      │
│         │                                                   │
│         │  IsolationForest sur : logins, cmds, passwords…   │
└─────────────────────────────────────────────────────────────┘
```

### Vérifications comparées

#### `detector.py` — côté défenseur (ce que fait l'attaquant)
| Feature analysée | Signal d'attaque |
|---|---|
| `nb_login_attempts` élevé | Brute-force SSH |
| `unique_passwords` élevé | Credential stuffing |
| `nb_commands` élevé après login | Post-exploitation active |
| `nb_downloads` > 0 | Téléchargement de malware |
| `success_rate` ≈ 0 | Brute-force pur sans succès |
| `avg_session_duration` très courte | Scanner automatisé |

#### `honeypot_evader.py` — côté attaquant (indices que c'est un piège)
| Vérification | Indice de honeypot |
|---|---|
| Bannière SSH ancienne (`OpenSSH_6.x`) | Cowrie imite de vieux serveurs |
| Timing RTT quasi-constant | Code Python synchrone, pas de vraie charge |
| Credentials triviaux acceptés (`root:123456`) | Cowrie laisse entrer volontairement |
| Hostname = `svr04` ou `homepi` | Valeur Cowrie par défaut |
| `/proc` contient < 25 PIDs | Filesystem simulé |
| Noyau Linux < 4.4 | Version ancienne exposée par Cowrie |
| Pas de connectivité sortante | Réseau isolé pour contenir l'attaquant |
| Aucun historique `lastlog` | Serveur jamais vraiment utilisé |

---

## Architecture

```
Internet
   │
   ▼ port 2222
┌──────────┐    JSON logs    ┌──────────┐    index    ┌───────────────┐
│  Cowrie  │ ─────────────▶ │ Logstash │ ──────────▶ │ Elasticsearch │
│ (SSH HP) │                └──────────┘             └───────┬───────┘
└──────────┘                                                 │
                                                     ┌───────▼───────┐
                                          HTTP 5601  │    Kibana     │
                                                     └───────────────┘
                                                             │
                                                     ┌───────▼───────┐
                                                     │  AI Detector  │
                                                     │ IsolationForst│
                                                     └───────────────┘
```

## Prérequis

```bash
# Docker + Docker Compose v2
docker --version          # >= 24
docker compose version    # >= 2.20

# Augmenter la limite mémoire virtuelle pour Elasticsearch
sudo sysctl -w vm.max_map_count=262144
echo "vm.max_map_count=262144" | sudo tee -a /etc/sysctl.conf
```

## Démarrage rapide

```bash
# 1. Cloner / se placer dans le projet
cd honeypot_ai

# 2. Autoriser l'écriture des logs Cowrie (une seule fois)
chmod o+w cowrie/logs

# 3. Lancer toute la stack (Cowrie + ELK)
docker compose up -d cowrie elasticsearch logstash kibana

# 4. Suivre les logs en temps réel
docker compose logs -f

# 5. Vérifier que tout est sain
docker compose ps
```

## Accès aux interfaces

| Service       | URL                        | Notes                          |
|---------------|----------------------------|--------------------------------|
| Kibana        | http://localhost:5601      | Dashboard principal            |
| Elasticsearch | http://localhost:9200      | API REST                       |
| SSH Honeypot  | `ssh root@localhost -p 2222` | Simuler une attaque           |

## Simuler une attaque SSH

> **Note — clé SSH qui change à chaque restart**
> Cowrie génère une nouvelle clé SSH à chaque démarrage du conteneur.
> Pour éviter l'erreur `WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED`,
> configurez SSH une fois pour toutes :
> ```bash
> cat >> ~/.ssh/config << 'EOF'
> Host localhost
>     Port 2222
>     StrictHostKeyChecking no
>     UserKnownHostsFile /dev/null
> EOF
> chmod 600 ~/.ssh/config
> ```

```bash
# Tentatives de connexion brute-force (depuis l'hôte)
for i in $(seq 1 20); do
  ssh -o StrictHostKeyChecking=no -o ConnectTimeout=3 \
      -p 2222 root@localhost 2>/dev/null || true
done

# Connexion "réussie" (mot de passe accepté par Cowrie : 123456, password, admin...)
ssh -p 2222 admin@localhost   # taper "admin" comme mot de passe
```

## Vérifier les logs dans Elasticsearch

```bash
# Nombre de documents indexés
curl -s http://localhost:9200/cowrie-logs-*/_count | python3 -m json.tool

# Derniers événements
curl -s "http://localhost:9200/cowrie-logs-*/_search?size=5&sort=@timestamp:desc" \
  | python3 -m json.tool | head -80
```

## Kibana — Créer un Data View

1. Ouvrir http://localhost:5601
2. Menu → **Stack Management** → **Data Views**
3. Cliquer **Create data view**
4. Name : `Cowrie Logs`  |  Index pattern : `cowrie-logs-*`  |  Timestamp : `@timestamp`
5. **Save data view to Kibana**
6. Aller dans **Discover** pour explorer les événements

## Lancer le détecteur IA

Ce projet contient **deux détecteurs IA** avec des rôles opposés.

---

### 1. `detector.py` — côté défenseur (IsolationForest)

Analyse les logs Cowrie dans Elasticsearch et signale les comportements anormaux.

**Option A — dans Docker (automatique)**

```bash
docker compose up ai-detector
```

**Option B — en local (recommandé pour la démo)**

```bash
cd ai
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Entraîner + détecter une fois
python3 detector.py --train --hours 24

# Mode watch : relance toutes les 60 secondes
python3 detector.py --watch

# Options avancées
python3 detector.py --train --hours 48 --contamination 0.1 --threshold -0.15
```

**Options CLI**

| Argument          | Défaut | Description                                          |
|-------------------|--------|------------------------------------------------------|
| `--train`         | false  | Réentraîne le modèle (sinon charge le modèle sauvé) |
| `--hours N`       | 24     | Fenêtre temporelle analysée                          |
| `--contamination` | 0.05   | Fraction estimée d'anomalies (paramètre IsoForest)  |
| `--threshold`     | 0.0    | Score max pour rapporter une anomalie                |
| `--watch`         | false  | Boucle infinie, relance toutes les 60 s             |

**Features analysées par l'IsolationForest**

| Feature               | Description                                           |
|-----------------------|-------------------------------------------------------|
| `nb_total_events`     | Volume d'activité sur la fenêtre de 10 min           |
| `nb_login_attempts`   | Nombre de tentatives d'authentification               |
| `nb_login_success`    | Connexions réussies                                   |
| `nb_commands`         | Commandes exécutées dans le shell                     |
| `nb_downloads`        | Fichiers téléchargés (malware potentiel)              |
| `success_rate`        | Taux de réussite login (0 = brute-force pur)         |
| `unique_passwords`    | Diversité des mots de passe testés                    |
| `unique_usernames`    | Diversité des usernames testés                        |
| `avg_session_duration`| Durée moyenne de session en secondes                  |

---

### 2. `honeypot_evader.py` — côté attaquant (détection de leurre)

Simule ce qu'un attaquant ferait pour savoir s'il est dans un piège avant d'agir.
À lancer depuis l'hôte en visant le port 2222 (Cowrie doit être démarré).

**Prérequis**

```bash
pip install paramiko   # si pas déjà installé
```

**Lancement**

```bash
# Depuis la racine du projet
ai/.venv/bin/python3 ai/honeypot_evader.py --host localhost --port 2222

```

**Options CLI**

| Argument    | Défaut      | Description                              |
|-------------|-------------|------------------------------------------|
| `--host`    | `localhost` | IP ou hostname de la cible SSH           |
| `--port`    | `2222`      | Port SSH à analyser                      |
| `--output`  | _(aucun)_   | Chemin du rapport JSON à générer         |

**Vérifier le résultat**

Le script affiche directement un rapport dans le terminal. Cherchez la ligne `Verdict` à la fin :

```
Score : 13 / 28 pts
Verdict : HONEYPOT CERTAIN    ← abandonner l'opération
```

Pour lire le rapport JSON généré :

```bash
cat rapport_evader.json | python3 -m json.tool
# ou filtrer uniquement le verdict et le score :
python3 -c "import json; r=json.load(open('rapport_evader.json')); print(r['score'], r['verdict'])"
```

**Exemple de sortie complète**

```
==============================================================
  RAPPORT — Honeypot Evader (perspective attaquant)
==============================================================
  Credentials : admin / admin

  [  OK  ]        Bannière SSH suspecte
              Résultat : SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3
  [ALERTE] +2pts  Timing trop uniforme (faible variance RTT)
              Résultat : variance=0.000004s  mean=0.005s
              ► RTT quasi-constant (0.00000370s) — serveur simulé
  [ALERTE] +3pts  Credentials triviaux acceptés
              Résultat : admin:admin
              ► Login réussi avec 'admin:admin' — serveur trop permissif
  [ALERTE] +3pts  Hostname Cowrie par défaut
              Résultat : svr04
              ► Hostname 'svr04' = valeur par défaut de Cowrie
  [ALERTE] +3pts  Nombre de processus anormalement bas (/proc)
              Résultat : 2 PIDs dans /proc
              ► Seulement 2 processus — /proc simulé (Cowrie)
  [  OK  ]        Version noyau trop ancienne
              Résultat : 6.1.0-21-amd64
  [ALERTE] +2pts  Historique de connexion vide
              ► Aucune connexion précédente — machine jamais utilisée ou simulée

 ── Scoring par règles ────────────────────────────────────
  Score  : 21 / 28 pts
  Verdict: HONEYPOT CERTAIN    ← abandonner l'opération

  ── Détection IA — RandomForest (précision modèle : 100.0%)
  P(honeypot) : 100.0%  [██████████████████████████████]
  Verdict IA  : HONEYPOT CERTAIN    ← abandonner l'opération
==============================================================
```

**Interprétation du score**

| Score  | Verdict                                        |
|--------|------------------------------------------------|
| < 5    | `SYSTÈME RÉEL` — pas de honeypot détecté       |
| 5 – 8  | `HONEYPOT PROBABLE` — prudence maximale        |
| ≥ 9    | `HONEYPOT CERTAIN` — abandonner l'opération    |

> **Note — bannière non détectée**
> Cowrie imite maintenant une bannière récente (`OpenSSH_9.2p1`) absente des signatures statiques.
> La détection s'appuie alors sur les autres indices (timing, hostname, `/proc`).
> C'est intentionnel : Cowrie évolue pour être moins détectable, d'où l'importance du score combiné.

---

## Arrêter la stack

```bash
# Arrêter sans supprimer les volumes
docker compose down

# Tout supprimer (logs + données ES)
docker compose down -v
```

## Dépannage

### Elasticsearch ne démarre pas
```bash
# Erreur vm.max_map_count
sudo sysctl -w vm.max_map_count=262144

# Vérifier les logs
docker compose logs elasticsearch
```

### Logstash ne lit pas les logs
```bash
# Vérifier que Cowrie génère bien du JSON
docker compose logs cowrie
ls -lh cowrie/logs/

# Si cowrie/logs/ est vide → problème de permissions
# Cowrie tourne en uid=999, le dossier doit être accessible en écriture
chmod o+w cowrie/logs
docker compose restart cowrie

# Tester la connexion Logstash → ES
docker compose exec logstash curl http://elasticsearch:9200
```

### `curl localhost:9200` retourne une réponse vide

Le réseau `elk-net` ne doit **pas** avoir `internal: true` dans `docker-compose.yml`,
sinon Docker ne configure pas les règles NAT pour les ports publiés.
Vérifier que la section `networks` ressemble à :
```yaml
elk-net:
  driver: bridge
```

### Le détecteur IA ne trouve pas ES
```bash
# Depuis l'hôte : ES_HOST=localhost
python detector.py --train

# Depuis Docker : ES_HOST=elasticsearch (automatique via env)
docker compose up ai-detector
```

## Structure du projet

```
honeypot_ai/
├── docker-compose.yml
├── README.md
├── cowrie/
│   ├── etc/cowrie.cfg          # Config Cowrie
│   ├── logs/                   # Logs JSON générés (volume)
│   └── dl/                     # Fichiers téléchargés par les attaquants
├── elasticsearch/
│   └── config/elasticsearch.yml
├── logstash/
│   ├── config/logstash.yml
│   └── pipeline/cowrie.conf    # Pipeline de parsing
├── kibana/
│   └── config/kibana.yml
└── ai/
    ├── Dockerfile
    ├── requirements.txt
    ├── detector.py             # DÉFENSEUR — IsolationForest sur logs Cowrie
    ├── honeypot_evader.py      # ATTAQUANT — détecte si la cible est un honeypot
    └── models/                 # Modèle entraîné + rapports JSON
```
