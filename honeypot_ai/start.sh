#!/usr/bin/env bash
set -euo pipefail
 
# ─── Couleurs ────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

info()    { echo -e "${CYAN}[INFO]${RESET}  $*"; }
success() { echo -e "${GREEN}[OK]${RESET}    $*"; }
warn()    { echo -e "${YELLOW}[WARN]${RESET}  $*"; }
error()   { echo -e "${RED}[ERREUR]${RESET} $*"; exit 1; }
step()    { echo -e "\n${BOLD}━━━ $* ━━━${RESET}"; }

# ─── Arguments ───────────────────────────────────────────────────
FULL_RESET=false
for arg in "$@"; do
    case "$arg" in
        --full|-f) FULL_RESET=true ;;
        --help|-h)
            echo "Usage: ./start.sh [--full]"
            echo ""
            echo "  (aucun argument)  Supprime les conteneurs, garde les images en cache"
            echo "  --full | -f       Supprime les conteneurs ET les images (rebuild complet)"
            exit 0 ;;
        *) echo "Argument inconnu : $arg. Utilisez --help"; exit 1 ;;
    esac
done

# ─── Se placer dans le répertoire du script ──────────────────────
cd "$(dirname "$0")"

echo -e "${BOLD}"
echo "  ██╗  ██╗ ██████╗ ███╗   ██╗███████╗██╗   ██╗██████╗  ██████╗ ████████╗"
echo "  ██║  ██║██╔═══██╗████╗  ██║██╔════╝╚██╗ ██╔╝██╔══██╗██╔═══██╗╚══██╔══╝"
echo "  ███████║██║   ██║██╔██╗ ██║█████╗   ╚████╔╝ ██████╔╝██║   ██║   ██║   "
echo "  ██╔══██║██║   ██║██║╚██╗██║██╔══╝    ╚██╔╝  ██╔═══╝ ██║   ██║   ██║   "
echo "  ██║  ██║╚██████╔╝██║ ╚████║███████╗   ██║   ██║     ╚██████╔╝   ██║   "
echo "  ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚═╝      ╚═════╝    ╚═╝   "
echo "                         Cowrie + ELK + IsolationForest AI"
echo -e "${RESET}"

# ─── 1. Vérification des prérequis ───────────────────────────────
step "Vérification des prérequis"

command -v docker &>/dev/null        || error "Docker n'est pas installé."
command -v docker compose &>/dev/null || error "Docker Compose v2 n'est pas installé."
success "Docker $(docker --version | awk '{print $3}' | tr -d ',')"
success "Docker Compose $(docker compose version --short)"

# vm.max_map_count requis par Elasticsearch
CURRENT_MMC=$(cat /proc/sys/vm/max_map_count)
if [ "$CURRENT_MMC" -lt 262144 ]; then
    warn "vm.max_map_count=$CURRENT_MMC < 262144 requis par Elasticsearch"
    info "Application de la correction (sudo requis)..."
    sudo sysctl -w vm.max_map_count=262144 || error "Impossible de modifier vm.max_map_count"
    success "vm.max_map_count mis à jour"
else
    success "vm.max_map_count=$CURRENT_MMC (OK)"
fi

# ─── 2. Nettoyage des conteneurs existants ───────────────────────
step "Nettoyage des conteneurs existants"

CONTAINERS=(cowrie elasticsearch logstash kibana ai-detector)
FOUND=0

for c in "${CONTAINERS[@]}"; do
    if docker ps -a --format '{{.Names}}' | grep -qx "$c"; then
        FOUND=1
        break
    fi
done

if [ "$FOUND" -eq 1 ]; then
    if [ "$FULL_RESET" = true ]; then
        warn "Mode --full : suppression des conteneurs ET des images..."
        docker compose down --rmi all --remove-orphans 2>/dev/null || true
        success "Conteneurs + images supprimés"
    else
        warn "Des conteneurs existants ont été détectés — suppression en cours..."
        docker compose down --remove-orphans 2>/dev/null || true
        success "Conteneurs supprimés (images conservées)"
    fi
else
    if [ "$FULL_RESET" = true ]; then
        info "Mode --full : suppression des images existantes..."
        docker compose down --rmi all 2>/dev/null || true
        success "Images supprimées"
    else
        info "Aucun conteneur existant — démarrage propre"
    fi
fi

# ─── 3. Création des dossiers de volumes ─────────────────────────
step "Préparation des volumes locaux"

mkdir -p cowrie/logs cowrie/dl ai/models
success "Dossiers prêts"

# ─── 4. Téléchargement / build des images ────────────────────────
step "Préparation des images Docker"

if [ "$FULL_RESET" = true ]; then
    info "Rebuild complet des images (--full activé)..."
    info "Cela peut prendre 10-20 min (~3 Go)..."
    docker compose pull cowrie elasticsearch logstash kibana
    docker compose build --no-cache ai-detector
else
    info "Mise à jour des images (cache conservé)..."
    docker compose pull cowrie elasticsearch logstash kibana
    docker compose build ai-detector
fi
success "Images prêtes"

# ─── 5. Lancement de la stack principale ─────────────────────────
step "Démarrage de la stack (Cowrie + ELK)"

docker compose up -d cowrie elasticsearch logstash kibana
success "Conteneurs démarrés"

# ─── 6. Attente qu'Elasticsearch soit prêt ───────────────────────
step "Attente d'Elasticsearch"

info "Elasticsearch démarre, patientez..."
MAX_WAIT=180
ELAPSED=0
until [ "$(docker inspect --format='{{.State.Health.Status}}' elasticsearch 2>/dev/null)" = "healthy" ]; do
    if [ "$ELAPSED" -ge "$MAX_WAIT" ]; then
        error "Elasticsearch n'est pas healthy après ${MAX_WAIT}s. Consultez : docker compose logs elasticsearch"
    fi
    printf "."
    sleep 5
    ELAPSED=$((ELAPSED + 5))
done
echo ""
success "Elasticsearch opérationnel (${ELAPSED}s)"

# ─── 7. Attente que Kibana soit prêt ─────────────────────────────
step "Attente de Kibana"

info "Kibana démarre, patientez..."
ELAPSED=0
until [ "$(docker inspect --format='{{.State.Health.Status}}' kibana 2>/dev/null)" = "healthy" ]; do
    if [ "$ELAPSED" -ge "$MAX_WAIT" ]; then
        warn "Kibana met du temps — il sera disponible dans quelques instants sur http://localhost:5601"
        break
    fi
    printf "."
    sleep 5
    ELAPSED=$((ELAPSED + 5))
done
echo ""
success "Kibana opérationnel (${ELAPSED}s)"

# ─── 8. Récapitulatif ────────────────────────────────────────────
step "Tout est prêt"

echo ""
echo -e "  ${GREEN}${BOLD}Services actifs :${RESET}"
docker compose ps --format "table {{.Name}}\t{{.Status}}\t{{.Ports}}" \
  | grep -v "^$" | while IFS= read -r line; do echo "  $line"; done

echo ""
echo -e "  ${CYAN}${BOLD}Accès :${RESET}"
echo -e "  • Kibana        →  ${BOLD}http://localhost:5601${RESET}"
echo -e "  • Elasticsearch →  ${BOLD}http://localhost:9200${RESET}"
echo -e "  • SSH Honeypot  →  ${BOLD}ssh root@localhost -p 2222${RESET}"
echo ""
echo -e "  ${YELLOW}${BOLD}Simuler une attaque :${RESET}"
echo -e "  ${YELLOW}  for i in \$(seq 1 20); do ssh -o StrictHostKeyChecking=no -o ConnectTimeout=3 -p 2222 root@localhost 2>/dev/null || true; done${RESET}"
echo ""
echo -e "  ${YELLOW}${BOLD}Lancer le détecteur IA :${RESET}"
echo -e "  ${YELLOW}  docker compose up ai-detector${RESET}"
echo ""
echo -e "  ${YELLOW}${BOLD}Arrêter la stack :${RESET}"
echo -e "  ${YELLOW}  docker compose down${RESET}"
echo ""
echo -e "  ${YELLOW}${BOLD}Relancer après une modification de code :${RESET}"
echo -e "  ${YELLOW}  ./start.sh --full   ${RESET}← supprime aussi les images (rebuild complet)"
echo ""
