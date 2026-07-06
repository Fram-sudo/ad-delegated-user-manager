#!/usr/bin/env bash
# ==============================================================================
# check-config.sh — Vérifie la configuration AVANT de lancer l'application.
#
# À lancer depuis le dossier du projet, après avoir édité le fichier .env :
#   ./check-config.sh
#
# Ne modifie rien, ne lance pas le conteneur : il se contente de contrôler que
# tout est prêt et signale ce qui manque. Code de sortie 0 si tout est OK,
# 1 si au moins un problème bloquant est détecté.
# ==============================================================================
set -u

GREEN='\033[0;32m'; RED='\033[0;31m'; YELLOW='\033[0;33m'; NC='\033[0m'
ok()   { echo -e "  ${GREEN}[OK]${NC}   $1"; }
err()  { echo -e "  ${RED}[!!]${NC}   $1"; ERRORS=$((ERRORS+1)); }
warn() { echo -e "  ${YELLOW}[? ]${NC}   $1"; WARNINGS=$((WARNINGS+1)); }

ERRORS=0
WARNINGS=0

echo "=============================================="
echo " Vérification de la configuration"
echo "=============================================="

# --- 1. Présence du fichier .env ---
echo ""
echo "1. Fichier .env"
if [ ! -f .env ]; then
    err "Fichier .env introuvable. Lancez d'abord le script d'installation."
    echo ""
    echo "Vérification interrompue."
    exit 1
fi
ok "Fichier .env présent."

# Charge les variables du .env sans les exporter dans l'environnement courant.
# (lecture ligne par ligne pour ne pas exécuter de code)
get_var() { grep -E "^$1=" .env | head -1 | cut -d= -f2-; }

# --- 2. Variables obligatoires renseignées ---
echo ""
echo "2. Variables obligatoires"
REQUIRED="LDAP_SERVER LDAP_DOMAIN LDAP_BASE_DN LDAP_USERS_OU LDAP_PROFILS_OU LDAP_ACCESS_GROUP SVC_USER SVC_PASSWORD ENTREPRISE_NOM SESSION_SECRET"
for var in $REQUIRED; do
    val=$(get_var "$var")
    if [ -z "$val" ]; then
        err "$var est vide."
    else
        ok "$var renseignée."
    fi
done

# --- 3. Valeurs "lab" non modifiées (avertissement) ---
echo ""
echo "3. Valeurs par défaut du lab (à changer en production)"
[ "$(get_var SVC_PASSWORD)" = "change-moi" ] && err "SVC_PASSWORD vaut encore 'change-moi'." || ok "SVC_PASSWORD a été modifié."
[ "$(get_var SESSION_SECRET)" = "une-cle-aleatoire-longue-a-generer" ] && err "SESSION_SECRET n'a pas été généré." || ok "SESSION_SECRET a une valeur."
case "$(get_var LDAP_SERVER)" in
  "") : ;;  # déjà signalé comme vide en section 2
  192.168.10.250) warn "LDAP_SERVER vaut encore l'IP du lab (192.168.10.250). Normal si vous êtes en lab." ;;
  *) ok "LDAP_SERVER personnalisé." ;;
esac

# --- 4. Longueur du SESSION_SECRET ---
echo ""
echo "4. Clé de session"
secret=$(get_var SESSION_SECRET)
if [ "$secret" = "une-cle-aleatoire-longue-a-generer" ]; then
    err "SESSION_SECRET est encore le placeholder : générez une vraie clé."
elif [ "${#secret}" -ge 32 ]; then
    ok "SESSION_SECRET fait ${#secret} caractères (suffisant)."
else
    err "SESSION_SECRET trop court (${#secret} caractères, minimum recommandé 32)."
fi

# --- 5. Cohérence production ---
echo ""
echo "5. Cohérence production (avertissements)"
[ "$(get_var COOKIE_SECURE)" = "false" ] && warn "COOKIE_SECURE=false : acceptable en HTTP/lab, à passer à true derrière un reverse proxy HTTPS." || ok "COOKIE_SECURE=true."
[ -z "$(get_var LDAP_CA_CERT_PATH)" ] && warn "LDAP_CA_CERT_PATH vide : validation du certificat LDAPS désactivée (OK en lab, à activer en prod)." || ok "LDAP_CA_CERT_PATH renseigné."

# --- 6. Logo présent ---
echo ""
echo "6. Logo"
if [ -f app/static/img/logo.png ]; then
    ok "Logo présent (app/static/img/logo.png)."
else
    warn "Logo absent : déposez-le dans app/static/img/logo.png (l'appli fonctionne sans, mais l'image sera cassée)."
fi

# --- 7. Connectivité réseau vers le DC (port LDAPS 636) ---
echo ""
echo "7. Connectivité vers le contrôleur de domaine (LDAPS, port 636)"
dc=$(get_var LDAP_SERVER)
if command -v nc >/dev/null 2>&1; then
    if nc -z -w 3 "$dc" 636 2>/dev/null; then
        ok "Le port 636 (LDAPS) répond sur $dc."
    else
        warn "Le port 636 (LDAPS) ne répond pas sur $dc (DC éteint, pare-feu, ou IP à corriger ?)."
    fi
else
    warn "Commande 'nc' (netcat) absente : test de connectivité ignoré. (apt install netcat-openbsd pour l'activer)"
fi

# --- Bilan ---
echo ""
echo "=============================================="
if [ "$ERRORS" -eq 0 ]; then
    echo -e " ${GREEN}Configuration OK${NC} ($WARNINGS avertissement(s))."
    echo " Vous pouvez lancer : docker compose up --build -d"
    echo "=============================================="
    exit 0
else
    echo -e " ${RED}$ERRORS problème(s) bloquant(s)${NC}, $WARNINGS avertissement(s)."
    echo " Corrigez le fichier .env puis relancez ./check-config.sh"
    echo "=============================================="
    exit 1
fi
