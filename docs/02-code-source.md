# Outil de gestion déléguée des accès Active Directory

## Documentation technique — Étape 2/2 : Code source intégral commenté (v1.1.3)

Chaque fichier ci-dessous est présenté avec : un header standardisé, des docstrings/commentaires explicatifs, et un exemple d'utilisation. L'ordre suit l'arborescence de l'étape 1.

> **Note de version** : la 1.1.0 a intégré la passe de sécurisation ; la **1.1.1** ajoute la robustesse (fermeture garantie des connexions LDAP, validation d'entrée côté serveur). Nouveautés signalées par **[v1.1.0]** et **[v1.1.1]**. Nouveaux fichiers depuis la 1.0.0 : `app/audit.py`, `app/static/js/manage.js`, `entrypoint.sh`.

---

## Sommaire

1. [`app/config.py`](#1-appconfigpy)
2. [`app/audit.py`](#2-appauditpy) **[v1.1.0]**
3. [`app/auth/ldap_auth.py`](#3-appauthldap_authpy)
4. [`app/ad/ad_service.py`](#4-appadad_servicepy)
5. [`app/documents/typst_gen.py`](#5-appdocumentstypst_genpy)
6. [`app/documents/templates/*.typ.j2`](#6-appdocumentstemplatestypj2)
7. [`app/main.py`](#7-appmainpy)
8. [`app/templates/*.html`](#8-apptemplateshtml)
9. [`app/static/js/manage.js`](#9-appstaticjsmanagejs) **[v1.1.0]**
10. [`app/static/style.css`](#10-appstaticstylecss)
11. [`Dockerfile` + `entrypoint.sh`](#11-dockerfile--entrypointsh) **[v1.1.0]**
12. [`check-config.sh`](#12-check-configsh) **[v1.1.2]**

---

# 1. `app/config.py`

```python
"""
================================================================================
Projet      : Outil de gestion déléguée des accès Active Directory
Fichier     : app/config.py
Rôle        : Point d'entrée UNIQUE de lecture des variables d'environnement.
              Aucun autre fichier du projet ne doit appeler os.getenv()
              directement — tout passe par les constantes exposées ici.
Dépendances : python-dotenv
Version     : 1.1.0
================================================================================

[v1.1.0] Ajout de 4 variables de sécurité : LDAP_CA_CERT_PATH (validation du
certificat LDAPS), COOKIE_SECURE (cookie de session HTTPS-only),
RATE_LIMIT_LOGIN (limite de tentatives de connexion), AUDIT_LOG_PATH
(fichier du journal d'audit).

Exemple d'utilisation :
    from app.config import LDAP_SERVER, COOKIE_SECURE, RATE_LIMIT_LOGIN
    print(LDAP_SERVER)  # "192.168.10.250"
"""
import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

# --- Connexion Active Directory ---
# 🔧 ADAPTATION CLIENT : ces 3 valeurs identifient le domaine cible.
LDAP_SERVER = os.getenv("LDAP_SERVER")
LDAP_DOMAIN = os.getenv("LDAP_DOMAIN")
LDAP_BASE_DN = os.getenv("LDAP_BASE_DN")

# 🔧 ADAPTATION CLIENT : LDAP_USERS_OU sert de repli si un profil n'a pas
# d'OU configurée dans son attribut 'info'.
LDAP_USERS_OU = os.getenv("LDAP_USERS_OU")
LDAP_PROFILS_OU = os.getenv("LDAP_PROFILS_OU")

LDAP_ACCESS_GROUP = os.getenv("LDAP_ACCESS_GROUP")

# [v1.1.0] Chemin vers le certificat de la CA du client, pour valider le
# certificat LDAPS du contrôleur de domaine. Vide en lab (validation
# désactivée, voir ad_service.get_service_connection) ; à renseigner en
# production avec le certificat de la CA du client.
LDAP_CA_CERT_PATH = os.getenv("LDAP_CA_CERT_PATH", "").strip() or None

# --- Compte de service ---
# 🔧 ADAPTATION CLIENT — SÉCURITÉ : en production, ne pas laisser
# SVC_PASSWORD en clair. Migrer vers un vault de secrets.
SVC_USER = os.getenv("SVC_USER")
SVC_PASSWORD = os.getenv("SVC_PASSWORD")

# --- Documents générés ---
DATA_DIR = Path("data")
ENTREPRISE_NOM = os.getenv("ENTREPRISE_NOM", "Entreprise")
RGPD_CONTACT_DPO = os.getenv("RGPD_CONTACT_DPO", "")

# --- Application web ---
# Clé de signature des cookies de session.
# 🔧 ADAPTATION CLIENT : générer une valeur unique par environnement avec
# python3 -c "import secrets; print(secrets.token_hex(32))"
SESSION_SECRET = os.getenv("SESSION_SECRET")

# [v1.1.0] Cookie de session marqué "Secure" (envoyé uniquement en HTTPS).
# À activer (true) dès que l'application est servie derrière TLS.
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "false").strip().lower() == "true"

# [v1.1.0] Limite de tentatives de connexion (syntaxe slowapi, ex: "5/minute").
RATE_LIMIT_LOGIN = os.getenv("RATE_LIMIT_LOGIN", "5/minute")

# [v1.1.0] Fichier de journal d'audit applicatif (qui a fait quoi, quand).
AUDIT_LOG_PATH = os.getenv("AUDIT_LOG_PATH", "data/audit.log")
```

---

# 2. `app/audit.py` **[v1.1.0 : nouveau]**

```python
"""
================================================================================
Projet      : Outil de gestion déléguée des accès Active Directory
Fichier     : app/audit.py
Rôle        : Journal d'audit applicatif. Trace qui a fait quoi, quand, sur
              quelle ressource cible, avec quel résultat. Une ligne JSON par
              événement (format JSON Lines), facile à ingérer plus tard par
              un outil de log centralisé (ELK, Loki, etc.).
Dépendances : aucune (bibliothèque standard uniquement)
Version     : 1.1.0
================================================================================

Le fichier de destination est configuré par AUDIT_LOG_PATH (défaut
data/audit.log). Le dossier parent est créé automatiquement si besoin.

Exemple d'utilisation :
    from app.audit import log_action

    log_action("j.martin", "create_user", target="jma")
    # -> ajoute dans data/audit.log :
    # {"timestamp": "...", "actor": "j.martin", "action": "create_user",
    #  "target": "jla", "outcome": "success", "details": ""}

    log_action("j.martin", "reset_password", target="jma",
               outcome="failure", details="unwillingToPerform")
"""
import json
from datetime import datetime, timezone
from pathlib import Path

from app.config import AUDIT_LOG_PATH


def log_action(actor: str, action: str, target: str = "", outcome: str = "success", details: str = "") -> None:
    """Écrit une ligne d'audit dans le fichier configuré par AUDIT_LOG_PATH.

    Args:
        actor: identifiant de la personne à l'origine de l'action (ou
            l'identifiant saisi, s'il s'agit d'une tentative de connexion).
        action: nom court de l'action (ex: "login", "create_user",
            "reset_password", "change_profile", "download_document").
        target: identifiant de la ressource concernée (ex: sAMAccountName),
            optionnel.
        outcome: "success" (défaut) ou "failure".
        details: message complémentaire, notamment le détail technique
            d'une erreur en cas d'échec.

    Exemple:
        >>> log_action("j.martin", "change_profile", target="jma",
        ...            details="nouveau profil: Production")
    """
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "actor": actor,
        "action": action,
        "target": target,
        "outcome": outcome,
        "details": details,
    }
    path = Path(AUDIT_LOG_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
```

---

# 3. `app/auth/ldap_auth.py`

```python
"""
================================================================================
Projet      : Outil de gestion déléguée des accès Active Directory
Fichier     : app/auth/ldap_auth.py
Rôle        : Authentification et autorisation des personnes utilisant
              l'application (à ne pas confondre avec le compte de service
              qui, lui, écrit dans l'AD — voir app/ad/ad_service.py).
Dépendances : ldap3
Version     : 1.1.0
================================================================================

Principe de séparation stricte (règle d'architecture n°1) :
  1. authenticate_user() vérifie l'IDENTITÉ via un bind LDAP avec les
     identifiants saisis. Le mot de passe n'est jamais stocké.
  2. is_authorized() vérifie l'AUTORISATION via le COMPTE DE SERVICE, en
     contrôlant l'appartenance à un groupe AD dédié.

Exemple d'utilisation :
    from app.auth.ldap_auth import authenticate_user, is_authorized

    if not authenticate_user("j.martin", "motdepasse_saisi"):
        return "Identifiants invalides"
    if not is_authorized("j.martin"):
        return "Accès non autorisé"
"""
from ldap3 import Server, Connection, ALL, SUBTREE
from ldap3.utils.conv import escape_filter_chars

from app.config import LDAP_SERVER, LDAP_DOMAIN, LDAP_BASE_DN, LDAP_ACCESS_GROUP, SVC_USER, SVC_PASSWORD


def authenticate_user(username: str, password: str) -> bool:
    """Vérifie les identifiants via un bind LDAP avec le compte de
    l'utilisateur lui-même (pas le compte de service).

    Args:
        username: identifiant de connexion (sAMAccountName), sans préfixe
            de domaine (ajouté automatiquement).
        password: mot de passe saisi, utilisé une seule fois puis jamais
            conservé.

    Returns:
        True si le bind réussit, False sinon (causes volontairement
        indifférenciées pour ne pas renseigner un attaquant).

    Exemple:
        >>> authenticate_user("j.martin", "MotDePasseCorrect123!")
        True
    """
    server = Server(LDAP_SERVER, get_info=ALL)
    try:
        conn = Connection(
            server,
            user=f"{LDAP_DOMAIN}\\{username}",
            password=password,
            auto_bind=True,
        )
        conn.unbind()
        return True
    except Exception:
        return False


def is_authorized(username: str) -> bool:
    """Vérifie l'appartenance au groupe d'accès à l'application, via le
    COMPTE DE SERVICE (l'utilisateur final n'a aucun droit de lecture
    direct sur l'annuaire).

    Le filtre utilise la règle de correspondance récursive
    memberOf:1.2.840.113556.1.4.1941:= (LDAP_MATCHING_RULE_IN_CHAIN), qui
    capture l'appartenance directe ET imbriquée.

    Args:
        username: identifiant déjà authentifié.

    Returns:
        True si l'utilisateur est membre (direct ou imbriqué) du groupe
        LDAP_ACCESS_GROUP.

    Exemple:
        >>> is_authorized("j.martin")
        True
    """
    server = Server(LDAP_SERVER, get_info=ALL)
    conn = Connection(
        server,
        user=f"{LDAP_DOMAIN}\\{SVC_USER}",
        password=SVC_PASSWORD,
        auto_bind=True,
    )

    escaped_username = escape_filter_chars(username)
    # 🔧 ADAPTATION CLIENT : le chemin d'OU du groupe d'accès
    # ("OU=Groupes,OU=Delegation-UserCreator") est codé en dur et doit
    # rester cohérent avec l'emplacement réel de LDAP_ACCESS_GROUP.
    conn.search(
        search_base=LDAP_BASE_DN,
        search_filter=(
            f"(&(objectClass=user)(sAMAccountName={escaped_username})"
            f"(memberOf:1.2.840.113556.1.4.1941:=CN={LDAP_ACCESS_GROUP},"
            f"OU=Groupes,OU=Delegation-UserCreator,{LDAP_BASE_DN}))"
        ),
        search_scope=SUBTREE,
        attributes=["sAMAccountName"],
    )
    authorized = len(conn.entries) > 0
    conn.unbind()
    return authorized
```

---

# 4. `app/ad/ad_service.py`

**[v1.1.1]** Deux ajouts de robustesse par rapport à la v1.1.0 : la classe `ValidationError` et la fonction `validate_user_input()` (validation des saisies prénom/nom/email AVANT tout contact avec l'AD), et un `try/finally` dans `create_user()` garantissant la fermeture de la connexion au contrôleur de domaine même en cas d'exception (évite les fuites de connexion côté DC). Le code ci-dessous est la version exacte déployée.

```python
"""
Toute la logique métier de création/recherche/gestion d'utilisateurs AD.
"""
import string
import secrets
import unicodedata
import re
import ssl
import logging
from ldap3 import Server, Connection, ALL, SUBTREE, BASE, MODIFY_REPLACE, Tls
from ldap3.utils.conv import escape_filter_chars

from app.config import (
    LDAP_SERVER, LDAP_DOMAIN, LDAP_BASE_DN, LDAP_USERS_OU,
    LDAP_PROFILS_OU, SVC_USER, SVC_PASSWORD, LDAP_CA_CERT_PATH
)

AMBIGUOUS_CHARS = "0il"
logger = logging.getLogger("uvicorn.error")
_cert_warning_logged = False


class ValidationError(Exception):
    """[v1.1.1] Erreur de validation d'une entrée utilisateur (prénom, nom,
    email vides ou invalides). Distincte des erreurs LDAP : elle correspond à
    une saisie fautive, pas à un incident d'infrastructure, et son message
    est sûr à afficher tel quel à l'utilisateur."""
    pass


def get_service_connection() -> Connection:
    global _cert_warning_logged
    if LDAP_CA_CERT_PATH:
        tls = Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=LDAP_CA_CERT_PATH)
    else:
        tls = Tls(validate=ssl.CERT_NONE)
        if not _cert_warning_logged:
            logger.warning(
                "LDAP_CA_CERT_PATH non configuré : validation du certificat LDAPS "
                "DESACTIVEE. Acceptable en lab, a corriger avant toute mise en production."
            )
            _cert_warning_logged = True
    server = Server(LDAP_SERVER, port=636, use_ssl=True, tls=tls, get_info=ALL)
    return Connection(
        server,
        user=f"{LDAP_DOMAIN}\\{SVC_USER}",
        password=SVC_PASSWORD,
        auto_bind=True,
    )


def _strip_accents(text: str) -> str:
    normalized = unicodedata.normalize('NFKD', text)
    return ''.join(c for c in normalized if not unicodedata.combining(c))


def _split_name_parts(name: str) -> list[str]:
    cleaned = _strip_accents(name).lower()
    return [p for p in re.split(r'[\s\-]+', cleaned) if p]


def _capitalize_first(word: str) -> str:
    return word[0].upper() + word[1:].lower() if word else word


def normalize_prenom(prenom: str) -> str:
    return re.sub(r"[^\s\-]+", lambda m: _capitalize_first(m.group()), prenom.strip())


def normalize_nom(nom: str) -> str:
    return nom.strip().upper()


# [v1.1.1] Validation d'entrée côté serveur.
# Le formulaire HTML a un attribut "required", mais c'est une barrière
# uniquement côté navigateur, contournable (requête forgée, champ d'espaces).
# On valide donc systématiquement côté serveur AVANT d'ouvrir la moindre
# connexion à l'AD.
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def validate_user_input(prenom: str, nom: str, email: str) -> None:
    """[v1.1.1] Valide les champs du formulaire de création avant tout
    contact avec l'AD.

    Vérifie que prénom et nom contiennent au moins une lettre exploitable
    (sinon generate_samaccountname planterait), et que l'email a une forme
    plausible.

    Args:
        prenom, nom, email: valeurs brutes issues du formulaire.

    Raises:
        ValidationError: si un champ est vide, ne contient aucune lettre
            exploitable, ou si l'email est mal formé. Le message est sûr à
            afficher à l'utilisateur.

    Exemple:
        >>> validate_user_input("Jean", "Martin", "j.martin@example.com")  # OK
        >>> validate_user_input("   ", "Martin", "g@example.com")
        Traceback (most recent call last):
        ...
        app.ad.ad_service.ValidationError: Le prénom est vide ou invalide.
    """
    if not _split_name_parts(prenom or ""):
        raise ValidationError("Le prénom est vide ou invalide.")
    if not _split_name_parts(nom or ""):
        raise ValidationError("Le nom est vide ou invalide.")
    if not email or not _EMAIL_RE.match(email.strip()):
        raise ValidationError("L'adresse email est vide ou invalide.")


def generate_samaccountname(prenom: str, nom: str, conn: Connection) -> str:
    prenom_parts = _split_name_parts(prenom)
    nom_parts = _split_name_parts(nom)
    # [v1.1.1] Garde-fou : ne devrait jamais arriver si validate_user_input a
    # été appelé en amont, mais protège contre un appel direct sans validation.
    if not prenom_parts or not nom_parts:
        raise ValidationError("Prénom ou nom vide : impossible de générer un identifiant.")
    first_initial = prenom_parts[0][0]

    def exists(sam: str) -> bool:
        conn.search(
            search_base=LDAP_BASE_DN,
            search_filter=f"(sAMAccountName={escape_filter_chars(sam)})",
            search_scope=SUBTREE,
            attributes=["sAMAccountName"],
        )
        return len(conn.entries) > 0

    if len(nom_parts) > 1:
        candidate = first_initial + ''.join(p[0] for p in nom_parts)
        extra = 2
        while exists(candidate):
            candidate = first_initial + ''.join(p[0] for p in nom_parts[:-1]) + nom_parts[-1][:extra]
            extra += 1
        return candidate
    else:
        length = 2
        candidate = first_initial + nom_parts[0][:length]
        while exists(candidate):
            length += 1
            candidate = first_initial + nom_parts[0][:length]
        return candidate


def generate_password(length: int = 16) -> str:
    special = "!@#$%^&*-_"
    alphabet = ''.join(c for c in (string.ascii_letters + string.digits + special) if c not in AMBIGUOUS_CHARS)
    while True:
        pwd = ''.join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.islower() for c in pwd) and any(c.isupper() for c in pwd)
                and any(c.isdigit() for c in pwd) and any(c in special for c in pwd)):
            return pwd


def list_profils(conn: Connection) -> list[str]:
    conn.search(
        search_base=LDAP_PROFILS_OU,
        search_filter="(&(objectClass=group)(cn=PROFIL-*))",
        search_scope=SUBTREE,
        attributes=["cn"],
    )
    return [str(entry.cn).replace("PROFIL-", "") for entry in conn.entries]


def get_profil_group_dns(conn: Connection, profil: str) -> list[str]:
    conn.search(
        search_base=LDAP_PROFILS_OU,
        search_filter=f"(cn=PROFIL-{escape_filter_chars(profil)})",
        search_scope=SUBTREE,
        attributes=["member"],
    )
    if not conn.entries:
        return []
    return list(conn.entries[0].member.values)


def get_profil_ou(profil: str, conn: Connection) -> str | None:
    conn.search(
        search_base=LDAP_PROFILS_OU,
        search_filter=f"(cn=PROFIL-{escape_filter_chars(profil)})",
        search_scope=SUBTREE,
        attributes=["info"],
    )
    if not conn.entries or not conn.entries[0].info:
        return None
    return str(conn.entries[0].info)


def generate_unique_dn(display_name: str, conn: Connection, base_ou: str) -> str:
    candidate_cn = display_name
    suffix = 2
    while True:
        conn.search(
            search_base=base_ou,
            search_filter=f"(cn={escape_filter_chars(candidate_cn)})",
            search_scope=SUBTREE,
            attributes=["cn"],
        )
        if not conn.entries:
            return f"CN={candidate_cn},{base_ou}"
        candidate_cn = f"{display_name} ({suffix})"
        suffix += 1


def get_user_by_sam(sam: str, conn: Connection) -> dict | None:
    conn.search(
        search_base=LDAP_USERS_OU,
        search_filter=f"(sAMAccountName={escape_filter_chars(sam)})",
        search_scope=SUBTREE,
        attributes=["distinguishedName", "displayName", "sAMAccountName", "mail", "memberOf", "userAccountControl"],
    )
    if not conn.entries:
        return None
    entry = conn.entries[0]
    groups = [str(g).split(',')[0].replace('CN=', '') for g in entry.memberOf.values] if entry.memberOf else []
    disabled = int(entry.userAccountControl.value) & 2 == 2
    dn = str(entry.entry_dn)
    return {
        'dn': dn,
        'display_name': str(entry.displayName) if entry.displayName else '',
        'sam_account_name': str(entry.sAMAccountName),
        'email': str(entry.mail) if entry.mail else '',
        'groups': groups,
        'disabled': disabled,
        'current_ou': dn.split(',', 1)[1],
    }


def set_password(dn: str, password: str, conn: Connection) -> None:
    encoded_pwd = f'"{password}"'.encode('utf-16-le')
    conn.modify(dn, {'unicodePwd': [(MODIFY_REPLACE, [encoded_pwd])]})
    if conn.result['result'] != 0:
        raise Exception(f"Erreur réinitialisation mot de passe : {conn.result['description']}")


def enable_account(dn: str, conn: Connection) -> None:
    conn.modify(dn, {'userAccountControl': [(MODIFY_REPLACE, [512])]})
    if conn.result['result'] != 0:
        raise Exception(f"Erreur réactivation du compte : {conn.result['description']}")


def change_profile(dn: str, new_profil: str, conn: Connection) -> str:
    conn.search(search_base=dn, search_filter="(objectClass=user)", search_scope=BASE, attributes=["memberOf"])
    if not conn.entries:
        raise Exception("Utilisateur introuvable")

    current_groups = list(conn.entries[0].memberOf.values) if conn.entries[0].memberOf else []
    rdn = dn.split(',', 1)[0]

    for group_dn in current_groups:
        conn.extend.microsoft.remove_members_from_groups([dn], [group_dn])

    target_ou = get_profil_ou(new_profil, conn)
    if not target_ou:
        raise Exception(f"Aucune OU configurée pour le profil {new_profil} (champ 'info' du groupe PROFIL-{new_profil} vide)")
    conn.modify_dn(dn, rdn, new_superior=target_ou)
    if conn.result['result'] != 0:
        raise Exception(f"Erreur déplacement OU : {conn.result['description']}")
    new_dn = f"{rdn},{target_ou}"

    group_dns = get_profil_group_dns(conn, new_profil)
    for group_dn in group_dns:
        conn.extend.microsoft.add_members_to_groups([new_dn], [group_dn])

    return new_dn


def create_user(prenom: str, nom: str, email: str, profil: str) -> dict:
    # [v1.1.1] Validation AVANT d'ouvrir toute connexion : une saisie fautive
    # ne doit jamais consommer de connexion au contrôleur de domaine.
    validate_user_input(prenom, nom, email)

    # [v1.1.1] try/finally : la connexion au DC est TOUJOURS fermée, même si
    # une exception survient en cours de route (sinon fuite de connexion côté
    # AD, pouvant à terme épuiser les connexions disponibles du DC).
    conn = get_service_connection()
    try:
        sam = generate_samaccountname(prenom, nom, conn)
        password = generate_password()

        prenom = normalize_prenom(prenom)
        nom = normalize_nom(nom)
        display_name = f"{prenom} {nom}"

        target_ou = get_profil_ou(profil, conn) or LDAP_USERS_OU
        dn = generate_unique_dn(display_name, conn, target_ou)

        conn.add(dn, ['top', 'person', 'organizationalPerson', 'user'], {
            'sAMAccountName': sam,
            'userPrincipalName': email,
            'givenName': prenom,
            'sn': nom,
            'displayName': display_name,
            'name': display_name,
            'mail': email,
        })
        if conn.result['result'] != 0:
            raise Exception(f"Erreur création utilisateur : {conn.result['description']}")

        encoded_pwd = f'"{password}"'.encode('utf-16-le')
        conn.modify(dn, {'unicodePwd': [(MODIFY_REPLACE, [encoded_pwd])]})
        if conn.result['result'] != 0:
            raise Exception(f"Erreur définition mot de passe : {conn.result['description']}")

        # userAccountControl = 512 : compte normal, activé.
        conn.modify(dn, {'userAccountControl': [(MODIFY_REPLACE, [512])]})

        group_dns = get_profil_group_dns(conn, profil)
        for group_dn in group_dns:
            conn.extend.microsoft.add_members_to_groups([dn], [group_dn])

        return {
            'sam_account_name': sam,
            'upn': email,
            'password': password,
            'display_name': display_name,
            'groups': [g.split(',')[0].replace('CN=', '') for g in group_dns],
        }
    finally:
        conn.unbind()


def search_users(query: str, conn: Connection) -> list[dict]:
    query = query.strip()
    base_filter = "(&(objectClass=user)(objectCategory=person))"

    if query:
        escaped = escape_filter_chars(query)
        search_filter = (
            f"(&(objectClass=user)(objectCategory=person)"
            f"(|(displayName=*{escaped}*)(sAMAccountName=*{escaped}*)(mail=*{escaped}*)))"
        )
    else:
        search_filter = base_filter

    conn.search(
        search_base=LDAP_USERS_OU,
        search_filter=search_filter,
        search_scope=SUBTREE,
        attributes=["displayName", "sAMAccountName", "mail", "memberOf", "userAccountControl"],
    )
    results = []
    for entry in conn.entries:
        groups = [
            str(g).split(',')[0].replace('CN=', '')
            for g in entry.memberOf.values
        ] if entry.memberOf else []
        disabled = int(entry.userAccountControl.value) & 2 == 2
        results.append({
            'display_name': str(entry.displayName) if entry.displayName else '',
            'sam_account_name': str(entry.sAMAccountName),
            'email': str(entry.mail) if entry.mail else '',
            'groups': groups,
            'disabled': disabled,
        })
    return sorted(results, key=lambda u: u['display_name'].lower())
```

---

# 5. `app/documents/typst_gen.py`

```python
"""
================================================================================
Projet      : Outil de gestion déléguée des accès Active Directory
Fichier     : app/documents/typst_gen.py
Rôle        : Génération des 3 documents PDF (identifiants + charte, RGPD,
              règlement intérieur) à partir de templates Typst, via le
              package Python `typst` (compilation en mémoire, sans binaire
              externe).
Dépendances : typst, jinja2
Version     : 1.1.0
================================================================================

Organisation sur disque : data/<date_creation>/<samaccountname>/*.pdf
Le dossier est RETROUVÉ (jamais recréé à une nouvelle date) si l'utilisateur
en a déjà un, pour que les régénérations rangent au même endroit.

Exemple d'utilisation :
    from app.documents import typst_gen
    user = ad_service.create_user("Jean", "Martin", "j.martin@example.com", "Commercial")
    typst_gen.generate_all_documents(user, user['password'], "Commercial")
    # -> écrit les 3 PDF dans data/2026-07-03/gdo/
"""
from pathlib import Path
from datetime import date
import typst
from jinja2 import Environment, FileSystemLoader

from app.config import DATA_DIR, ENTREPRISE_NOM, RGPD_CONTACT_DPO

TEMPLATES_DIR = Path(__file__).parent / "templates"
_env = Environment(loader=FileSystemLoader(TEMPLATES_DIR))


def _escape_typst(value) -> str:
    """Filtre Jinja2 : échappe backslash et guillemets pour une insertion
    sûre dans une chaîne Typst. Utilisé via {{ variable | typst_escape }}."""
    return str(value).replace('\\', '\\\\').replace('"', '\\"')


_env.filters['typst_escape'] = _escape_typst


def find_existing_user_folder(sam: str) -> Path | None:
    """Cherche le dossier de documents d'un utilisateur s'il existe déjà
    (data/*/<sam>), sans en créer. Utilisé pour l'affichage des liens.

    Returns:
        Le chemin existant, ou None.

    Exemple:
        >>> find_existing_user_folder("gdo")
        PosixPath('data/2026-07-03/gdo')
    """
    for existing in DATA_DIR.glob(f"*/{sam}"):
        if existing.is_dir():
            return existing
    return None


def find_user_folder(sam: str) -> Path:
    """Comme find_existing_user_folder(), mais CRÉE le dossier (date du
    jour) s'il n'existe pas. Utilisé par les fonctions de génération.

    Exemple:
        >>> find_user_folder("gdo")
        PosixPath('data/2026-07-03/gdo')
    """
    existing = find_existing_user_folder(sam)
    if existing:
        return existing
    folder = DATA_DIR / date.today().isoformat() / sam
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def _render_and_compile(template_name: str, context: dict, output_path: Path) -> None:
    """Rend un template Jinja2 (.typ.j2) puis le compile en PDF via typst
    (en mémoire, aucun .typ intermédiaire sur disque)."""
    template = _env.get_template(template_name)
    rendered = template.render(**context)
    typst.compile(input=rendered.encode('utf-8'), output=str(output_path))


def _base_context(user: dict) -> dict:
    """Construit le contexte commun aux 3 templates à partir des infos
    utilisateur et de la config entreprise."""
    return {
        'nom_complet': user['display_name'],
        'identifiant': user.get('sam_account_name', ''),
        'email': user.get('email') or user.get('upn', ''),
        'profil': user.get('profil', ''),
        'date_creation': date.today().strftime('%d/%m/%Y'),
        'nom_entreprise': ENTREPRISE_NOM,
        'contact_dpo': RGPD_CONTACT_DPO,
    }


def generate_all_documents(user: dict, password: str, profil: str) -> Path:
    """Génère les 3 documents (typiquement à la création, quand le mot de
    passe en clair est disponible).

    Returns:
        Le dossier où les 3 PDF ont été écrits.

    Exemple:
        >>> generate_all_documents(user, "Kx7-Bpq9Rw2Q", "Commercial")
        PosixPath('data/2026-07-03/gdo')
    """
    sam = user['sam_account_name']
    folder = find_user_folder(sam)
    context = _base_context(user)
    context['mot_de_passe'] = password
    context['profil'] = profil

    _render_and_compile('identifiants-charte.typ.j2', context, folder / 'identifiants-charte.pdf')
    _render_and_compile('formulaire-rgpd.typ.j2', context, folder / 'formulaire-rgpd.pdf')
    _render_and_compile('reglement-interieur.typ.j2', context, folder / 'reglement-interieur.pdf')
    return folder


def regenerate_identifiants_charte(user: dict, password: str, profil: str) -> Path:
    """Régénère UNIQUEMENT le document identifiants + charte (après un reset
    de mot de passe).

    Exemple:
        >>> regenerate_identifiants_charte(user, "NouveauMdp123!", "Commercial")
    """
    sam = user['sam_account_name']
    folder = find_user_folder(sam)
    context = _base_context(user)
    context['mot_de_passe'] = password
    context['profil'] = profil
    _render_and_compile('identifiants-charte.typ.j2', context, folder / 'identifiants-charte.pdf')
    return folder


def regenerate_rgpd_reglement(user: dict) -> Path:
    """Régénère RGPD + règlement intérieur, SANS mot de passe (après un
    changement de profil, ou une mise à jour du contenu des documents).

    Exemple:
        >>> regenerate_rgpd_reglement(user)
    """
    sam = user['sam_account_name']
    folder = find_user_folder(sam)
    context = _base_context(user)
    _render_and_compile('formulaire-rgpd.typ.j2', context, folder / 'formulaire-rgpd.pdf')
    _render_and_compile('reglement-interieur.typ.j2', context, folder / 'reglement-interieur.pdf')
    return folder
```

---

# 6. `app/documents/templates/*.typ.j2`

Templates Typst enrichis de placeholders Jinja2. Rendus par `typst_gen._render_and_compile()` puis compilés en PDF. Le texte est une **structure type**, pas un texte juridique validé (voir marqueurs `🔧 ADAPTATION CLIENT`). Ces 3 fichiers sont **inchangés depuis la v1.0.0**.

## 6.1. `identifiants-charte.typ.j2`

```typst
// ============================================================
// Template : Identifiants de connexion + Charte informatique
// ============================================================
// Variables à injecter par le script Python avant compilation
// (remplacer les valeurs ci-dessous, ou générer ce fichier
// dynamiquement à partir de ce gabarit).
//
// 🔧 ADAPTATION CLIENT : remplacer le nom/logo de l'entreprise,
// et réviser le texte de la charte avec le service juridique /
// la direction du client avant tout usage réel.

#let nom_complet = "{{ nom_complet | typst_escape }}"
#let identifiant = "{{ identifiant | typst_escape }}"
#let mot_de_passe = "{{ mot_de_passe | typst_escape }}"
#let email = "{{ email | typst_escape }}"
#let profil = "{{ profil | typst_escape }}"
#let date_creation = "{{ date_creation }}"
#let nom_entreprise = "{{ nom_entreprise | typst_escape }}"

// ------------------------------------------------------------
// Mise en page
// ------------------------------------------------------------
#set document(title: "Identifiants et charte informatique - " + nom_complet)
#set page(
  paper: "a4",
  margin: (top: 2.5cm, bottom: 2.5cm, left: 2.5cm, right: 2.5cm),
  numbering: "1 / 1",
)
#set text(font: "Liberation Sans", size: 10.5pt, lang: "fr")
#set par(justify: true, leading: 0.65em)

// En-tête
#align(center)[
  #text(size: 18pt, weight: "bold")[#nom_entreprise]
  #v(0.2em)
  #text(size: 13pt, fill: rgb("#555555"))[Identifiants de connexion et charte informatique]
]

#v(1em)
#line(length: 100%, stroke: 0.5pt + rgb("#cccccc"))
#v(1em)

// ------------------------------------------------------------
// Bloc identifiants
// ------------------------------------------------------------
#block(
  fill: rgb("#f2f6fa"),
  inset: 14pt,
  radius: 4pt,
  width: 100%,
)[
  #text(weight: "bold", size: 12pt)[Vos identifiants de connexion]
  #v(0.6em)
  #table(
    columns: (auto, 1fr),
    stroke: none,
    column-gutter: 1em,
    row-gutter: 0.6em,
    [*Nom complet*], [#nom_complet],
    [*Identifiant*], [#identifiant],
    [*Mot de passe*], [#text(weight: "bold")[#mot_de_passe]],
    [*Adresse e-mail*], [#email],
    [*Service / Profil*], [#profil],
    [*Date de création*], [#date_creation],
  )
]

#v(0.8em)

#block(
  fill: rgb("#fff4e5"),
  inset: 10pt,
  radius: 4pt,
  width: 100%,
)[
  #text(size: 9.5pt)[
    ⚠ *Important* : ce mot de passe doit être changé dès la première connexion et ne doit jamais être communiqué à un tiers, y compris au service informatique. Conservez ce document en lieu sûr, puis détruisez-le une fois votre mot de passe personnel défini.
  ]
]

#v(1.5em)

// ------------------------------------------------------------
// Charte informatique
// ------------------------------------------------------------
#text(size: 13pt, weight: "bold")[Charte d'utilisation des moyens informatiques]

#v(0.5em)
#text(size: 9.5pt, style: "italic")[
  La présente charte a pour objet de définir les règles d'utilisation des ressources informatiques et de communication mises à disposition dans le cadre de l'activité professionnelle. Elle s'applique à toute personne disposant d'un accès au système d'information de l'entreprise.
]

#v(0.8em)

#let section(titre, contenu) = block(above: 1em, below: 0.6em)[
  #text(weight: "bold", size: 10.5pt)[#titre]
  #v(0.3em)
  #contenu
]

#section("1. Usage du matériel informatique")[
  Le matériel mis à disposition (ordinateur, périphériques, accès réseau) est destiné à un usage professionnel. Un usage personnel raisonnable et ponctuel est toléré, dans la mesure où il ne nuit pas à l'activité de l'entreprise ni à la sécurité du système d'information.
]

#section("2. Gestion des mots de passe")[
  Chaque utilisateur est responsable de la confidentialité de ses identifiants. Le mot de passe ne doit être ni communiqué, ni noté dans un lieu accessible à des tiers, ni réutilisé sur des services personnels. Toute suspicion de compromission doit être signalée immédiatement au service informatique.
]

#section("3. Messagerie professionnelle")[
  La messagerie électronique est un outil de travail. Son usage doit rester conforme à l'activité professionnelle. L'envoi de contenus illicites, discriminatoires ou portant atteinte à l'image de l'entreprise est strictement interdit.
]

#section("4. Accès à internet")[
  L'accès à internet depuis les ressources de l'entreprise est fourni à des fins professionnelles. La consultation de sites illicites, ou portant atteinte à l'ordre public, aux bonnes mœurs ou aux droits d'autrui, est interdite.
]

#section("5. Protection des données de l'entreprise")[
  Les données auxquelles l'utilisateur a accès dans le cadre de ses fonctions sont confidentielles. Elles ne peuvent être extraites, copiées ou transmises à des tiers sans autorisation explicite. Cette obligation perdure après la fin du contrat de travail.
]

#section("6. Non-respect de la charte")[
  Le non-respect des règles définies dans la présente charte peut entraîner des mesures disciplinaires, sans préjudice d'éventuelles poursuites civiles ou pénales, conformément au règlement intérieur en vigueur.
]

#v(1.5em)

// ------------------------------------------------------------
// Zone de signature
// ------------------------------------------------------------
#line(length: 100%, stroke: 0.5pt + rgb("#cccccc"))
#v(0.8em)

#text(weight: "bold")[Lu et approuvé]

#v(1.5em)

#grid(
  columns: (1fr, 1fr),
  gutter: 2em,
  [
    Fait à : #box(width: 100%, line(length: 100%, stroke: 0.5pt))
    #v(0.5em)
    Le : #date_creation
  ],
  [
    Nom : #nom_complet
    #v(0.5em)
    Signature :
    #v(2em)
    #line(length: 100%, stroke: 0.5pt)
  ]
)
```

## 6.2. `formulaire-rgpd.typ.j2`

```typst
// ============================================================
// Template : Information RGPD - Traitement des données personnelles
// ============================================================
// 🔧 ADAPTATION CLIENT : le texte ci-dessous est une structure type,
// pas un texte juridique validé. À faire relire par le DPO / le
// service juridique du client avant tout usage réel. Remplacer
// notamment les coordonnées du contact RGPD et la durée de
// conservation, qui dépendent de la politique interne du client.

#let nom_complet = "{{ nom_complet | typst_escape }}"
#let date_creation = "{{ date_creation }}"
#let nom_entreprise = "{{ nom_entreprise | typst_escape }}"
#let contact_dpo = "{{ contact_dpo | typst_escape }}"

#set document(title: "Information RGPD - " + nom_complet)
#set page(
  paper: "a4",
  margin: (top: 2.5cm, bottom: 2.5cm, left: 2.5cm, right: 2.5cm),
  numbering: "1 / 1",
)
#set text(font: "Liberation Sans", size: 10.5pt, lang: "fr")
#set par(justify: true, leading: 0.65em)

#align(center)[
  #text(size: 18pt, weight: "bold")[#nom_entreprise]
  #v(0.2em)
  #text(size: 13pt, fill: rgb("#555555"))[Information relative au traitement des données personnelles]
]

#v(1em)
#line(length: 100%, stroke: 0.5pt + rgb("#cccccc"))
#v(1em)

#block(
  fill: rgb("#f2f6fa"),
  inset: 12pt,
  radius: 4pt,
  width: 100%,
)[
  #table(
    columns: (auto, 1fr),
    stroke: none,
    column-gutter: 1em,
    row-gutter: 0.5em,
    [*Salarié(e) concerné(e)*], [#nom_complet],
    [*Date*], [#date_creation],
  )
]

#v(1em)

#text(size: 9.5pt, style: "italic")[
  Conformément au Règlement (UE) 2016/679 du 27 avril 2016 relatif à la protection des personnes physiques à l'égard du traitement des données à caractère personnel (RGPD), et à la loi n° 78-17 du 6 janvier 1978 modifiée dite "Informatique et Libertés", nous vous informons des traitements de données vous concernant réalisés dans le cadre de votre activité professionnelle.
]

#let section(titre, contenu) = block(above: 1.2em, below: 0.6em)[
  #text(weight: "bold", size: 10.5pt)[#titre]
  #v(0.3em)
  #contenu
]

#section("1. Responsable du traitement")[
  #nom_entreprise est responsable du traitement des données personnelles décrites dans le présent document.
]

#section("2. Finalités du traitement")[
  Les données personnelles collectées sont utilisées aux fins suivantes :
  - gestion administrative du personnel (contrat, paie, formation) ;
  - attribution et gestion des accès aux outils et systèmes d'information de l'entreprise ;
  - sécurité du système d'information (traçabilité des connexions, prévention des incidents) ;
  - respect des obligations légales et réglementaires applicables à l'employeur.
]

#section("3. Données collectées")[
  Dans le cadre de la création et de la gestion de votre compte informatique, les données suivantes sont collectées :
  - identité (nom, prénom) ;
  - coordonnées professionnelles (adresse e-mail, service, fonction) ;
  - données de connexion et d'authentification (identifiant, journaux de connexion) ;
  - appartenance aux groupes et habilitations liées à votre fonction.
]

#section("4. Durée de conservation")[
  Les données sont conservées pendant la durée du contrat de travail, puis archivées conformément aux durées légales de conservation applicables (notamment en matière sociale et fiscale), avant suppression ou anonymisation.
]

#section("5. Destinataires des données")[
  Les données sont accessibles aux services internes habilités (ressources humaines, service informatique, hiérarchie) dans la limite de leurs attributions respectives. Elles ne font l'objet d'aucune cession à des tiers, sauf obligation légale.
]

#section("6. Vos droits")[
  Conformément à la réglementation en vigueur, vous disposez des droits suivants sur vos données personnelles :
  - droit d'accès et de rectification ;
  - droit à l'effacement, dans les limites prévues par la loi ;
  - droit à la limitation du traitement ;
  - droit d'opposition, pour motif légitime ;
  - droit à la portabilité des données, lorsque applicable.

  Vous pouvez exercer ces droits en contactant : #contact_dpo

  Vous disposez également du droit d'introduire une réclamation auprès de la Commission Nationale de l'Informatique et des Libertés (CNIL).
]

#v(1.5em)
#line(length: 100%, stroke: 0.5pt + rgb("#cccccc"))
#v(0.8em)

#block(
  fill: rgb("#f2f6fa"),
  inset: 10pt,
  radius: 4pt,
  width: 100%,
)[
  ☐ Je reconnais avoir pris connaissance de la présente information relative au traitement de mes données personnelles.
]

#v(1.5em)

#grid(
  columns: (1fr, 1fr),
  gutter: 2em,
  [
    Fait à : #box(width: 100%, line(length: 100%, stroke: 0.5pt))
    #v(0.5em)
    Le : #date_creation
  ],
  [
    Nom : #nom_complet
    #v(0.5em)
    Signature :
    #v(2em)
    #line(length: 100%, stroke: 0.5pt)
  ]
)
```

## 6.3. `reglement-interieur.typ.j2`

```typst
// ============================================================
// Template : Accusé de réception du règlement intérieur
// ============================================================
// 🔧 ADAPTATION CLIENT : le règlement intérieur est un document
// juridique propre à chaque entreprise, généralement déjà rédigé
// et déposé (inspection du travail / conseil de prud'hommes pour
// les structures concernées). Ce fichier n'est qu'un SQUELETTE de
// structure + une page d'accusé de réception. Remplacer entièrement
// les sections ci-dessous par le vrai texte du règlement intérieur
// du client avant tout usage réel — ne jamais utiliser ce contenu
// générique tel quel en production.

#let nom_complet = "{{ nom_complet | typst_escape }}"
#let date_creation = "{{ date_creation }}"
#let nom_entreprise = "{{ nom_entreprise | typst_escape }}"

#set document(title: "Règlement intérieur - " + nom_complet)
#set page(
  paper: "a4",
  margin: (top: 2.5cm, bottom: 2.5cm, left: 2.5cm, right: 2.5cm),
  numbering: "1 / 1",
)
#set text(font: "Liberation Sans", size: 10.5pt, lang: "fr")
#set par(justify: true, leading: 0.65em)

#align(center)[
  #text(size: 18pt, weight: "bold")[#nom_entreprise]
  #v(0.2em)
  #text(size: 13pt, fill: rgb("#555555"))[Règlement intérieur]
]

#v(1em)
#line(length: 100%, stroke: 0.5pt + rgb("#cccccc"))
#v(1em)

#block(
  fill: rgb("#fff4e5"),
  inset: 10pt,
  radius: 4pt,
  width: 100%,
)[
  #text(size: 9.5pt)[
    ⚠ *Document à remplacer* : ce squelette présente une structure type de règlement intérieur. Le contenu réel doit être remplacé par le règlement intérieur effectivement en vigueur dans l'entreprise, validé juridiquement et, le cas échéant, déposé auprès des autorités compétentes.
  ]
]

#v(1em)

#let section(titre, contenu) = block(above: 1.2em, below: 0.6em)[
  #text(weight: "bold", size: 10.5pt)[#titre]
  #v(0.3em)
  #contenu
]

#section("1. Champ d'application")[
  _Le présent règlement s'applique à l'ensemble du personnel de l'entreprise, quel que soit son statut ou son ancienneté._
]

#section("2. Horaires et organisation du travail")[
  _Dispositions relatives aux horaires de travail, aux pauses, aux absences et retards, et aux modalités de contrôle du temps de travail._
]

#section("3. Hygiène et sécurité")[
  _Consignes générales de sécurité, procédures en cas d'accident du travail, port des équipements de protection le cas échéant, interdiction de fumer/vapoter dans les locaux collectifs._
]

#section("4. Discipline générale")[
  _Règles de comportement au sein de l'entreprise, usage des biens de l'entreprise, respect des consignes hiérarchiques._
]

#section("5. Procédure disciplinaire")[
  _Échelle des sanctions applicables (avertissement, mise à pied, licenciement) et procédure contradictoire préalable, conformément au Code du travail._
]

#section("6. Harcèlement et discrimination")[
  _Rappel des dispositions légales relatives à l'interdiction du harcèlement moral, sexuel, et de toute forme de discrimination, ainsi que des voies de recours internes et externes._
]

#section("7. Droit d'expression et dispositions diverses")[
  _Modalités d'exercice du droit d'expression des salariés, et toute autre disposition propre à l'organisation de l'entreprise._
]

#v(1.5em)
#line(length: 100%, stroke: 0.5pt + rgb("#cccccc"))
#v(0.8em)

#text(weight: "bold")[Accusé de réception]

#v(0.5em)
#text(size: 9.5pt)[
  Je soussigné(e) #nom_complet reconnais avoir reçu un exemplaire du règlement intérieur de l'entreprise, en avoir pris connaissance, et m'engage à en respecter les dispositions.
]

#v(1.5em)

#grid(
  columns: (1fr, 1fr),
  gutter: 2em,
  [
    Fait à : #box(width: 100%, line(length: 100%, stroke: 0.5pt))
    #v(0.5em)
    Le : #date_creation
  ],
  [
    Nom : #nom_complet
    #v(0.5em)
    Signature :
    #v(2em)
    #line(length: 100%, stroke: 0.5pt)
  ]
)
```

---

# 7. `app/main.py`

**[v1.1.1]** Ajout du gestionnaire de contexte `service_connection()` : toutes les routes ouvrant une connexion au compte de service la ferment désormais automatiquement (bloc `with`), même en cas d'exception. La `ValidationError` levée par `ad_service` est traitée par `_safe_error()` comme un refus de saisie (message clair) et non comme une erreur système. `/api/generate-password` est rate-limité comme `/login`. Le code ci-dessous est la version exacte déployée.

```python
"""
Routes FastAPI de l'application, avec durcissement sécurité :
- /documents servi par une route protégée par session (plus par StaticFiles public)
- protection CSRF sur tous les formulaires qui modifient l'AD
- limite de tentatives sur /login (slowapi)
- en-têtes de sécurité HTTP sur toutes les réponses
- documentation Swagger/OpenAPI désactivée
- messages d'erreur génériques côté navigateur, détail complet dans le journal d'audit
- [v1.1.1] fermeture garantie des connexions LDAP (try/finally) + validation
  d'entrée côté serveur
"""
import secrets
import logging
from contextlib import contextmanager
from fastapi import FastAPI, Request, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

from app.config import SESSION_SECRET, COOKIE_SECURE, RATE_LIMIT_LOGIN, DATA_DIR
from app.auth.ldap_auth import authenticate_user, is_authorized
from app.ad import ad_service
from app.ad.ad_service import ValidationError
from app.documents import typst_gen
from app.audit import log_action

logger = logging.getLogger("uvicorn.error")

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(
    SessionMiddleware,
    secret_key=SESSION_SECRET,
    same_site="lax",
    https_only=COOKIE_SECURE,
    max_age=8 * 60 * 60,
)

templates = Jinja2Templates(directory="app/templates")
app.mount("/static", StaticFiles(directory="app/static"), name="static")

ALLOWED_DOCUMENT_FILENAMES = {"identifiants-charte.pdf", "formulaire-rgpd.pdf", "reglement-interieur.pdf"}


@contextmanager
def service_connection():
    """[v1.1.1] Fournit une connexion au compte de service et GARANTIT sa
    fermeture (unbind), même si une exception survient dans le bloc.

    Remplace le motif "conn = get_service_connection() ... conn.unbind()" qui,
    en cas d'exception entre les deux, laissait la connexion au contrôleur de
    domaine ouverte (fuite de connexion pouvant épuiser le DC).

    Exemple:
        with service_connection() as conn:
            user = ad_service.get_user_by_sam(sam, conn)
        # ici, conn est déjà fermée quoi qu'il arrive
    """
    conn = ad_service.get_service_connection()
    try:
        yield conn
    finally:
        conn.unbind()


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; "
        "style-src 'self' 'unsafe-inline'; script-src 'self'"
    )
    if COOKIE_SECURE:
        response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    return response


def _get_or_create_csrf_token(request: Request) -> str:
    token = request.session.get("csrf_token")
    if not token:
        token = secrets.token_hex(16)
        request.session["csrf_token"] = token
    return token


def _verify_csrf(request: Request, token: str) -> None:
    session_token = request.session.get("csrf_token")
    if not session_token or not secrets.compare_digest(session_token, token or ""):
        raise HTTPException(status_code=403, detail="Jeton de sécurité invalide ou expiré. Rechargez la page et réessayez.")


def _safe_error(e: Exception, actor: str, action: str, target: str = "") -> str:
    """Journalise le détail complet (logs + audit) mais ne renvoie qu'un
    message générique au navigateur.

    [v1.1.1] Une ValidationError correspond à une saisie fautive de
    l'utilisateur (pas à un incident interne) : son message est explicite et
    sûr à afficher tel quel, et l'événement est audité comme un refus de
    validation, pas comme une erreur système.
    """
    message = str(e)
    if isinstance(e, ValidationError):
        log_action(actor, action, target=target, outcome="failure", details=f"validation: {message}")
        return message
    log_action(actor, action, target=target, outcome="failure", details=message)
    logger.warning(f"[{action}] échec pour {actor} sur {target} : {message}")
    if "unwillingToPerform" in message or "0000052D" in message:
        return ("Mot de passe refusé par l'Active Directory : il ne respecte pas la politique "
                "de complexité du domaine (au moins 3 des 4 catégories : majuscule, minuscule, "
                "chiffre, caractère spécial — 8 caractères minimum).")
    if "introuvable" in message.lower() or "Aucune OU configurée" in message:
        return message
    return "Une erreur est survenue lors de l'opération. Contactez l'administrateur si le problème persiste."


def _doc_urls(sam: str):
    folder = typst_gen.find_existing_user_folder(sam)
    if not folder:
        return None
    docs = {}
    files = {
        'charte': 'identifiants-charte.pdf',
        'rgpd': 'formulaire-rgpd.pdf',
        'reglement': 'reglement-interieur.pdf',
    }
    for key, filename in files.items():
        path = folder / filename
        if path.exists():
            version = int(path.stat().st_mtime)
            docs[key] = f"/documents/{folder.parent.name}/{folder.name}/{filename}?v={version}"
        else:
            docs[key] = None
    return docs


# ------------------------------------------------------------------
# Authentification
# ------------------------------------------------------------------

@app.get("/login", response_class=HTMLResponse)
def login_form(request: Request):
    csrf_token = _get_or_create_csrf_token(request)
    return templates.TemplateResponse("login.html", {"request": request, "error": None, "csrf_token": csrf_token})


@app.post("/login")
@limiter.limit(RATE_LIMIT_LOGIN)
def login(request: Request, username: str = Form(...), password: str = Form(...), csrf_token: str = Form(...)):
    _verify_csrf(request, csrf_token)
    if not authenticate_user(username, password):
        log_action(username, "login", outcome="failure", details="identifiants invalides")
        return templates.TemplateResponse("login.html", {"request": request, "error": "Identifiants invalides", "csrf_token": _get_or_create_csrf_token(request)})
    if not is_authorized(username):
        log_action(username, "login", outcome="failure", details="non autorisé")
        return templates.TemplateResponse("login.html", {"request": request, "error": "Accès non autorisé", "csrf_token": _get_or_create_csrf_token(request)})
    request.session["user"] = username
    request.session["csrf_token"] = secrets.token_hex(16)
    log_action(username, "login", outcome="success")
    return RedirectResponse(url="/", status_code=302)


@app.get("/logout")
def logout(request: Request):
    user = request.session.get("user")
    if user:
        log_action(user, "logout")
    request.session.clear()
    return RedirectResponse(url="/login", status_code=302)


# ------------------------------------------------------------------
# Accueil
# ------------------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    if not request.session.get("user"):
        return RedirectResponse(url="/login", status_code=302)
    return templates.TemplateResponse("dashboard.html", {"request": request})


# ------------------------------------------------------------------
# Création d'utilisateur
# ------------------------------------------------------------------

@app.get("/create", response_class=HTMLResponse)
def create_form(request: Request):
    if not request.session.get("user"):
        return RedirectResponse(url="/login", status_code=302)
    with service_connection() as conn:
        profils = ad_service.list_profils(conn)
    return templates.TemplateResponse("create.html", {"request": request, "profils": profils, "result": None, "error": None, "csrf_token": _get_or_create_csrf_token(request)})


@app.post("/create")
def create_user_route(request: Request, prenom: str = Form(...), nom: str = Form(...), email: str = Form(...), profil: str = Form(...), csrf_token: str = Form(...)):
    if not request.session.get("user"):
        return RedirectResponse(url="/login", status_code=302)
    _verify_csrf(request, csrf_token)
    actor = request.session.get("user")
    with service_connection() as conn:
        profils = ad_service.list_profils(conn)
    try:
        # create_user valide l'entrée puis gère sa propre connexion (try/finally).
        result = ad_service.create_user(prenom, nom, email, profil)
        typst_gen.generate_all_documents(result, result['password'], profil)
        result['docs'] = _doc_urls(result['sam_account_name'])
        error = None
        log_action(actor, "create_user", target=result['sam_account_name'])
    except Exception as e:
        result = None
        error = _safe_error(e, actor, "create_user", target=f"{prenom} {nom}")
    return templates.TemplateResponse("create.html", {"request": request, "profils": profils, "result": result, "error": error, "csrf_token": _get_or_create_csrf_token(request)})


# ------------------------------------------------------------------
# Recherche / liste des utilisateurs
# ------------------------------------------------------------------

@app.get("/search", response_class=HTMLResponse)
def search_page(request: Request, q: str = ""):
    if not request.session.get("user"):
        return RedirectResponse(url="/login", status_code=302)
    with service_connection() as conn:
        results = ad_service.search_users(q, conn)
    return templates.TemplateResponse("search.html", {"request": request, "results": results, "query": q})


# ------------------------------------------------------------------
# Gestion d'un utilisateur existant
# ------------------------------------------------------------------

@app.get("/manage/{sam}", response_class=HTMLResponse)
def manage_user_form(request: Request, sam: str):
    if not request.session.get("user"):
        return RedirectResponse(url="/login", status_code=302)
    with service_connection() as conn:
        user = ad_service.get_user_by_sam(sam, conn)
        profils = ad_service.list_profils(conn)
    if not user:
        return HTMLResponse("Utilisateur introuvable", status_code=404)
    return templates.TemplateResponse("manage.html", {
        "request": request, "user": user, "profils": profils,
        "message": None, "error": None, "new_password": None,
        "docs": _doc_urls(sam), "csrf_token": _get_or_create_csrf_token(request),
    })


@app.post("/manage/{sam}/reset-password")
def manage_reset_password(request: Request, sam: str, password: str = Form(...), csrf_token: str = Form(...)):
    if not request.session.get("user"):
        return RedirectResponse(url="/login", status_code=302)
    _verify_csrf(request, csrf_token)
    actor = request.session.get("user")
    with service_connection() as conn:
        user = ad_service.get_user_by_sam(sam, conn)
        error, new_password = None, None
        if not user:
            return HTMLResponse("Utilisateur introuvable", status_code=404)
        try:
            ad_service.set_password(user['dn'], password, conn)
            new_password = password
            profil_actuel = next((g.replace("GRP-", "") for g in user['groups'] if g.startswith("GRP-")), "")
            typst_gen.regenerate_identifiants_charte(user, new_password, profil_actuel)
            log_action(actor, "reset_password", target=sam)
        except Exception as e:
            error = _safe_error(e, actor, "reset_password", target=sam)
        profils = ad_service.list_profils(conn)
    return templates.TemplateResponse("manage.html", {
        "request": request, "user": user, "profils": profils,
        "message": None, "error": error, "new_password": new_password,
        "docs": _doc_urls(sam), "csrf_token": _get_or_create_csrf_token(request),
    })


@app.post("/manage/{sam}/reactivate")
def manage_reactivate(request: Request, sam: str, csrf_token: str = Form(...)):
    if not request.session.get("user"):
        return RedirectResponse(url="/login", status_code=302)
    _verify_csrf(request, csrf_token)
    actor = request.session.get("user")
    with service_connection() as conn:
        user = ad_service.get_user_by_sam(sam, conn)
        error, message = None, None
        if not user:
            return HTMLResponse("Utilisateur introuvable", status_code=404)
        try:
            ad_service.enable_account(user['dn'], conn)
            message = "Compte réactivé."
            log_action(actor, "reactivate", target=sam)
            user = ad_service.get_user_by_sam(sam, conn)
        except Exception as e:
            error = _safe_error(e, actor, "reactivate", target=sam)
        profils = ad_service.list_profils(conn)
    return templates.TemplateResponse("manage.html", {
        "request": request, "user": user, "profils": profils,
        "message": message, "error": error, "new_password": None,
        "docs": _doc_urls(sam), "csrf_token": _get_or_create_csrf_token(request),
    })


@app.post("/manage/{sam}/change-profile")
def manage_change_profile(request: Request, sam: str, profil: str = Form(...), csrf_token: str = Form(...)):
    if not request.session.get("user"):
        return RedirectResponse(url="/login", status_code=302)
    _verify_csrf(request, csrf_token)
    actor = request.session.get("user")
    with service_connection() as conn:
        user = ad_service.get_user_by_sam(sam, conn)
        error, message = None, None
        if not user:
            return HTMLResponse("Utilisateur introuvable", status_code=404)
        try:
            ad_service.change_profile(user['dn'], profil, conn)
            message = f"Profil changé vers {profil}."
            log_action(actor, "change_profile", target=sam, details=f"nouveau profil: {profil}")
        except Exception as e:
            error = _safe_error(e, actor, "change_profile", target=sam)
        user = ad_service.get_user_by_sam(sam, conn)
        profils = ad_service.list_profils(conn)
    return templates.TemplateResponse("manage.html", {
        "request": request, "user": user, "profils": profils,
        "message": message, "error": error, "new_password": None,
        "docs": _doc_urls(sam), "csrf_token": _get_or_create_csrf_token(request),
    })


@app.post("/manage/{sam}/regenerate-documents")
def manage_regenerate_documents(request: Request, sam: str, csrf_token: str = Form(...)):
    if not request.session.get("user"):
        return RedirectResponse(url="/login", status_code=302)
    _verify_csrf(request, csrf_token)
    actor = request.session.get("user")
    with service_connection() as conn:
        user = ad_service.get_user_by_sam(sam, conn)
        error, message = None, None
        if not user:
            return HTMLResponse("Utilisateur introuvable", status_code=404)
        try:
            typst_gen.regenerate_rgpd_reglement(user)
            message = "Documents RGPD et règlement intérieur régénérés."
            log_action(actor, "regenerate_documents", target=sam)
        except Exception as e:
            error = _safe_error(e, actor, "regenerate_documents", target=sam)
        profils = ad_service.list_profils(conn)
    return templates.TemplateResponse("manage.html", {
        "request": request, "user": user, "profils": profils,
        "message": message, "error": error, "new_password": None,
        "docs": _doc_urls(sam), "csrf_token": _get_or_create_csrf_token(request),
    })


# ------------------------------------------------------------------
# Documents — route protégée
# ------------------------------------------------------------------

@app.get("/documents/{date_folder}/{sam}/{filename}")
def get_document(request: Request, date_folder: str, sam: str, filename: str):
    if not request.session.get("user"):
        return RedirectResponse(url="/login", status_code=302)
    if (filename not in ALLOWED_DOCUMENT_FILENAMES
            or "/" in date_folder or "/" in sam
            or ".." in date_folder or ".." in sam):
        raise HTTPException(status_code=404, detail="Document introuvable")
    path = (DATA_DIR / date_folder / sam / filename).resolve()
    data_root = DATA_DIR.resolve()
    if not str(path).startswith(str(data_root)) or not path.is_file():
        raise HTTPException(status_code=404, detail="Document introuvable")
    log_action(request.session.get("user"), "download_document", target=f"{sam}/{filename}")
    return FileResponse(path, media_type="application/pdf", filename=filename)


# ------------------------------------------------------------------
# API utilitaire
# ------------------------------------------------------------------

@app.get("/api/generate-password")
@limiter.limit(RATE_LIMIT_LOGIN)
def api_generate_password(request: Request):
    # [v1.1.1] Rate-limité comme /login : protège contre un usage abusif de
    # ce générateur par une session valide.
    if not request.session.get("user"):
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    return JSONResponse({"password": ad_service.generate_password()})
```

---

# 8. `app/templates/*.html`

Héritage de templates Jinja2 (`{% extends %}` / `{% block %}`). `base.html` et `auth_base.html` sont les gabarits racine. **[v1.1.0]** Les formulaires POST (`login.html`, `create.html`, `manage.html`) portent désormais un champ caché `csrf_token` ; le JavaScript inline de `manage.html` a été externalisé dans `app/static/js/manage.js` pour respecter la Content-Security-Policy.

## 8.1. `base.html` — gabarit commun (pages authentifiées, avec navigation)

```html
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <title>{% block title %}Gestion des accès AD{% endblock %}</title>
    <link rel="stylesheet" href="/static/style.css">
</head>
<body>
    <nav class="navbar">
        <div class="navbar-brand">
            <img src="/static/img/logo.png" alt="Logo" style="height:28px; width:auto;">
            <span class="navbar-tagline">Gestion des accès</span>
        </div>
        <div class="navbar-links">
            <a href="/create" class="{{ 'active' if request.url.path == '/create' else '' }}">Créer</a>
            <a href="/search" class="{{ 'active' if request.url.path.startswith('/search') or request.url.path.startswith('/manage') else '' }}">Rechercher</a>
            <a href="/logout">Déconnexion</a>
            {% set u = request.session.get('user') %}
            {% if u %}<span class="navbar-avatar">{{ u[:2] | upper }}</span>{% endif %}
        </div>
    </nav>
    <main class="page">
        {% block content %}{% endblock %}
    </main>
</body>
</html>
```

## 8.2. `auth_base.html` — gabarit de la page de connexion (sans navigation)

```html
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <title>{% block title %}Connexion - Gestion des accès AD{% endblock %}</title>
    <link rel="stylesheet" href="/static/style.css">
</head>
<body class="auth-body">
    <div class="auth-wrapper">
        <div class="auth-brand">
            <img src="/static/img/logo.png" alt="Logo" style="max-width:220px; height:auto; margin-bottom:6px;">
            <br>
            <span class="navbar-tagline">Gestion des accès</span>
        </div>
        {% block content %}{% endblock %}
    </div>
</body>
</html>
```

## 8.3. `login.html` **[v1.1.0 : + champ CSRF]**

```html
{% extends "auth_base.html" %}
{% block content %}
<div class="card">
    <h1 class="page-title" style="margin-bottom:4px;">Connexion</h1>
    <p class="page-subtitle">Connectez-vous avec votre compte Active Directory.</p>
    {% if error %}<div class="alert alert-error">{{ error }}</div>{% endif %}
    <form method="post" action="/login" class="stack">
        <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
        <div class="field">
            <label for="username">Identifiant</label>
            <input type="text" id="username" name="username" required autofocus>
        </div>
        <div class="field">
            <label for="password">Mot de passe</label>
            <input type="password" id="password" name="password" required>
        </div>
        <button type="submit" class="btn btn-primary btn-block">Se connecter</button>
    </form>
</div>
{% endblock %}
```

## 8.4. `dashboard.html`

```html
{% extends "base.html" %}
{% block content %}
<h1 class="page-title">Bonjour {{ request.session.get('user') }}</h1>
<p class="page-subtitle">Que souhaitez-vous faire ?</p>
<div class="dashboard-grid">
    <a href="/create" class="dashboard-tile">Créer un utilisateur</a>
    <a href="/search" class="dashboard-tile">Rechercher un utilisateur</a>
</div>
{% endblock %}
```

## 8.5. `create.html` **[v1.1.0 : + champ CSRF]**

```html
{% extends "base.html" %}
{% block title %}Créer un utilisateur - Gestion des accès AD{% endblock %}
{% block content %}
<h1 class="page-title">Créer un utilisateur</h1>
<p class="page-subtitle">Renseignez les informations pour créer un compte Active Directory.</p>

{% if error %}<div class="alert alert-error">Erreur : {{ error }}</div>{% endif %}

{% if result %}
<div class="result-card">
    <h2>Compte créé</h2>
    <table class="kv-table">
        <tr><td>Nom complet</td><td>{{ result.display_name }}</td></tr>
        <tr><td>Identifiant</td><td class="mono">{{ result.sam_account_name }}</td></tr>
        <tr><td>UPN</td><td>{{ result.upn }}</td></tr>
        <tr><td>Mot de passe</td><td class="mono-strong">{{ result.password }}</td></tr>
        <tr><td>Groupes</td><td>{{ result.groups | join(', ') }}</td></tr>
    </table>
    {% if result.docs %}
    <div class="doc-links">
        {% if result.docs.charte %}<a href="{{ result.docs.charte }}" target="_blank">Identifiants + charte</a>{% endif %}
        {% if result.docs.rgpd %}<a href="{{ result.docs.rgpd }}" target="_blank">Formulaire RGPD</a>{% endif %}
        {% if result.docs.reglement %}<a href="{{ result.docs.reglement }}" target="_blank">Règlement intérieur</a>{% endif %}
    </div>
    {% endif %}
</div>
{% endif %}

<div class="card" style="margin-top:24px; max-width:520px;">
<form method="post" action="/create" class="stack">
    <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
    <div class="form-row">
        <div class="field"><label for="prenom">Prénom</label><input type="text" id="prenom" name="prenom" required></div>
        <div class="field"><label for="nom">Nom</label><input type="text" id="nom" name="nom" required></div>
    </div>
    <div class="field"><label for="email">Email</label><input type="email" id="email" name="email" required></div>
    <div class="field">
        <label for="profil">Profil</label>
        <select id="profil" name="profil" required>
            {% for p in profils %}<option value="{{ p }}">{{ p }}</option>{% endfor %}
        </select>
    </div>
    <button type="submit" class="btn btn-primary">Créer le compte</button>
</form>
</div>
{% endblock %}
```

## 8.6. `search.html`

```html
{% extends "base.html" %}
{% block title %}Rechercher - Gestion des accès AD{% endblock %}
{% block content %}
<h1 class="page-title">Utilisateurs AD</h1>
<p class="page-subtitle">{{ results | length }} utilisateur(s){% if query %} pour « {{ query }} »{% endif %}</p>

<form method="get" action="/search" class="inline-form" style="margin-bottom:20px;">
    <div class="field" style="flex:1; min-width:220px;">
        <label for="q">Filtrer (nom, identifiant ou email)</label>
        <input type="text" id="q" name="q" value="{{ query }}" placeholder="ex : martin, jma, j.martin@...">
    </div>
    <button type="submit" class="btn btn-secondary">Filtrer</button>
    {% if query %}<a href="/search" class="btn btn-secondary">Réinitialiser</a>{% endif %}
</form>

{% if results | length == 0 %}
<p class="page-subtitle">Aucun utilisateur trouvé.</p>
{% else %}
<table class="data-table">
    <tr><th>Nom complet</th><th>Identifiant</th><th>Email</th><th>Groupes</th><th>Statut</th></tr>
    {% for u in results %}
    <tr>
        <td>{{ u.display_name }}</td>
        <td><a href="/manage/{{ u.sam_account_name }}" class="mono">{{ u.sam_account_name }}</a></td>
        <td>{{ u.email }}</td>
        <td>{{ u.groups | join(', ') }}</td>
        <td>{% if u.disabled %}<span class="badge badge-disabled">Désactivé</span>{% else %}<span class="badge badge-active">Actif</span>{% endif %}</td>
    </tr>
    {% endfor %}
</table>
{% endif %}
{% endblock %}
```

## 8.7. `manage.html` **[v1.1.0 : + champs CSRF, JS externalisé]**

```html
{% extends "base.html" %}
{% block title %}Gestion - Gestion des accès AD{% endblock %}
{% block content %}
<p><a href="/search">&larr; Retour à la recherche</a></p>
<h1 class="page-title">{{ user.display_name }}</h1>
<p class="page-subtitle">{{ user.sam_account_name }} &middot; {{ user.email }}</p>

{% if error %}<div class="alert alert-error">Erreur : {{ error }}</div>{% endif %}
{% if message %}<div class="alert alert-success">{{ message }}</div>{% endif %}
{% if new_password %}<div class="alert alert-success">Nouveau mot de passe : <span class="mono-strong">{{ new_password }}</span></div>{% endif %}

<div class="card">
    <table class="kv-table">
        <tr><td>Statut</td><td>{% if user.disabled %}<span class="badge badge-disabled">Désactivé</span>{% else %}<span class="badge badge-active">Actif</span>{% endif %}</td></tr>
        <tr><td>Groupes actuels</td><td>{{ user.groups | join(', ') }}</td></tr>
        <tr><td>OU actuelle</td><td class="mono">{{ user.current_ou }}</td></tr>
    </table>
    {% if docs %}
    <div class="doc-links">
        {% if docs.charte %}<a href="{{ docs.charte }}" target="_blank">Identifiants + charte</a>{% endif %}
        {% if docs.rgpd %}<a href="{{ docs.rgpd }}" target="_blank">Formulaire RGPD</a>{% endif %}
        {% if docs.reglement %}<a href="{{ docs.reglement }}" target="_blank">Règlement intérieur</a>{% endif %}
    </div>
    {% else %}
    <p class="page-subtitle" style="margin-top:14px; margin-bottom:0;">Aucun document généré pour cet utilisateur pour le moment.</p>
    {% endif %}
</div>

<div class="actions-grid">
    <div class="card">
        <h2 class="page-title" style="font-size:16px; margin-bottom:12px;">Réinitialiser le mot de passe</h2>
        <form method="post" action="/manage/{{ user.sam_account_name }}/reset-password" class="inline-form">
            <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
            <div class="field" style="flex:1; min-width:220px;">
                <input type="text" name="password" id="password-field" required minlength="8"
                       title="Au moins 8 caractères, avec majuscule, minuscule, chiffre et caractère spécial"
                       placeholder="Nouveau mot de passe">
            </div>
            <button type="button" id="generate-btn" class="btn btn-secondary">Générer</button>
            <button type="submit" class="btn btn-primary">Valider</button>
        </form>
    </div>

    {% if user.disabled %}
    <div class="card">
        <h2 class="page-title" style="font-size:16px; margin-bottom:12px;">Compte désactivé</h2>
        <form method="post" action="/manage/{{ user.sam_account_name }}/reactivate">
            <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
            <button type="submit" class="btn btn-primary">Réactiver le compte</button>
        </form>
    </div>
    {% endif %}

    <div class="card">
        <h2 class="page-title" style="font-size:16px; margin-bottom:12px;">Documents</h2>
        <form method="post" action="/manage/{{ user.sam_account_name }}/regenerate-documents">
            <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
            <button type="submit" class="btn btn-secondary">Régénérer RGPD + règlement intérieur</button>
        </form>
    </div>

    <div class="card">
        <h2 class="page-title" style="font-size:16px; margin-bottom:12px;">Changer de profil</h2>
        <p class="page-subtitle" style="margin-bottom:12px;">Remplace tous les groupes actuels par ceux du nouveau profil, et déplace l'utilisateur dans la bonne OU.</p>
        <form method="post" action="/manage/{{ user.sam_account_name }}/change-profile" class="inline-form">
            <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
            <div class="field" style="min-width:200px;">
                <select name="profil" required>
                    {% for p in profils %}<option value="{{ p }}">{{ p }}</option>{% endfor %}
                </select>
            </div>
            <button type="submit" class="btn btn-primary">Changer de profil</button>
        </form>
    </div>
</div>

<script src="/static/js/manage.js"></script>
{% endblock %}
```

---

# 9. `app/static/js/manage.js` **[v1.1.0 : nouveau]**

Le script du bouton « Générer » de la page de gestion, externalisé depuis `manage.html` pour respecter la Content-Security-Policy (`script-src 'self'`, qui interdit les scripts inline).

```javascript
document.addEventListener('DOMContentLoaded', function () {
    var btn = document.getElementById('generate-btn');
    if (!btn) return;
    btn.addEventListener('click', async function () {
        const response = await fetch('/api/generate-password');
        const data = await response.json();
        document.getElementById('password-field').value = data.password;
    });
});
```

---

# 10. `app/static/style.css`

Feuille de style unique. Toutes les couleurs et rayons sont des variables CSS dans le bloc `:root` — pour changer la charte graphique, modifier uniquement ces valeurs. **Inchangé depuis la v1.0.0.**

```css
:root {
  --color-primary: #164A5A;
  --color-primary-hover: #103944;
  --color-accent: #2F8F82;
  --color-bg: #F4F8F9;
  --color-surface: #FFFFFF;
  --color-border: #D8E4E6;
  --color-text: #16232A;
  --color-text-muted: #5D7480;
  --color-success-bg: #E5F3EF;
  --color-success-text: #0F6E56;
  --color-danger-bg: #FBEAE9;
  --color-danger-text: #A32D2D;
  --radius: 8px;
  --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  --font-mono: ui-monospace, SFMono-Regular, "Cascadia Code", Consolas, "Liberation Mono", monospace;
}
* { box-sizing: border-box; }
body { margin:0; background:var(--color-bg); color:var(--color-text); font-family:var(--font-sans); font-size:15px; line-height:1.5; }
a { color:var(--color-primary); text-decoration:none; }
a:hover { text-decoration:underline; }
.navbar { display:flex; align-items:center; justify-content:space-between; background:var(--color-surface); border-bottom:1px solid var(--color-border); padding:14px 28px; }
.navbar-brand { display:flex; align-items:baseline; gap:8px; }
.navbar-logo { font-weight:600; font-size:18px; color:var(--color-primary); letter-spacing:0.5px; }
.navbar-tagline { font-size:13px; color:var(--color-text-muted); }
.navbar-links { display:flex; align-items:center; gap:22px; font-size:14px; }
.navbar-links a { color:var(--color-text-muted); padding-bottom:3px; border-bottom:2px solid transparent; }
.navbar-links a.active { color:var(--color-primary); border-bottom-color:var(--color-accent); font-weight:600; }
.navbar-avatar { width:28px; height:28px; border-radius:50%; background:#DCEEF0; color:var(--color-primary); font-size:12px; font-weight:600; display:flex; align-items:center; justify-content:center; }
.page { max-width:900px; margin:0 auto; padding:32px 28px 60px; }
.page-title { font-size:20px; font-weight:600; margin:0 0 4px; }
.page-subtitle { font-size:14px; color:var(--color-text-muted); margin:0 0 24px; }
.card { background:var(--color-surface); border:1px solid var(--color-border); border-radius:12px; padding:24px; }
.stack { display:flex; flex-direction:column; gap:16px; }
.field label { display:block; font-size:13px; color:var(--color-text-muted); margin-bottom:4px; }
.field input, .field select { width:100%; height:38px; border:1px solid var(--color-border); border-radius:6px; padding:0 12px; font-size:14px; font-family:var(--font-sans); background:#FBFDFD; color:var(--color-text); }
.field input:focus, .field select:focus { outline:2px solid var(--color-accent); outline-offset:1px; border-color:var(--color-accent); }
.form-row { display:grid; grid-template-columns:1fr 1fr; gap:16px; }
.btn { display:inline-flex; align-items:center; justify-content:center; gap:6px; border:none; border-radius:6px; padding:9px 18px; font-size:14px; font-weight:600; cursor:pointer; font-family:var(--font-sans); }
.btn-primary { background:var(--color-primary); color:#fff; }
.btn-primary:hover { background:var(--color-primary-hover); }
.btn-secondary { background:#fff; color:var(--color-primary); border:1px solid var(--color-border); }
.btn-secondary:hover { background:var(--color-bg); }
.btn-block { width:100%; }
.alert { border-radius:8px; padding:12px 16px; font-size:14px; margin-bottom:16px; }
.alert-error { background:var(--color-danger-bg); color:var(--color-danger-text); }
.alert-success { background:var(--color-success-bg); color:var(--color-success-text); }
.result-card { background:var(--color-surface); border:1px solid var(--color-border); border-left:4px solid var(--color-accent); border-radius:0 10px 10px 0; padding:18px 20px; margin-top:20px; }
.result-card h2 { font-size:15px; margin:0 0 12px; }
.kv-table { width:100%; border-collapse:collapse; font-size:14px; }
.kv-table td { padding:5px 0; vertical-align:top; }
.kv-table td:first-child { color:var(--color-text-muted); width:160px; }
.mono { font-family:var(--font-mono); }
.mono-strong { font-family:var(--font-mono); font-weight:600; color:var(--color-primary); }
.doc-links { display:flex; gap:18px; margin-top:14px; padding-top:12px; border-top:1px solid var(--color-border); flex-wrap:wrap; }
.doc-links a { font-size:13px; }
table.data-table { width:100%; border-collapse:collapse; font-size:14px; background:var(--color-surface); border:1px solid var(--color-border); border-radius:10px; overflow:hidden; }
table.data-table th { text-align:left; font-size:12px; text-transform:uppercase; letter-spacing:0.03em; color:var(--color-text-muted); background:var(--color-bg); padding:10px 14px; border-bottom:1px solid var(--color-border); }
table.data-table td { padding:10px 14px; border-bottom:1px solid var(--color-border); }
table.data-table tr:last-child td { border-bottom:none; }
table.data-table tr:hover td { background:#FAFCFC; }
.badge { display:inline-block; padding:2px 10px; border-radius:99px; font-size:12px; font-weight:600; }
.badge-active { background:var(--color-success-bg); color:var(--color-success-text); }
.badge-disabled { background:var(--color-danger-bg); color:var(--color-danger-text); }
.auth-body { display:flex; align-items:center; justify-content:center; min-height:100vh; background:var(--color-bg); margin:0; }
.auth-wrapper { width:100%; max-width:380px; padding:0 20px; }
.auth-brand { text-align:center; margin-bottom:20px; }
.dashboard-grid { display:grid; grid-template-columns:1fr 1fr; gap:16px; max-width:600px; }
.dashboard-tile { display:flex; align-items:center; gap:8px; background:var(--color-surface); border:1px solid var(--color-border); border-radius:12px; padding:24px; color:var(--color-text); font-weight:600; }
.dashboard-tile:hover { border-color:var(--color-accent); text-decoration:none; }
.actions-grid { display:flex; flex-direction:column; gap:16px; margin-top:20px; }
.inline-form { display:flex; align-items:flex-end; gap:10px; flex-wrap:wrap; }
@media (max-width: 640px) {
  .form-row { grid-template-columns:1fr; }
  .dashboard-grid { grid-template-columns:1fr; }
  .navbar { flex-direction:column; align-items:flex-start; gap:10px; }
}
```

---

# 11. `Dockerfile` + `entrypoint.sh` **[v1.1.0]**

## 11.1. `Dockerfile` — conteneur non-root + healthcheck

```dockerfile
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN useradd --create-home --uid 1000 appuser
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/login')" || exit 1
ENTRYPOINT ["/entrypoint.sh"]
```

## 11.2. `entrypoint.sh` — bascule vers l'utilisateur non privilégié

Le conteneur démarre brièvement en root, uniquement pour donner les bons droits au volume `data/`, puis exécute l'application sous l'utilisateur non privilégié `appuser` (uid 1000).

```sh
#!/bin/sh
set -e
mkdir -p /app/data
chown -R appuser:appuser /app/data
exec su -s /bin/sh -c "uvicorn app.main:app --host 0.0.0.0 --port 8000" appuser
```

---

# 12. `check-config.sh` **[v1.1.2 : nouveau]**

Script d'aide à la configuration, généré à la racine du projet par l'installeur. À lancer **après** avoir édité le `.env` et **avant** de démarrer le conteneur. Il ne modifie rien et ne lance rien : il vérifie que la configuration est complète et cohérente, et teste la connectivité réseau vers le contrôleur de domaine. Code de sortie 0 si tout est bon, 1 si un problème bloquant subsiste — ce qui permet aussi de l'enchaîner dans un pipeline (`./check-config.sh && docker compose up --build -d`).

Complément côté `.env` : depuis la v1.1.2, le `.env.example` (et donc le `.env` généré) est **commenté** — chaque variable est précédée d'une explication et des marqueurs `🔧 ADAPTATION CLIENT`.

```bash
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
```

---

**Fin de l'étape 2 (v1.1.2).** L'intégralité du code source applicatif, dans sa version sécurisée, est documentée, commentée, avec exemples d'utilisation. Combinée à l'étape 1 (manifeste, architecture, manuel, installation, tests, release notes, prompt de reprise), cette documentation permet à un développeur n'ayant jamais vu le projet de le comprendre, le reconstruire et le faire évoluer de façon autonome.
