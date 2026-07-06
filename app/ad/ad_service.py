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
        >>> validate_user_input("   ", "Martin", "j@example.com")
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
