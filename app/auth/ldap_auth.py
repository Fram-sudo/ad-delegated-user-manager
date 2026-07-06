"""
Authentification et autorisation des utilisateurs de l'application.
"""
from ldap3 import Server, Connection, ALL, SUBTREE
from ldap3.utils.conv import escape_filter_chars

from app.config import LDAP_SERVER, LDAP_DOMAIN, LDAP_BASE_DN, LDAP_ACCESS_GROUP, SVC_USER, SVC_PASSWORD


def authenticate_user(username: str, password: str) -> bool:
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
    server = Server(LDAP_SERVER, get_info=ALL)
    conn = Connection(
        server,
        user=f"{LDAP_DOMAIN}\\{SVC_USER}",
        password=SVC_PASSWORD,
        auto_bind=True,
    )

    escaped_username = escape_filter_chars(username)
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
