"""
Lecture centralisée des variables d'environnement (.env).
"""
import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

LDAP_SERVER = os.getenv("LDAP_SERVER")
LDAP_DOMAIN = os.getenv("LDAP_DOMAIN")
LDAP_BASE_DN = os.getenv("LDAP_BASE_DN")
LDAP_USERS_OU = os.getenv("LDAP_USERS_OU")
LDAP_PROFILS_OU = os.getenv("LDAP_PROFILS_OU")
LDAP_ACCESS_GROUP = os.getenv("LDAP_ACCESS_GROUP")

LDAP_CA_CERT_PATH = os.getenv("LDAP_CA_CERT_PATH", "").strip() or None

SVC_USER = os.getenv("SVC_USER")
SVC_PASSWORD = os.getenv("SVC_PASSWORD")

DATA_DIR = Path("data")
ENTREPRISE_NOM = os.getenv("ENTREPRISE_NOM", "Entreprise")
RGPD_CONTACT_DPO = os.getenv("RGPD_CONTACT_DPO", "")

SESSION_SECRET = os.getenv("SESSION_SECRET")

COOKIE_SECURE = os.getenv("COOKIE_SECURE", "false").strip().lower() == "true"

RATE_LIMIT_LOGIN = os.getenv("RATE_LIMIT_LOGIN", "5/minute")

AUDIT_LOG_PATH = os.getenv("AUDIT_LOG_PATH", "data/audit.log")
