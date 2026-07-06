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
