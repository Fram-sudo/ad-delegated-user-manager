"""
Génération des 3 documents PDF via Typst (compilation en mémoire).
"""
from pathlib import Path
from datetime import date
import typst
from jinja2 import Environment, FileSystemLoader

from app.config import DATA_DIR, ENTREPRISE_NOM, RGPD_CONTACT_DPO

TEMPLATES_DIR = Path(__file__).parent / "templates"
_env = Environment(loader=FileSystemLoader(TEMPLATES_DIR))


def _escape_typst(value) -> str:
    return str(value).replace('\\', '\\\\').replace('"', '\\"')


_env.filters['typst_escape'] = _escape_typst


def find_existing_user_folder(sam: str):
    for existing in DATA_DIR.glob(f"*/{sam}"):
        if existing.is_dir():
            return existing
    return None


def find_user_folder(sam: str) -> Path:
    existing = find_existing_user_folder(sam)
    if existing:
        return existing
    folder = DATA_DIR / date.today().isoformat() / sam
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def _render_and_compile(template_name: str, context: dict, output_path: Path) -> None:
    template = _env.get_template(template_name)
    rendered = template.render(**context)
    typst.compile(input=rendered.encode('utf-8'), output=str(output_path))


def _base_context(user: dict) -> dict:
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
    sam = user['sam_account_name']
    folder = find_user_folder(sam)
    context = _base_context(user)
    context['mot_de_passe'] = password
    context['profil'] = profil
    _render_and_compile('identifiants-charte.typ.j2', context, folder / 'identifiants-charte.pdf')
    return folder


def regenerate_rgpd_reglement(user: dict) -> Path:
    sam = user['sam_account_name']
    folder = find_user_folder(sam)
    context = _base_context(user)
    _render_and_compile('formulaire-rgpd.typ.j2', context, folder / 'formulaire-rgpd.pdf')
    _render_and_compile('reglement-interieur.typ.j2', context, folder / 'reglement-interieur.pdf')
    return folder
