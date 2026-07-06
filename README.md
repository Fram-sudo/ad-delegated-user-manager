# Outil de gestion déléguée des accès Active Directory

Application web interne permettant à des utilisateurs habilités **non-informaticiens** (RH, responsables de service) de créer et gérer des comptes Active Directory, sans jamais leur donner d'accès direct à l'annuaire ni aux outils d'administration Windows.

Chaque création génère automatiquement un compte AD complet (identifiant, mot de passe, appartenance aux groupes, placement dans la bonne unité d'organisation) à partir d'un simple formulaire (prénom, nom, email, profil métier), ainsi que trois documents PDF associés (identifiants + charte informatique, formulaire RGPD, règlement intérieur).

> **Statut** : projet fonctionnel, validé en environnement de laboratoire. À adapter et durcir avant une mise en production réelle (voir la documentation).

## Fonctionnalités

- **Authentification déléguée** : chaque utilisateur se connecte avec son propre compte AD ; seules les personnes membres d'un groupe d'accès dédié peuvent utiliser l'outil.
- **Création de comptes par profil** : le choix d'un « profil » métier détermine automatiquement l'OU de destination et les groupes attribués. Les profils sont pilotés depuis l'Active Directory, sans modification de code.
- **Recherche, consultation et gestion** : réinitialisation de mot de passe, réactivation, changement de profil.
- **Génération documentaire** : trois PDF produits à la volée via [Typst](https://typst.app/), sans stockage durable du mot de passe.
- **Sécurité** : documents servis derrière authentification, protection CSRF, rate limiting, en-têtes de sécurité HTTP, journal d'audit, conteneur non-root, LDAPS avec validation de certificat configurable.

## Stack technique

FastAPI (Python 3.12) · Jinja2 · ldap3 · Typst (package Python) · slowapi · Docker / Docker Compose. Active Directory sous Windows Server (AD DS + AD CS pour LDAPS). Frontend HTML/CSS simple, sans framework JavaScript.

## Démarrage rapide

### Prérequis

- Un contrôleur de domaine Active Directory avec **LDAPS actif** (port 636).
- Un serveur Linux (Debian 12 recommandé) avec **Docker** et **Docker Compose**.
- Une structure de délégation dans l'AD (OU, groupes, compte de service). La procédure complète, en PowerShell et en clics, est décrite dans [`docs/01-manifeste-architecture.md`](docs/01-manifeste-architecture.md) (sections 1.4 à 1.6).

### Installation

```bash
chmod +x install.sh
./install.sh                 # crée le projet dans ./ad-usermanager

cd ad-usermanager
nano .env                    # renseigner les valeurs (le fichier est commenté)
# déposer votre logo dans app/static/img/logo.png

./check-config.sh            # vérifie la configuration avant de lancer

docker compose up --build -d
docker compose logs -f
```

Accès : `http://<ip-serveur>:8000/login`

## Documentation

| Document | Contenu |
|---|---|
| [`docs/01-manifeste-architecture.md`](docs/01-manifeste-architecture.md) | Manifeste, principes d'architecture et de sécurité, architecture, manuel produit, installation, **préparation de l'Active Directory (PowerShell + clics)**, tests, release notes. |
| [`docs/02-code-source.md`](docs/02-code-source.md) | Code source intégral commenté, fichier par fichier, avec docstrings et exemples. |
| [`docs/03-adaptation-production.md`](docs/03-adaptation-production.md) | Checklist de passage du lab à la production, variables à adapter, **personnalisation de la convention d'identifiant**, durcissement sécurité. |
| [`docs/04-cas-usage-exemple.md`](docs/04-cas-usage-exemple.md) | Exemple complet déroulé de bout en bout, d'un AD existant jusqu'à la création d'un compte par un utilisateur métier. |

## Sécurité et limites connues

Cet outil est un **point d'entrée vers l'Active Directory** : il doit être déployé avec soin. Avant toute exposition au-delà d'un réseau interne cloisonné, notamment :

- activer la validation du certificat LDAPS (`LDAP_CA_CERT_PATH`) ;
- placer un reverse proxy HTTPS devant l'application et passer `COOKIE_SECURE=true` ;
- déplacer le mot de passe du compte de service vers un gestionnaire de secrets (il est en clair dans `.env`) ;
- vérifier que le générateur de mot de passe respecte la politique du domaine cible.

Le détail figure dans [`docs/03-adaptation-production.md`](docs/03-adaptation-production.md).

**Ne commitez jamais** votre fichier `.env` ni le dossier `data/` : ils contiennent des secrets, des mots de passe en clair dans les PDF générés, et le journal d'audit. Le [`.gitignore`](.gitignore) fourni les exclut déjà.

## Licence

Distribué sous licence MIT. Voir [`LICENSE`](LICENSE).
