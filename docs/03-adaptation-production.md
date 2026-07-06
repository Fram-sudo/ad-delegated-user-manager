# Fiche d'adaptation — Passage du lab à la production client

**Version de l'outil : 1.1.3 (sécurisée + robustesse)**

Cette fiche est une checklist condensée à suivre lors d'un vrai déploiement chez un client. Pour le détail complet de chaque point, voir la documentation technique complète (étapes 1 et 2).

> Pour un exemple concret déroulé de bout en bout (d'un AD existant jusqu'à la création d'un compte par un utilisateur métier), voir le document **« Cas d'usage documenté »** (`cas-usage-exemple.md`).

---

## 0. Prérequis serveur et déroulé du script d'installation

### Ce qu'il faut installer sur la VM Debian AVANT de lancer le script

Le script `install-ad-usercreator.sh` vérifie lui-même la présence de Docker et s'arrête avec un message clair s'il manque. Deux prérequis sont à ta charge :

- **Docker Engine** et **Docker Compose (plugin `docker compose`)**.
- Le reste (`python3`, `curl`) est déjà présent sur une Debian standard. `python3` sert à générer la clé de session (repli sur `openssl` sinon), `curl` à télécharger le logo.

Installation de Docker sur Debian 12 :

```bash
sudo apt update
sudo apt install -y ca-certificates curl
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian $(. /etc/os-release && echo $VERSION_CODENAME) stable" | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
sudo apt update
sudo apt install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
```

Optionnel (pour ne pas taper `sudo` devant chaque commande docker) :

```bash
sudo usermod -aG docker $USER
# puis se déconnecter / reconnecter pour que le groupe soit pris en compte
```

La VM a besoin d'un **accès internet** pour l'étape `docker compose up --build` (téléchargement de l'image Python de base et des paquets listés dans `requirements.txt`), et pour le téléchargement du logo.

### Ce que fait le script (et ce qu'il ne fait pas)

Le script, une fois exécuté :

1. Vérifie les prérequis (Docker + Compose) et s'arrête proprement si absent.
2. Crée toute l'arborescence du projet (dossier `app-usercreator` par défaut, ou le nom passé en argument).
3. Écrit le contenu réel et intégral des fichiers du projet (code Python, templates HTML et Typst, CSS/JS, Dockerfile, docker-compose, requirements...).
4. Génère le fichier `.env` à partir de `.env.example`, avec une **clé de session aléatoire unique**. Les autres valeurs restent celles du lab.
5. Tente de télécharger le logo (message clair en cas d'échec, pour le poser à la main).
6. Affiche un récapitulatif de ce qu'il reste à faire.

Il **ne lance pas** le conteneur et **ne renseigne pas** les vraies valeurs de connexion à l'AD (impossible à deviner) — ces deux étapes sont manuelles et volontairement laissées à l'opérateur.

### Déroulé complet côté opérateur

```bash
chmod +x install-ad-usercreator.sh
./install-ad-usercreator.sh              # ou : ./install-ad-usercreator.sh mon-dossier

nano app-usercreator/.env                # renseigner LDAP_*, SVC_PASSWORD, etc.
                                         # (le .env est commenté pour vous guider)

cd app-usercreator
./check-config.sh                        # vérifie que le .env est complet et que
                                         # le DC répond — ne lance rien

# Vérifier que le logo est présent, sinon le déposer manuellement :
#   app/static/img/logo.png

docker compose up --build -d             # construit l'image et lance le conteneur
docker compose logs -f                   # suivre le démarrage
```

Accès une fois lancé : `http://<ip-serveur>:8000/login`

### Aides à la configuration fournies (depuis la v1.1.2)

Deux éléments facilitent la mise en service, en plus du récapitulatif affiché en fin d'installation :

- **`.env` commenté** : le fichier `.env` généré contient, avant chaque variable, une ligne expliquant ce qu'elle attend, avec les marqueurs `🔧 ADAPTATION CLIENT`. Vous éditez en connaissant le sens et un exemple de chaque champ.
- **`check-config.sh`** : script de vérification à lancer après avoir édité le `.env`, avant de démarrer le conteneur. Il ne lance rien et ne modifie rien ; il contrôle en 7 points : présence du `.env`, variables obligatoires renseignées, valeurs du lab non conservées (`change-moi`, secret non généré → bloquants), longueur de la clé de session, cohérence production (`COOKIE_SECURE`, `LDAP_CA_CERT_PATH` → avertissements), présence du logo, et connectivité réseau vers le contrôleur de domaine sur le port 636 (LDAPS). Code de sortie 0 si tout est bon, 1 si un problème bloquant subsiste.

  ```bash
  cd app-usercreator
  ./check-config.sh
  ```

---

## 1. Vérifications côté Active Directory AVANT de lancer le script

| # | Vérification | Comment | Si KO |
|---|---|---|---|
| 1 | LDAPS fonctionnel sur le DC cible | `openssl s_client -connect <dc>:636 -showcerts` depuis le futur serveur applicatif | Installer un rôle AD CS (Enterprise Root CA), voir doc étape 1 |
| 2 | OU/groupes/profils déjà en place, ou à créer | Vérifier avec le client s'il a déjà une structure de groupes fonctionnels, ou s'il faut la créer (voir doc étape 1 §1.4) | Créer la structure `OU=Profils` + groupes `PROFIL-*`/`GRP-*` + attribut `info` par profil |
| 3 | Compte de service dédié créé et délégué | Compte AD créé (jamais un compte existant à privilèges larges), avec délégation de contrôle sur les OU concernées, portée **"Cet objet et tous les objets descendants"** (pas "Descendants uniquement" — piège vécu) | Suivre doc étape 1 §1.5 et §1.6 |
| 4 | Groupe d'accès à l'application identifié | Un groupe AD existant peut être réutilisé, ou en créer un dédié | Créer `APP-UserCreator-Access` (ou équivalent) |
| 5 | Politique de mot de passe du domaine connue | Demander au client, ou consulter `Get-ADDefaultDomainPasswordPolicy` sur le DC | Adapter `generate_password()` dans `ad_service.py` si plus stricte que 8 caractères / 3 catégories |
| 6 | Certificat de la CA du client récupéré | Pour activer la validation du certificat LDAPS en production (`LDAP_CA_CERT_PATH`) | Exporter le certificat de la CA du client au format PEM et le placer sur le serveur applicatif |

## 2. Variables `.env` à modifier — obligatoirement

| Variable | Valeur lab (à NE PAS garder) | Exemple valeur client |
|---|---|---|
| `LDAP_SERVER` | `192.168.10.250` | IP ou hostname du DC réel du client |
| `LDAP_DOMAIN` | `LAB` | Nom NetBIOS réel (ex: `ACME`) |
| `LDAP_BASE_DN` | `DC=lab,DC=local` | Ex: `DC=acme,DC=local` ou `DC=acme,DC=fr` |
| `LDAP_USERS_OU` | `OU=Utilisateurs,OU=Delegation-UserCreator,DC=lab,DC=local` | OU réelle définie avec le client |
| `LDAP_PROFILS_OU` | `OU=Profils,OU=Delegation-UserCreator,DC=lab,DC=local` | OU réelle des profils |
| `LDAP_ACCESS_GROUP` | `APP-UserCreator-Access` | Nom réel du groupe d'accès |
| `SVC_USER` | `svc-usercreator` | Nom réel du compte de service créé pour ce client |
| `SVC_PASSWORD` | `change-moi` | Mot de passe réel — **idéalement injecté via un vault, pas en clair** |
| `ENTREPRISE_NOM` | `ACME` | Nom réel affiché sur les documents (si différent) |
| `RGPD_CONTACT_DPO` | `dpo@example.com` | Contact DPO réel du client |
| `SESSION_SECRET` | générée automatiquement par le script | Rien à faire — déjà unique par installation |

### Variables de sécurité (depuis la v1.1.0)

| Variable | Valeur lab | Valeur production recommandée |
|---|---|---|
| `LDAP_CA_CERT_PATH` | *(vide)* → validation du certificat LDAPS désactivée | Chemin vers le certificat PEM de la CA du client → validation activée |
| `COOKIE_SECURE` | `false` (HTTP simple en lab) | `true` (dès qu'un reverse proxy HTTPS est en place devant l'appli) |
| `RATE_LIMIT_LOGIN` | `5/minute` | À conserver ou ajuster selon la tolérance du client (syntaxe slowapi, ex: `10/minute`, `3/30seconds`). **[v1.1.1]** s'applique aussi au générateur de mot de passe. |
| `AUDIT_LOG_PATH` | `data/audit.log` | À conserver, ou pointer vers un chemin monté/collecté par un outil de log centralisé |

## 3. Fichiers à revoir si la convention diffère de celle du lab

| Fichier | Fonction | À changer si... |
|---|---|---|
| `app/ad/ad_service.py` | `generate_samaccountname()` | Le client a une convention d'identifiant différente (prenom.nom, matricule...) — **procédure et variantes prêtes à coller en §3bis** |
| `app/ad/ad_service.py` | `validate_user_input()` **[v1.1.1]** | Le client attend d'autres règles de validation (format email interne strict, champs supplémentaires obligatoires...) |
| `app/documents/templates/*.typ.j2` | Contenu des 3 documents | Le texte de charte/RGPD/règlement doit être remplacé par les vrais textes validés juridiquement par le client — **ne jamais utiliser le texte type du lab tel quel en production** |
| `app/static/style.css` | Variables `--color-*` en tête de fichier | La charte graphique doit être adaptée à votre organisation |
| `app/static/img/logo.png` | Logo affiché | Remplacer par le logo du client réel |

## 3bis. Personnaliser la convention d'identifiant (SamAccountName)

L'identifiant de connexion (SamAccountName) est **généré automatiquement** à partir du prénom et du nom, par la fonction `generate_samaccountname()` dans `app/ad/ad_service.py`. C'est l'endroit **unique** à modifier pour changer cette convention.

### Règle actuelle (par défaut)

- **Nom simple** : initiale du prénom + les 2 premières lettres du nom.
  Exemple : *Jean MACRON* → **`jma`**, *Émilie Lefèvre* → **`ele`**.
- **Nom composé** : initiale du prénom + l'initiale de chaque partie du nom.
  Exemple : *Marie Ange-Durand* → **`mad`**.
- **En cas d'homonyme** (identifiant déjà pris), l'identifiant est automatiquement étendu d'une lettre supplémentaire du nom (`jma` → `jmac` → `jmacr`...).

Les accents sont retirés et tout est mis en minuscules dans tous les cas.

### Où et comment modifier

Ouvrez `app/ad/ad_service.py`, repérez la fonction `generate_samaccountname` (signalée par le marqueur `🔧 ADAPTATION CLIENT`), et remplacez son corps par l'une des variantes ci-dessous. **Ne changez pas la signature** `def generate_samaccountname(prenom: str, nom: str, conn: Connection) -> str:` — le reste de l'application en dépend. Chaque variante conserve la vérification d'unicité (l'identifiant est comparé à l'annuaire, et un suffixe est ajouté en cas de collision), il n'y a donc rien d'autre à toucher.

Les fonctions utilitaires `_split_name_parts()` (découpe prénom/nom, retire accents et met en minuscules) restent utilisées par toutes les variantes.

### Variante A — `prenom.nom` (ex. *Jean MACRON* → `jean.macron`)

```python
def generate_samaccountname(prenom: str, nom: str, conn: Connection) -> str:
    prenom_parts = _split_name_parts(prenom)
    nom_parts = _split_name_parts(nom)
    if not prenom_parts or not nom_parts:
        raise ValidationError("Prénom ou nom vide : impossible de générer un identifiant.")

    base = prenom_parts[0] + "." + "".join(nom_parts)  # nom composé collé

    def exists(sam: str) -> bool:
        conn.search(
            search_base=LDAP_BASE_DN,
            search_filter=f"(sAMAccountName={escape_filter_chars(sam)})",
            search_scope=SUBTREE,
            attributes=["sAMAccountName"],
        )
        return len(conn.entries) > 0

    candidate = base
    n = 2
    while exists(candidate):
        candidate = f"{base}{n}"
        n += 1
    return candidate
```

### Variante B — initiale prénom + nom complet (ex. *Jean MACRON* → `jmacron`)

```python
def generate_samaccountname(prenom: str, nom: str, conn: Connection) -> str:
    prenom_parts = _split_name_parts(prenom)
    nom_parts = _split_name_parts(nom)
    if not prenom_parts or not nom_parts:
        raise ValidationError("Prénom ou nom vide : impossible de générer un identifiant.")

    base = prenom_parts[0][0] + "".join(nom_parts)

    def exists(sam: str) -> bool:
        conn.search(
            search_base=LDAP_BASE_DN,
            search_filter=f"(sAMAccountName={escape_filter_chars(sam)})",
            search_scope=SUBTREE,
            attributes=["sAMAccountName"],
        )
        return len(conn.entries) > 0

    candidate = base
    n = 2
    while exists(candidate):
        candidate = f"{base}{n}"
        n += 1
    return candidate
```

### Variante C — nom complet + initiale prénom (ex. *Jean MACRON* → `macronj`)

```python
def generate_samaccountname(prenom: str, nom: str, conn: Connection) -> str:
    prenom_parts = _split_name_parts(prenom)
    nom_parts = _split_name_parts(nom)
    if not prenom_parts or not nom_parts:
        raise ValidationError("Prénom ou nom vide : impossible de générer un identifiant.")

    base = "".join(nom_parts) + prenom_parts[0][0]

    def exists(sam: str) -> bool:
        conn.search(
            search_base=LDAP_BASE_DN,
            search_filter=f"(sAMAccountName={escape_filter_chars(sam)})",
            search_scope=SUBTREE,
            attributes=["sAMAccountName"],
        )
        return len(conn.entries) > 0

    candidate = base
    n = 2
    while exists(candidate):
        candidate = f"{base}{n}"
        n += 1
    return candidate
```

### Aperçu comparatif des conventions

| Prénom Nom | Défaut | A (`prenom.nom`) | B (`jmacron`) | C (`macronj`) |
|---|---|---|---|---|
| Jean MACRON | `jma` | `jean.macron` | `jmacron` | `macronj` |
| Marie Ange-Durand | `mad` | `marie.angedurand` | `mangedurand` | `angedurandm` |
| Émilie Lefèvre | `ele` | `emilie.lefevre` | `elefevre` | `lefevree` |
| Jean-Pierre Dupont | `jdu` | `jean.dupont` | `jdupont` | `dupontj` |

### Points d'attention

- **Longueur** : le SamAccountName est limité à 20 caractères par Active Directory. Les conventions « nom complet » (A, B, C) peuvent s'en approcher pour des noms longs — à vérifier si votre population a des noms à rallonge.
- **Cohérence avec l'email/UPN** : l'email (`userPrincipalName`) est saisi séparément dans le formulaire ; il n'est pas dérivé du SamAccountName. Si le client veut que l'email suive la même convention, c'est un autre ajustement (à faire côté formulaire ou en dérivant l'email dans `create_user`).
- **Après modification** : reconstruire l'image (`docker compose up --build -d`). Un test de création sur un compte fictif permet de valider la nouvelle convention (voir §5).

## 4. Sécurité & robustesse — état après les passes v1.1.0 et v1.1.1

**Déjà traité (aucune action requise) :**
- ✅ Route des documents protégée par session (les PDF contenant des mots de passe ne sont plus accessibles sans être connecté)
- ✅ Protection CSRF sur tous les formulaires modifiant l'AD
- ✅ Limite de tentatives de connexion sur `/login` (slowapi)
- ✅ **[v1.1.1]** Générateur de mot de passe (`/api/generate-password`) également rate-limité
- ✅ En-têtes de sécurité HTTP sur toutes les réponses (anti-clickjacking, anti-sniffing, CSP, referrer-policy)
- ✅ Documentation Swagger/OpenAPI désactivée (`/docs`, `/redoc`, `/openapi.json` renvoient 404)
- ✅ Journal d'audit applicatif (`data/audit.log` : qui a fait quoi, quand)
- ✅ Messages d'erreur génériques à l'écran, détail technique conservé dans les logs et l'audit
- ✅ Conteneur Docker s'exécutant en utilisateur non privilégié
- ✅ **[v1.1.1]** Fermeture garantie des connexions au contrôleur de domaine (try/finally) — évite l'épuisement des connexions du DC en cas d'erreur
- ✅ **[v1.1.1]** Validation des saisies côté serveur (prénom/nom/email) avant tout contact avec l'AD — ne dépend plus du seul `required` du navigateur

**Reste à faire avant une exposition au-delà d'un réseau interne cloisonné :**
- [ ] **Activer la validation du certificat LDAPS** : renseigner `LDAP_CA_CERT_PATH` avec le certificat de la CA du client.
- [ ] **Mettre un reverse proxy HTTPS** (nginx/Traefik) devant l'application, puis passer `COOKIE_SECURE=true`. Ne pas exposer le port 8000 en direct.
- [ ] **Migrer le mot de passe du compte de service vers un vault** de secrets si l'exigence du client l'impose.
- [ ] **Vérifier le générateur de mot de passe** contre la politique de complexité réelle du domaine cible.
- [ ] **Prévoir la rotation/collecte du journal d'audit** (`data/audit.log`).

> **À savoir (limite inhérente, pas un défaut corrigeable simplement)** : la session est un cookie signé sans état côté serveur. À la déconnexion, le cookie n'est pas invalidé côté serveur — s'il avait été intercepté, il resterait techniquement valide jusqu'à son expiration (8 h). Un vrai correctif nécessiterait un magasin de sessions côté serveur (Redis…), jugé disproportionné à ce stade. La durée de vie courte est la mitigation retenue.

## 5. Test de fumée post-déploiement (5 minutes)

1. Se connecter avec un compte membre du groupe d'accès → tableau de bord affiché.
2. Créer un utilisateur de test → vérifier sa présence dans la bonne OU et ses groupes dans ADUC.
3. Ouvrir les 3 documents PDF générés → vérifier que les informations et le nom de l'entreprise sont corrects.
4. Rechercher cet utilisateur → le retrouver dans la liste.
5. Réinitialiser son mot de passe, changer son profil, le désactiver puis le réactiver depuis ADUC et vérifier que le bouton de réactivation apparaît bien dans l'outil.
6. **Vérifications sécurité** : ouvrir un PDF sans être connecté (navigation privée) doit rediriger vers la connexion ; `cat data/audit.log` doit montrer une ligne par action effectuée ; `curl -i http://<serveur>:8000/docs` doit renvoyer 404.
7. **[v1.1.1] Vérification validation** : tenter de créer un utilisateur avec un prénom vide (en forçant l'envoi) doit afficher un message clair « Le prénom est vide ou invalide. » et non une erreur système.
8. Supprimer l'utilisateur de test dans ADUC une fois la validation terminée.
