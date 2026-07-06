# Outil de gestion déléguée des accès Active Directory

## Documentation technique et fonctionnelle — Étape 1/2

**Statut : v1.1.3 — Environnement de lab validé, passes de sécurisation et de robustesse appliquées, prêt pour déploiement pilote**
**Périmètre de cette étape** : Manifeste, architecture, manuel produit, installation/configuration, script de reconstruction d'arborescence, stratégie de tests, release notes, prompt de reprise de contexte.
**Hors périmètre de cette étape** : code source intégral commenté des scripts applicatifs (fourni à l'étape 2).

> **Note de version** : la 1.1.0 a intégré une passe de sécurisation complète par rapport à la 1.0.0 ; la **1.1.1** ajoute une passe de robustesse (fermeture garantie des connexions LDAP, validation d'entrée côté serveur, rate limiting du générateur de mot de passe) ; la **1.1.2** ajoute les aides à la configuration (`.env` commenté, `check-config.sh`) ; la **1.1.3** ajoute la procédure complète de préparation de l'Active Directory (sections 1.4 à 1.6). Les versions 1.1.2 et 1.1.3 ne modifient pas le code applicatif (les en-têtes `Version` dans les fichiers de code restent donc en 1.1.1).

---

## Sommaire

1. [Manifeste du projet](#1-manifeste-du-projet)
2. [Architecture générale](#2-architecture-générale)
3. [Manuel du produit](#3-manuel-du-produit)
4. [Installation, déploiement & configuration](#4-installation-déploiement--configuration)
5. [Script de reconstruction de l'arborescence](#5-script-de-reconstruction-de-larborescence)
6. [Stratégie de tests de régression](#6-stratégie-de-tests-de-régression)
7. [Release notes](#7-release-notes)
8. [Prompt de reprise de contexte](#8-prompt-de-reprise-de-contexte)

---

# 1. Manifeste du projet

## 1.1. Genèse

Dans de nombreuses organisations, la création d'un compte utilisateur dans l'Active Directory passe exclusivement par le service informatique (ou un prestataire infogérant), ce qui crée un goulot d'étranglement pour des opérations pourtant simples et récurrentes comme l'arrivée d'un nouveau salarié.

L'objectif de cet outil est de déléguer cette tâche à des personnes identifiées en interne (typiquement RH ou responsables de service), sans pour autant leur donner un accès direct à l'Active Directory ni aux outils d'administration Windows.

## 1.2. Raison d'être du produit

Une application web interne qui permet à des utilisateurs habilités (non-informaticiens) de :
- créer un compte Active Directory complet (identifiant, mot de passe, appartenance aux bons groupes, placement dans la bonne unité d'organisation) à partir d'un simple formulaire (prénom, nom, email, profil métier) ;
- générer automatiquement les documents administratifs associés (identifiants + charte informatique à signer, formulaire d'information RGPD, règlement intérieur) ;
- rechercher, consulter et gérer les comptes existants (réinitialisation de mot de passe, réactivation, changement de profil) ;

le tout sans jamais exposer d'outil d'administration AD (ADUC, PowerShell) aux utilisateurs finaux, et sans que ces utilisateurs aient le moindre droit direct sur l'annuaire.

## 1.3. Principes d'architecture retenus

Ces règles ont émergé au fil du projet et doivent être respectées dans toute évolution future :

**Séparation stricte identité / autorisation / action.** Trois mécanismes distincts, jamais fusionnés :
- *Identité* : bind LDAP avec les creds saisis par l'utilisateur (`authenticate_user`) — prouve qui il est.
- *Autorisation* : vérification d'appartenance à un groupe AD dédié (`APP-UserCreator-Access`), effectuée avec le compte de service (`is_authorized`) — prouve qu'il a le droit d'utiliser l'outil.
- *Action* : toute écriture dans l'AD (création, modification, déplacement) passe exclusivement par le compte de service, jamais par les creds de l'utilisateur connecté.

**Principe du moindre privilège pour le compte de service.** `svc-usercreator` ne dispose que d'une délégation de contrôle explicite et restreinte (création/suppression d'objets utilisateur, gestion des membres de groupe, lecture des OU profils) sur un périmètre précis de l'annuaire — jamais de droits d'administration globaux.

**LDAPS non négociable.** Toute écriture d'attribut sensible (mot de passe) exige une connexion chiffrée (port 636). Le code refuse structurellement d'écrire un mot de passe en LDAP simple. **[v1.1.0]** La validation du certificat du contrôleur de domaine est désormais configurable via `LDAP_CA_CERT_PATH` : désactivée si la variable est vide (lab), activée avec vérification stricte du certificat si un chemin de CA est fourni (production).

**Un profil = une OU + un ensemble de groupes, piloté depuis l'AD, pas depuis le code.** La correspondance profil → OU cible est stockée dans l'attribut `info` (Notes) du groupe `PROFIL-<nom>` ; la correspondance profil → groupes fonctionnels est portée par l'appartenance des groupes `GRP-*` au groupe `PROFIL-<nom>` (nesting). Ajouter, retirer ou reconfigurer un profil ne nécessite aucune modification de code, uniquement des changements dans Active Directory (ADUC ou PowerShell).

**Changement de profil = remplacement total.** Un changement de profil retire l'intégralité des groupes actuels de l'utilisateur et ne lui laisse que les groupes du nouveau profil — décision assumée pour garantir la cohérence profil/droits, documentée comme telle car elle supprime aussi tout groupe ajouté manuellement en dehors du mécanisme de profil.

**Tout DN doit être construit sur un identifiant garanti unique, jamais sur le nom affiché brut.** Le CN d'un utilisateur reprend le nom affiché (lisible dans ADUC) mais avec un suffixe numérique automatique en cas d'homonymie (`Jean MARTIN (2)`) — jamais basé sur le SamAccountName, pour ne pas dégrader la lisibilité de l'annuaire.

**Toute valeur variable injectée dans un filtre LDAP passe par `escape_filter_chars`.** Sans exception — un nom contenant une parenthèse ou un caractère spécial LDAP a déjà cassé une recherche en cours de développement (`malformed filter`).

**Génération de mot de passe sans caractères ambigus.** L'alphabet de génération exclut `0`, `i` et `l` minuscule pour éviter les erreurs de recopie. Le champ de saisie manuelle reste toujours disponible en complément du bouton de génération.

**Documents PDF générés via Typst, jamais stockés versionnés en dur.** Les 3 documents (identifiants+charte, RGPD, règlement intérieur) sont des templates Jinja2 (`.typ.j2`) compilés à la volée en mémoire (package Python `typst`, sans binaire externe). Le mot de passe en clair n'existe que le temps de la génération ou d'un reset — jamais stocké nulle part après coup.

**Anti-cache systématique sur les documents régénérés.** Les URLs de téléchargement portent un paramètre `?v=<timestamp de modification du fichier>` pour empêcher le navigateur de servir une version obsolète après régénération.

**Un seul fichier CSS, des variables en tête de fichier.** Toute la charte graphique (couleurs, rayons de bordure) est pilotée par des variables CSS dans `app/static/style.css` — aucune couleur codée en dur ailleurs, pour permettre une réadaptation rapide sans compétence de développeur.

**Documentation et code truffés de marqueurs `🔧 ADAPTATION CLIENT`.** Chaque endroit du code qui encode une convention propre à ce déploiement (nommage SamAccountName, chemins d'OU, validation de certificat) est explicitement signalé pour faciliter la reprise sur un autre client.

### Principes de sécurité ajoutés en v1.1.0

**[v1.1.0] Défense en profondeur sur le point d'entrée AD.** L'application étant un point d'entrée vers l'annuaire, plusieurs couches de protection ont été ajoutées et doivent être conservées dans toute évolution :

- *Documents servis par une route protégée, jamais en statique public.* Les PDF (qui contiennent des mots de passe en clair) sont servis par une route FastAPI dédiée qui vérifie la session avant de renvoyer le fichier, avec contrôle du nom de fichier autorisé et protection contre la traversée de répertoire. L'ancien montage `StaticFiles(directory="data")`, public, a été retiré.
- *Protection CSRF sur toute action modifiant l'AD.* Chaque formulaire POST (login, création, reset, réactivation, changement de profil, régénération) porte un jeton CSRF lié à la session, vérifié côté serveur par comparaison à temps constant. Le jeton est renouvelé après authentification.
- *Limite de tentatives de connexion.* La route `/login` est protégée par un rate limiter (slowapi), paramétrable via `RATE_LIMIT_LOGIN`, en complément du verrouillage natif d'Active Directory.
- *En-têtes de sécurité HTTP.* Toutes les réponses portent `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`, une `Content-Security-Policy` restrictive, et (si `COOKIE_SECURE`) `Strict-Transport-Security`.
- *Surface d'attaque réduite.* La documentation interactive de FastAPI (`/docs`, `/redoc`, `/openapi.json`) est désactivée pour ne pas exposer la cartographie des routes internes.
- *Messages d'erreur génériques côté utilisateur.* Le détail technique (erreurs LDAP brutes) est journalisé côté serveur et dans l'audit, mais l'écran n'affiche qu'un message sobre, sauf cas connus utiles et sans risque de fuite d'information (politique de mot de passe, ressource introuvable).
- *Journal d'audit applicatif.* Chaque action sensible (connexion réussie/échouée, création, reset, réactivation, changement de profil, régénération, téléchargement de document) est tracée en JSON Lines dans `data/audit.log` (horodatage, acteur, action, cible, résultat, détail).
- *Cookies de session durcis.* `SameSite=lax`, `HttpOnly` par défaut, `Secure` conditionné à `COOKIE_SECURE`, expiration après 8 h.
- *Conteneur non-root.* L'application s'exécute sous un utilisateur non privilégié (`appuser`, uid 1000) ; seule l'initialisation des droits du volume `data/` se fait brièvement en root via l'entrypoint.

**[v1.1.1] Robustesse d'un composant qui parle à l'AD.** Deux garanties supplémentaires, à conserver dans toute évolution :

- *Fermeture systématique des connexions LDAP.* Toute connexion ouverte avec le compte de service est fermée dans un bloc `try/finally` (côté routes, via le gestionnaire de contexte `service_connection()` ; côté `create_user`, via un `try/finally` interne). Sans cela, une exception survenant en cours de traitement laissait la connexion au contrôleur de domaine ouverte — fuite pouvant, répétée, épuiser les connexions disponibles du DC.
- *Validation des entrées côté serveur.* Les champs du formulaire de création (prénom, nom, email) sont validés par `validate_user_input()` AVANT toute connexion à l'AD. L'attribut `required` du HTML n'est qu'une barrière côté navigateur, contournable ; une saisie vide ou fautive est désormais refusée proprement (message clair, événement audité) sans consommer de connexion ni provoquer d'erreur système.

## 1.4. Préparation de l'Active Directory — arborescence, groupes et profils

> Ces trois sections (1.4 à 1.6) décrivent la préparation **complète** de l'annuaire, sans laquelle l'application ne peut pas fonctionner. Elles sont à réaliser **une fois** sur le contrôleur de domaine cible, avant de configurer le `.env`. Chaque étape est donnée en **PowerShell** (à lancer sur le DC dans une console PowerShell administrateur, module `ActiveDirectory` requis) **et** en **clics** (console *Utilisateurs et ordinateurs Active Directory*, `dsa.msc`, dite « ADUC »).

### Structure cible

L'application attend l'arborescence suivante (adapter `DC=lab,DC=local` au domaine réel) :

```
DC=lab,DC=local
└── OU=Delegation-UserCreator
    ├── OU=Utilisateurs            ← LDAP_USERS_OU (les comptes créés atterrissent ici)
    │   ├── OU=Commercial          ← OU cible du profil Commercial
    │   ├── OU=Comptabilite
    │   └── OU=Production
    ├── OU=Groupes                 ← contient le groupe d'accès + les groupes fonctionnels
    │   ├── APP-UserCreator-Access ← LDAP_ACCESS_GROUP (membres = utilisateurs de l'appli)
    │   ├── GRP-Commercial         ← droits métier réels attribués aux comptes
    │   ├── GRP-Comptabilite
    │   └── GRP-Production
    └── OU=Profils                 ← LDAP_PROFILS_OU (un groupe PROFIL-* par profil)
        ├── PROFIL-Commercial      ← info = DN de OU=Commercial ; member = GRP-Commercial
        ├── PROFIL-Comptabilite
        └── PROFIL-Production
```

> **⚠️ Contrainte imposée par le code (🔧 ADAPTATION CLIENT)** : le groupe d'accès `APP-UserCreator-Access` **doit** se trouver dans `OU=Groupes,OU=Delegation-UserCreator`. Ce chemin est codé en dur dans `app/auth/ldap_auth.py` (fonction `is_authorized`). Si vous placez le groupe ailleurs, il faut modifier ce chemin dans le code.

### Étape 1.4.a — Créer les OU

**PowerShell :**

```powershell
Import-Module ActiveDirectory

$base = "DC=lab,DC=local"                       # 🔧 domaine réel
$root = "OU=Delegation-UserCreator,$base"

# OU racine de la délégation
New-ADOrganizationalUnit -Name "Delegation-UserCreator" -Path $base

# Les 3 OU principales
New-ADOrganizationalUnit -Name "Utilisateurs" -Path $root
New-ADOrganizationalUnit -Name "Groupes"      -Path $root
New-ADOrganizationalUnit -Name "Profils"      -Path $root

# Une sous-OU par profil, sous Utilisateurs
$ouUsers = "OU=Utilisateurs,$root"
New-ADOrganizationalUnit -Name "Commercial"   -Path $ouUsers
New-ADOrganizationalUnit -Name "Comptabilite" -Path $ouUsers
New-ADOrganizationalUnit -Name "Production"   -Path $ouUsers
```

**Clics (ADUC) :** clic droit sur le domaine → *Nouveau* → *Unité d'organisation* → nommer `Delegation-UserCreator`. Répéter à l'intérieur pour créer `Utilisateurs`, `Groupes`, `Profils`, puis à l'intérieur de `Utilisateurs` pour `Commercial`, `Comptabilite`, `Production`. (La case *Protéger le conteneur contre une suppression accidentelle* peut rester cochée.)

### Étape 1.4.b — Créer les groupes

**PowerShell :**

```powershell
$ouGroups = "OU=Groupes,$root"

# Groupe d'accès à l'application (ses membres pourront se connecter à l'outil)
New-ADGroup -Name "APP-UserCreator-Access" -GroupScope Global -GroupCategory Security -Path $ouGroups

# Groupes fonctionnels : ce sont EUX qui portent les droits métier réels
# (partages, applications...). L'outil ne fait que les attribuer.
New-ADGroup -Name "GRP-Commercial"   -GroupScope Global -GroupCategory Security -Path $ouGroups
New-ADGroup -Name "GRP-Comptabilite" -GroupScope Global -GroupCategory Security -Path $ouGroups
New-ADGroup -Name "GRP-Production"   -GroupScope Global -GroupCategory Security -Path $ouGroups
```

**Clics (ADUC) :** clic droit sur `OU=Groupes` → *Nouveau* → *Groupe* → nom `APP-UserCreator-Access`, étendue *Globale*, type *Sécurité*. Répéter pour `GRP-Commercial`, `GRP-Comptabilite`, `GRP-Production`.

### Étape 1.4.c — Créer les groupes de profils (le cœur du mécanisme)

Chaque groupe `PROFIL-<nom>` porte deux informations lues par l'application :
- son attribut **`info`** (champ *Notes* dans ADUC) = le **DN de l'OU cible** où ranger les comptes de ce profil ;
- ses **membres** = les groupes `GRP-*` à attribuer automatiquement.

**PowerShell :**

```powershell
$ouProfils = "OU=Profils,$root"
$ouUsers   = "OU=Utilisateurs,$root"

# PROFIL-Commercial : range dans OU=Commercial, attribue GRP-Commercial
New-ADGroup -Name "PROFIL-Commercial" -GroupScope Global -GroupCategory Security -Path $ouProfils `
    -OtherAttributes @{ info = "OU=Commercial,$ouUsers" }
Add-ADGroupMember -Identity "PROFIL-Commercial" -Members "GRP-Commercial"

# PROFIL-Comptabilite
New-ADGroup -Name "PROFIL-Comptabilite" -GroupScope Global -GroupCategory Security -Path $ouProfils `
    -OtherAttributes @{ info = "OU=Comptabilite,$ouUsers" }
Add-ADGroupMember -Identity "PROFIL-Comptabilite" -Members "GRP-Comptabilite"

# PROFIL-Production
New-ADGroup -Name "PROFIL-Production" -GroupScope Global -GroupCategory Security -Path $ouProfils `
    -OtherAttributes @{ info = "OU=Production,$ouUsers" }
Add-ADGroupMember -Identity "PROFIL-Production" -Members "GRP-Production"
```

**Clics (ADUC) :** créer chaque groupe `PROFIL-*` dans `OU=Profils` comme à l'étape précédente. Puis, pour chacun : double-clic sur le groupe → onglet *Général* → champ **Notes** → coller le DN complet de l'OU cible (ex. `OU=Commercial,OU=Utilisateurs,OU=Delegation-UserCreator,DC=lab,DC=local`). Enfin, onglet *Membres* → *Ajouter* → ajouter le `GRP-*` correspondant.

> Pour **ajouter un profil plus tard**, il suffit de refaire cette étape 1.4.c (créer l'OU cible si besoin, le `GRP-*`, et le `PROFIL-*` avec son `info` et son membre) — aucune modification de code, le profil apparaît automatiquement dans l'application.

### Étape 1.4.d — Remplir le groupe d'accès

Les personnes qui utiliseront l'application (RH, responsables) doivent être membres de `APP-UserCreator-Access` :

```powershell
Add-ADGroupMember -Identity "APP-UserCreator-Access" -Members "jdupont","mmartin"   # 🔧 comptes réels
```

**Clics (ADUC) :** double-clic sur `APP-UserCreator-Access` → onglet *Membres* → *Ajouter* → sélectionner les comptes concernés.

## 1.5. Création du compte de service

Le compte de service (`svc-usercreator`) est celui qui effectuera **toutes** les écritures dans l'AD. Il ne doit **jamais** être un compte à privilèges larges (pas d'admin du domaine) : ses droits seront strictement délégués à l'étape 1.6.

**PowerShell :**

```powershell
$base = "DC=lab,DC=local"                        # 🔧 domaine réel
$pwd  = Read-Host -AsSecureString "Mot de passe du compte de service"

New-ADUser -Name "svc-usercreator" -SamAccountName "svc-usercreator" `
    -UserPrincipalName "svc-usercreator@lab.local" `
    -Path "CN=Users,$base" `                     # emplacement libre ; CN=Users par défaut
    -AccountPassword $pwd -Enabled $true `
    -PasswordNeverExpires $true
```

**Clics (ADUC) :** clic droit sur le conteneur *Users* (ou une OU dédiée aux comptes de service) → *Nouveau* → *Utilisateur* → renseigner `svc-usercreator`. Définir un mot de passe fort, cocher *Le mot de passe n'expire jamais*, décocher *L'utilisateur doit changer le mot de passe*.

> C'est ce nom et ce mot de passe qui iront dans `SVC_USER` et `SVC_PASSWORD` du fichier `.env`.

## 1.6. Délégation des droits au compte de service (moindre privilège)

On accorde à `svc-usercreator` uniquement les droits nécessaires, sur la seule OU `Delegation-UserCreator` et ses descendants. Le code effectue : créer un utilisateur, réinitialiser un mot de passe, écrire des attributs (dont `userAccountControl`), gérer l'appartenance aux groupes, et **déplacer** un compte d'une OU à l'autre (changement de profil).

> **⚠️ Piège vécu (important)** : le déplacement d'objet (changement de profil) échoue si la délégation est posée avec la portée « objets descendants uniquement ». Il faut la portée **« Cet objet et tous les objets descendants »** (`/I:T` en ligne de commande), sinon `Move-ADObject`/`modify_dn` est refusé sur les objets situés à la racine de l'OU.

### Option A — Ligne de commande (`dsacls`, précise et rapide)

À lancer sur le DC (invite de commandes ou PowerShell, en administrateur). Adapter le domaine NetBIOS `LAB\` et le DN.

```powershell
$dn = "OU=Delegation-UserCreator,DC=lab,DC=local"   # 🔧 DN réel
$svc = "LAB\svc-usercreator"                          # 🔧 NetBIOS réel

# Créer / supprimer / déplacer des objets utilisateur dans toute l'arbo déléguée
#   (CC = Create Child, DC = Delete Child ; /I:T = cet objet + tous les descendants)
dsacls "$dn" /I:T /G "${svc}:CCDC;user"

# Réinitialiser les mots de passe des utilisateurs (droit étendu Reset Password)
#   (/I:S = s'applique aux objets enfants, c.-à-d. les comptes utilisateurs)
dsacls "$dn" /I:S /G "${svc}:CA;Reset Password;user"

# Écrire les propriétés des utilisateurs (displayName, mail, userAccountControl...)
dsacls "$dn" /I:S /G "${svc}:WP;;user"

# Lire et écrire l'appartenance aux groupes (attribut member des objets groupe)
dsacls "$dn" /I:S /G "${svc}:RPWP;member;group"
```

> La lecture des OU, des groupes `PROFIL-*` (attributs `info`, `member`, `cn`) et des attributs utilisateurs est déjà permise par défaut aux comptes authentifiés — aucun droit de lecture supplémentaire n'est requis.

### Option B — Assistant graphique (*Délégation de contrôle*)

1. Dans ADUC, clic droit sur `OU=Delegation-UserCreator` → **Déléguer le contrôle…**
2. *Suivant* → *Ajouter* → sélectionner `svc-usercreator` → *Suivant*.
3. Choisir **Créer une tâche personnalisée à déléguer** → *Suivant*.
4. **Déléguer le contrôle de** → cocher *Ce dossier, les objets existants dans ce dossier et la création des nouveaux objets dans ce dossier* → *Suivant*.
   *(c'est l'équivalent graphique de la portée « cet objet et tous les descendants »)*
5. Cocher les autorisations :
   - *Créer/Supprimer les objets utilisateur* (Create/Delete User objects) ;
   - dans la liste, activer aussi *Contrôle total* **ou**, plus finement, *Écriture*, *Réinitialiser le mot de passe*, *Lire et écrire les informations d'appartenance (member)*.
6. *Suivant* → *Terminer*.

Si l'assistant ne propose pas assez finement l'écriture du `member`, relancer l'assistant avec la tâche **prédéfinie** *Modifier l'appartenance d'un groupe*, et une autre passe avec *Réinitialiser les mots de passe utilisateur…* — ces deux tâches prédéfinies couvrent respectivement la gestion des groupes et des mots de passe.

### Vérification de la délégation

Après la délégation, tester rapidement (depuis le serveur applicatif, une fois le `.env` rempli, ou via `check-config.sh` pour la connectivité). Le vrai test de bout en bout reste la création d'un compte via l'application (voir §5 de la fiche d'adaptation).

---

# 2. Architecture générale

**[v1.1.0]** Nouveaux fichiers par rapport à la 1.0.0, signalés par `[v1.1.0]` dans l'arbre : `app/audit.py`, `app/static/js/manage.js`, `entrypoint.sh`, et le fichier généré à l'exécution `data/audit.log`.

```
app-usercreator/
├── docker-compose.yml
├── Dockerfile                    # [v1.1.0] conteneur non-root + healthcheck
├── entrypoint.sh                 # [v1.1.0] bascule vers l'utilisateur non privilégié
├── check-config.sh               # [v1.1.2] vérification de la config avant lancement
├── requirements.txt              # [v1.1.0] + slowapi
├── .env                          # secrets réels, jamais commité
├── .env.example                  # gabarit versionnable commenté [v1.1.2] (+ variables sécurité)
├── data/                         # documents PDF générés + journal d'audit
│   ├── audit.log                 # [v1.1.0] journal d'audit (généré à l'exécution)
│   └── <AAAA-MM-JJ>/
│       └── <samaccountname>/
│           ├── identifiants-charte.pdf
│           ├── formulaire-rgpd.pdf
│           └── reglement-interieur.pdf
└── app/
    ├── __init__.py
    ├── main.py                   # routes FastAPI (durcies v1.1.0 ; [v1.1.1] connexions LDAP en try/finally)
    ├── config.py                 # lecture des variables d'env (+ 4 variables sécurité)
    ├── audit.py                  # [v1.1.0] écriture du journal d'audit
    │
    ├── auth/
    │   ├── __init__.py
    │   └── ldap_auth.py          # authenticate_user() / is_authorized()
    │
    ├── ad/
    │   ├── __init__.py
    │   └── ad_service.py         # logique métier AD (+ validation cert LDAPS ; [v1.1.1] validation d'entrée + try/finally)
    │
    ├── documents/
    │   ├── __init__.py
    │   ├── typst_gen.py          # génération des 3 PDF via Typst + Jinja2
    │   └── templates/
    │       ├── identifiants-charte.typ.j2
    │       ├── formulaire-rgpd.typ.j2
    │       └── reglement-interieur.typ.j2
    │
    ├── templates/                # templates HTML (Jinja2 / FastAPI)
    │   ├── base.html
    │   ├── auth_base.html
    │   ├── login.html            # [v1.1.0] + jeton CSRF
    │   ├── dashboard.html
    │   ├── create.html           # [v1.1.0] + jeton CSRF
    │   ├── search.html
    │   └── manage.html           # [v1.1.0] + jeton CSRF, JS externalisé
    │
    └── static/
        ├── style.css             # feuille de style unique, variables en tête
        ├── js/
        │   └── manage.js         # [v1.1.0] JS du bouton "Générer" (externalisé pour la CSP)
        └── img/
            └── logo.png      # logo du client
```

## Schéma des flux applicatifs

```
Navigateur utilisateur
      │
      │  HTTP (port 8000)  ── en-têtes de sécurité ajoutés sur chaque réponse [v1.1.0]
      ▼
FastAPI (app/main.py)  ── rate limiting sur /login [v1.1.0], CSRF sur chaque POST [v1.1.0]
      │
      ├── /login ──────────► app/auth/ldap_auth.py ──► bind LDAP (creds utilisateur) + vérif groupe (compte service)
      │
      ├── /create, /search, /manage/* ──► app/ad/ad_service.py ──► LDAPS (compte de service uniquement)
      │
      ├── /documents/* ────► route protégée par session [v1.1.0] ──► lecture fichier PDF sur disque
      │
      ├── génération/régénération PDF ──► app/documents/typst_gen.py ──► écrit dans data/
      │
      └── chaque action sensible ──► app/audit.py ──► data/audit.log [v1.1.0]
```

---

# 3. Manuel du produit

## 3.1. Public concerné

- **Utilisateurs habilités** : personnel RH ou responsables de service, membres du groupe AD `APP-UserCreator-Access`. Aucune compétence technique requise.
- **Administrateur infrastructure** : configure les profils, gère les délégations, supervise les mots de passe du compte de service, et consulte le journal d'audit.

## 3.2. Se connecter

Accéder à l'URL de l'application (fournie par l'administrateur), saisir son identifiant et son mot de passe habituels du domaine (les mêmes que pour ouvrir une session Windows). Si le compte n'est pas habilité, le message « Accès non autorisé » s'affiche — contacter l'administrateur pour être ajouté au groupe d'accès. **[v1.1.0]** Après plusieurs tentatives infructueuses rapprochées, la connexion est temporairement bloquée quelques instants (protection anti-force brute).

## 3.3. Créer un compte utilisateur

1. Menu **Créer**.
2. Renseigner le prénom, le nom, l'adresse email professionnelle, et choisir le **profil** dans la liste déroulante (ex : Commercial, Comptabilité, Production).
3. Cliquer sur **Créer le compte**.
4. L'écran affiche : le nom complet normalisé, l'identifiant de connexion généré automatiquement, l'adresse email, le mot de passe généré, et les groupes assignés.
5. Trois liens permettent d'ouvrir/télécharger les documents à remettre à la personne : *Identifiants + charte*, *Formulaire RGPD*, *Règlement intérieur*.

Le choix du **profil** détermine automatiquement l'unité d'organisation dans laquelle le compte est rangé, et l'ensemble des groupes d'accès attribués. Aucune action supplémentaire n'est nécessaire — c'est le rôle du profil de tout déterminer en une seule sélection.

## 3.4. Rechercher un utilisateur

Menu **Rechercher**. La liste complète des utilisateurs gérés par l'outil s'affiche par défaut (nom, identifiant, email, groupes, statut actif/désactivé). Utiliser le champ de filtre pour restreindre la liste par nom, identifiant ou email. Cliquer sur un identifiant pour ouvrir sa fiche de gestion.

## 3.5. Gérer un utilisateur existant

Depuis la fiche d'un utilisateur (accessible via la recherche) :

- **Réinitialiser le mot de passe** : saisir un nouveau mot de passe manuellement, ou cliquer sur *Générer* pour en obtenir un automatiquement (sans caractères ambigus), puis valider. Le document *Identifiants + charte* est automatiquement régénéré avec le nouveau mot de passe.
- **Réactiver le compte** : n'apparaît que si le compte est désactivé. Un clic suffit à le réactiver.
- **Régénérer RGPD + règlement intérieur** : recrée ces deux documents avec les informations actuelles de l'utilisateur, sans toucher au mot de passe.
- **Changer de profil** : sélectionner le nouveau profil et valider. ⚠️ Cette action retire *tous* les groupes actuels de la personne et déplace son compte vers l'unité d'organisation du nouveau profil.

## 3.6. Consulter le journal d'audit **[v1.1.0]**

Toutes les actions sensibles sont tracées dans le fichier `data/audit.log` sur le serveur, à raison d'une ligne par action (format JSON). Pour le consulter depuis le serveur applicatif :
```bash
cat data/audit.log          # tout le journal
tail -f data/audit.log      # suivi en temps réel
```
Chaque ligne indique l'horodatage, l'acteur (qui), l'action, la cible, le résultat (succès/échec) et un éventuel détail. Utile pour tracer qui a créé ou modifié quel compte, et diagnostiquer une erreur (le détail technique complet d'un échec y figure).

## 3.7. Ajouter ou modifier un profil (administrateur infrastructure uniquement)

Cette opération se fait entièrement dans Active Directory, sans toucher au code :

1. Créer (ou identifier) l'unité d'organisation cible pour ce profil.
2. Créer un groupe `PROFIL-<NomDuProfil>` dans l'OU des profils.
3. Renseigner le champ **Notes** (attribut `info`) de ce groupe avec le DN complet de l'OU cible.
4. Ajouter comme membres de ce groupe tous les groupes fonctionnels (`GRP-*`) à assigner automatiquement.

Le nouveau profil apparaît immédiatement dans les listes déroulantes de l'application, sans redémarrage ni modification de code.

---

# 4. Installation, déploiement & configuration

## 4.1. Prérequis système

**Contrôleur de domaine (Windows Server) :**
- Windows Server 2019/2022, rôle AD DS installé et forêt/domaine promu.
- Rôle AD CS (Enterprise Root CA) installé, pour disposer d'un certificat serveur valide et activer LDAPS (port 636). Si le domaine cible a déjà LDAPS fonctionnel, cette étape est inutile — vérifier avec `openssl s_client -connect <dc>:636 -showcerts`.
- **[v1.1.0]** Pour activer la validation du certificat LDAPS en production, disposer du certificat de la CA du client au format PEM (à référencer via `LDAP_CA_CERT_PATH`).
- Forwarders DNS configurés si le DC sert aussi de résolveur DNS pour la VM applicative.
- Structure d'OU / groupes / compte de service / délégations en place (procédure complète PowerShell + clics en sections 1.4 à 1.6).

**Serveur applicatif (Linux) :**
- Debian 12 (ou équivalent), 2 vCPU / 2-4 Go RAM / 20-30 Go disque minimum.
- Docker Engine + Docker Compose plugin (commandes d'installation Debian détaillées dans la fiche d'adaptation, §0).
- Connectivité réseau vers le contrôleur de domaine sur les ports 389 (LDAP) et 636 (LDAPS).
- Résolution DNS fonctionnelle (vers le DC et vers Internet pour les pulls d'images Docker).

**Poste client :**
- Navigateur web moderne, aucune installation requise.

## 4.2. Commandes d'installation

```bash
cd app-usercreator

cp .env.example .env
python3 -c "import secrets; print(secrets.token_hex(32))"   # → copier dans SESSION_SECRET du .env
nano .env    # renseigner les valeurs LDAP_*, SVC_*, ENTREPRISE_NOM, RGPD_CONTACT_DPO
             # [v1.1.0] et, pour la prod : LDAP_CA_CERT_PATH, COOKIE_SECURE=true

mkdir -p data

./check-config.sh    # [v1.1.2] vérifie le .env et la connectivité avant de lancer

docker compose up --build -d

docker compose ps
docker compose logs -f
```

## 4.3. Fichiers de configuration — contenu complet

### `.env.example` **[v1.1.0 : + 4 variables de sécurité]**

```bash
# ============================================================
# Configuration de connexion à l'Active Directory
# ============================================================
# 🔧 ADAPTATION CLIENT : remplacer par le(s) DC réel(s) du client.
LDAP_SERVER=192.168.10.250
# Nom NetBIOS du domaine.
LDAP_DOMAIN=LAB
# Base DN du domaine.
LDAP_BASE_DN=DC=lab,DC=local
# OU par défaut des nouveaux utilisateurs (repli si un profil n'a pas d'OU).
LDAP_USERS_OU=OU=Utilisateurs,OU=Delegation-UserCreator,DC=lab,DC=local
# OU contenant les groupes "PROFIL-*".
LDAP_PROFILS_OU=OU=Profils,OU=Delegation-UserCreator,DC=lab,DC=local
# Groupe dont les membres sont autorisés à utiliser l'application.
LDAP_ACCESS_GROUP=APP-UserCreator-Access

# [v1.1.0] Chemin vers le certificat PEM de la CA du client, pour valider le
# certificat LDAPS du DC. Vide = validation désactivée (lab uniquement).
LDAP_CA_CERT_PATH=

# ============================================================
# Compte de service (écriture dans l'AD)
# ============================================================
# 🔧 ADAPTATION CLIENT : compte de service dédié, jamais un compte à
# privilèges larges.
SVC_USER=svc-usercreator
# ⚠️ En prod, ne PAS laisser ce mot de passe en clair : utiliser un vault.
SVC_PASSWORD=change-moi

# ============================================================
# Documents générés
# ============================================================
ENTREPRISE_NOM=ACME
RGPD_CONTACT_DPO=dpo@example.com

# ============================================================
# Application
# ============================================================
# Clé de signature des cookies de session.
# python3 -c "import secrets; print(secrets.token_hex(32))"
SESSION_SECRET=une-cle-aleatoire-longue-a-generer

# [v1.1.0] Cookie de session marqué "Secure" (HTTPS uniquement). À passer à
# true dès qu'un reverse proxy TLS est en place devant l'application.
COOKIE_SECURE=false
# [v1.1.0] Limite de tentatives de connexion (syntaxe slowapi).
RATE_LIMIT_LOGIN=5/minute
# [v1.1.0] Fichier du journal d'audit applicatif.
AUDIT_LOG_PATH=data/audit.log
```

### `requirements.txt` **[v1.1.0 : + slowapi]**

```
fastapi==0.115.0
uvicorn[standard]==0.32.0
ldap3==2.9.1
python-dotenv==1.0.1
jinja2==3.1.4
python-multipart==0.0.12
itsdangerous==2.2.0
typst==0.15.0
slowapi==0.1.9
```

### `Dockerfile` **[v1.1.0 : conteneur non-root + healthcheck]**

```dockerfile
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
# Utilisateur non privilégié pour l'exécution de l'application.
RUN useradd --create-home --uid 1000 appuser
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/login')" || exit 1
ENTRYPOINT ["/entrypoint.sh"]
```

### `entrypoint.sh` **[v1.1.0 : nouveau]**

```sh
#!/bin/sh
set -e
# Le dossier data/ est un volume : on s'assure qu'il appartient à appuser,
# puis on bascule sur cet utilisateur non privilégié pour lancer l'app.
mkdir -p /app/data
chown -R appuser:appuser /app/data
exec su -s /bin/sh -c "uvicorn app.main:app --host 0.0.0.0 --port 8000" appuser
```

### `docker-compose.yml`

```yaml
services:
  app:
    build: .
    ports:
      - "8000:8000"
    env_file:
      - .env
    volumes:
      - ./data:/app/data
    restart: unless-stopped

# 🔧 ADAPTATION CLIENT :
# - En prod, ne PAS exposer directement le port 8000 : passer par un reverse
#   proxy (nginx/Traefik) avec TLS, puis mettre COOKIE_SECURE=true dans .env.
```

---

# 5. Script de reconstruction de l'arborescence

Deux options selon le besoin :

- **Le script d'installation complet `install-ad-usercreator.sh`** (livré séparément) écrit le contenu **réel et intégral** de tous les fichiers du projet (code applicatif compris) et génère le `.env` avec une clé de session unique. Il ne lance PAS le conteneur et ne renseigne PAS les valeurs de connexion à l'AD (à faire manuellement ensuite). C'est le script à utiliser pour un déploiement réel. Prérequis et déroulé détaillés dans la fiche d'adaptation.
- **Le script squelette ci-dessous** recrée uniquement l'arborescence et les fichiers de configuration, laissant les fichiers applicatifs en placeholder (leur contenu intégral figure dans la documentation étape 2). Utile pour visualiser la structure sans déployer.

```bash
#!/usr/bin/env bash
# reconstruct-tree.sh — recrée l'arborescence + fichiers de configuration.
# Pour une installation réelle avec le code complet, utiliser plutôt
# install-ad-usercreator.sh.
set -e
TARGET="${1:-app-usercreator}"
echo "Création de l'arborescence dans : $TARGET"

mkdir -p "$TARGET"/{data,app/{auth,ad,documents/templates,templates,static/img,static/js}}

for f in \
  app/__init__.py app/main.py app/config.py app/audit.py \
  app/auth/__init__.py app/auth/ldap_auth.py \
  app/ad/__init__.py app/ad/ad_service.py \
  app/documents/__init__.py app/documents/typst_gen.py \
  app/documents/templates/identifiants-charte.typ.j2 \
  app/documents/templates/formulaire-rgpd.typ.j2 \
  app/documents/templates/reglement-interieur.typ.j2 \
  app/templates/base.html app/templates/auth_base.html \
  app/templates/login.html app/templates/dashboard.html \
  app/templates/create.html app/templates/search.html app/templates/manage.html \
  app/static/style.css app/static/js/manage.js \
  entrypoint.sh \
  ; do
    dest="$TARGET/$f"
    mkdir -p "$(dirname "$dest")"
    echo "# TODO : contenu fourni à l'étape 2 de la documentation (fichier : $f)" > "$dest"
done

touch "$TARGET/data/.gitkeep"
echo "" > "$TARGET/app/static/img/.gitkeep"

cat > "$TARGET/requirements.txt" << 'EOF'
fastapi==0.115.0
uvicorn[standard]==0.32.0
ldap3==2.9.1
python-dotenv==1.0.1
jinja2==3.1.4
python-multipart==0.0.12
itsdangerous==2.2.0
typst==0.15.0
slowapi==0.1.9
EOF

cat > "$TARGET/.env.example" << 'EOF'
LDAP_SERVER=192.168.10.250
LDAP_DOMAIN=LAB
LDAP_BASE_DN=DC=lab,DC=local
LDAP_USERS_OU=OU=Utilisateurs,OU=Delegation-UserCreator,DC=lab,DC=local
LDAP_PROFILS_OU=OU=Profils,OU=Delegation-UserCreator,DC=lab,DC=local
LDAP_ACCESS_GROUP=APP-UserCreator-Access
LDAP_CA_CERT_PATH=
SVC_USER=svc-usercreator
SVC_PASSWORD=change-moi
ENTREPRISE_NOM=ACME
RGPD_CONTACT_DPO=dpo@example.com
SESSION_SECRET=une-cle-aleatoire-longue-a-generer
COOKIE_SECURE=false
RATE_LIMIT_LOGIN=5/minute
AUDIT_LOG_PATH=data/audit.log
EOF

# (Dockerfile, entrypoint.sh et docker-compose.yml : voir section 4.3)

echo "Arborescence créée dans : $TARGET"
```

---

# 6. Stratégie de tests de régression

## 6.1. Principe

Trois niveaux, complémentaires :
- **Tests automatisés unitaires** (pytest) sur les fonctions pures ne nécessitant pas de connexion AD réelle.
- **[v1.1.0] Tests de sécurité automatisés** (pytest + TestClient) qui vérifient les protections sans AD réel.
- **Checklist de recette manuelle** à exécuter sur le lab avant toute mise en production.

## 6.2. Suite de tests automatisés (pytest)

Structure proposée :

```
app-usercreator/
└── tests/
    ├── __init__.py
    ├── conftest.py
    ├── test_password_generation.py
    ├── test_name_normalization.py
    ├── test_samaccountname.py
    └── test_security.py          # [v1.1.0]
```

**`tests/conftest.py`** — faux `Connection` LDAP pour tester `generate_samaccountname` sans AD :

```python
import pytest


class FakeEntries(list):
    pass


class FakeConnection:
    def __init__(self, existing_samaccountnames=None):
        self.existing = set(existing_samaccountnames or [])
        self.entries = FakeEntries()

    def search(self, search_base, search_filter, search_scope=None, attributes=None):
        import re
        match = re.search(r"sAMAccountName=([^)]+)\)", search_filter)
        value = match.group(1) if match else None
        self.entries = FakeEntries([object()]) if value in self.existing else FakeEntries()


@pytest.fixture
def fake_conn_factory():
    return FakeConnection
```

**`tests/test_password_generation.py`** :

```python
from app.ad.ad_service import generate_password, AMBIGUOUS_CHARS


def test_password_length_default():
    assert len(generate_password()) == 16


def test_password_excludes_ambiguous_chars():
    for _ in range(200):
        pwd = generate_password()
        for c in AMBIGUOUS_CHARS:
            assert c not in pwd


def test_password_respects_complexity():
    for _ in range(200):
        pwd = generate_password()
        assert any(c.islower() for c in pwd)
        assert any(c.isupper() for c in pwd)
        assert any(c.isdigit() for c in pwd)
        assert any(c in "!@#$%^&*-_" for c in pwd)
```

**`tests/test_name_normalization.py`** :

```python
from app.ad.ad_service import normalize_prenom, normalize_nom


def test_normalize_prenom_compose_tiret():
    assert normalize_prenom("jean-pierre") == "Jean-Pierre"


def test_normalize_nom_uppercase():
    assert normalize_nom("martin") == "MARTIN"
```

**`tests/test_samaccountname.py`** :

```python
from app.ad.ad_service import generate_samaccountname


def test_sam_nom_simple(fake_conn_factory):
    conn = fake_conn_factory(existing_samaccountnames=[])
    assert generate_samaccountname("Jean", "Martin", conn) == "jma"


def test_sam_nom_simple_avec_doublon(fake_conn_factory):
    conn = fake_conn_factory(existing_samaccountnames=["jma"])
    assert generate_samaccountname("Jean", "Martin", conn) == "jmar"


def test_sam_nom_compose(fake_conn_factory):
    conn = fake_conn_factory(existing_samaccountnames=[])
    assert generate_samaccountname("Marie", "Ange-Prudhom", conn) == "map"
```

**`tests/test_security.py`** **[v1.1.0]** — vérifie les protections sans AD réel (nécessite un `.env` de test avec un `SESSION_SECRET` quelconque) :

```python
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app, follow_redirects=False)


def test_document_requiert_session():
    # Sans cookie de session, l'accès à un document redirige vers /login.
    r = client.get("/documents/2026-07-03/gdo/identifiants-charte.pdf")
    assert r.status_code in (302, 307)
    assert "/login" in r.headers.get("location", "")


def test_docs_desactive():
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404


def test_entetes_securite_presents():
    r = client.get("/login")
    for h in ["X-Content-Type-Options", "X-Frame-Options",
              "Content-Security-Policy", "Referrer-Policy"]:
        assert h in r.headers


def test_login_sans_csrf_rejete():
    # Un POST /login sans jeton CSRF valide ne doit pas ouvrir de session.
    r = client.post("/login", data={"username": "x", "password": "y", "csrf_token": "faux"})
    assert r.status_code == 403


def test_validation_entree_creation():
    # [v1.1.1] La validation d'entrée refuse un prénom vide sans contacter l'AD.
    from app.ad.ad_service import validate_user_input, ValidationError
    import pytest
    with pytest.raises(ValidationError):
        validate_user_input("   ", "Martin", "j@example.com")
    with pytest.raises(ValidationError):
        validate_user_input("Jean", "Martin", "pas-un-email")
    # Une entrée valide ne lève pas.
    validate_user_input("Jean", "Martin", "j.martin@example.com")
```

**Exécution :**
```bash
docker compose exec app pip install pytest --break-system-packages
docker compose exec app pytest tests/ -v
```

## 6.3. Checklist de recette manuelle

**Authentification**
- [ ] Connexion valide et autorisée → tableau de bord
- [ ] Mauvais mot de passe → « Identifiants invalides »
- [ ] Compte valide non autorisé → « Accès non autorisé »
- [ ] Accès direct à une page protégée sans session → redirection vers `/login`

**Création / recherche / gestion** (identique aux versions précédentes)
- [ ] Création nom simple / composé / homonyme → SamAccountName et DN corrects
- [ ] 3 PDF générés et téléchargeables
- [ ] Filtres de recherche corrects
- [ ] Reset (conforme / non conforme), réactivation, changement de profil, régénération

**[v1.1.0] Sécurité** (les 5 tests validés lors de la passe de sécurisation)
- [ ] Accès à un PDF sans session (navigation privée ou `curl` sans cookie) → redirection vers `/login`, jamais le fichier
- [ ] `data/audit.log` contient une ligne JSON par action effectuée
- [ ] 6 tentatives de connexion en moins d'une minute → la 6e renvoie HTTP 429
- [ ] `curl -i http://<serveur>:8000/docs` et `/openapi.json` → HTTP 404
- [ ] Une erreur provoquée affiche un message sobre à l'écran, mais le détail complet figure dans `docker compose logs` et dans `data/audit.log` (`"outcome": "failure"`)
- [ ] **[v1.1.1]** Tenter de créer un utilisateur avec un prénom vide (envoi forcé) → message clair « Le prénom est vide ou invalide. », pas d'erreur système ; l'audit note un `outcome: failure` avec `details: validation: ...`

**Non-régression infrastructure**
- [ ] `docker compose up --build -d` sans erreur, conteneur en statut `Up` (non `Restarting`)
- [ ] Connexion LDAPS toujours fonctionnelle

---

# 7. Release notes

**Date** : Juillet 2026
**Statut** : Version stable, sécurisée et robuste, validée en environnement de lab, prête pour un dépôt Git privé et un déploiement pilote.

## v1.1.1 — Passe de robustesse (dernière en date)

Suite à une seconde revue de sécurité axée sur le fait que l'application est un point d'entrée vers l'AD, deux corrections de robustesse (pas de nouvelle faille d'exposition détectée, mais des risques de stabilité/disponibilité) :

- **Fermeture garantie des connexions LDAP.** Toutes les connexions au contrôleur de domaine sont désormais fermées dans un `try/finally` (gestionnaire de contexte `service_connection()` côté routes, `try/finally` interne dans `create_user`). Corrige une fuite de connexion potentielle en cas d'exception, qui pouvait à terme épuiser les connexions du DC.
- **Validation des entrées côté serveur.** `validate_user_input()` vérifie prénom/nom/email avant tout contact avec l'AD ; une saisie vide ou fautive est refusée avec un message clair, sans consommer de connexion ni provoquer d'erreur système (auparavant, un champ vide forcé faisait planter la génération d'identifiant).
- **Rate limiting du générateur de mot de passe.** `/api/generate-password` est désormais soumis à la même limite que `/login`.

## v1.1.0 — Passe de sécurisation

Durcissement complet du point d'entrée vers l'AD (aucune nouvelle fonctionnalité métier) :

- **Critique** : documents PDF servis par une route protégée par session (fin du montage statique public) ; validation configurable du certificat LDAPS (`LDAP_CA_CERT_PATH`) ; `/docs`, `/redoc`, `/openapi.json` désactivés.
- **Important** : protection CSRF sur tous les formulaires modifiant l'AD ; rate limiting sur `/login` ; cookies de session durcis ; messages d'erreur génériques ; conteneur Docker non-root.
- **Recommandé** : en-têtes de sécurité HTTP ; journal d'audit (`data/audit.log`) ; healthcheck Docker.

## Fonctionnalités (inchangées depuis la v1.0.0)

Authentification déléguée, création d'utilisateur AD avec profil, modèle de profil piloté par l'annuaire, recherche/listing, gestion (reset, réactivation, changement de profil), génération documentaire Typst, interface habillée aux couleurs du client.

## Limitations connues restantes (à traiter avant une mise en production généralisée)

- Le mot de passe du compte de service est stocké en clair dans `.env` — à migrer vers un vault de secrets.
- L'application est servie en HTTP : prévoir un reverse proxy TLS et passer `COOKIE_SECURE=true` avant toute exposition élargie.
- La validation du certificat LDAPS est désactivée tant que `LDAP_CA_CERT_PATH` n'est pas renseigné (acceptable en lab, à activer en prod).
- Session en cookie signé sans état côté serveur : à la déconnexion, un cookie intercepté resterait valide jusqu'à expiration (8 h). Un magasin de sessions côté serveur serait nécessaire pour une invalidation immédiate — jugé disproportionné à ce stade.
- Pas de pagination sur la recherche/listing — non testé au-delà de quelques dizaines d'utilisateurs.
- Le générateur de mot de passe n'est pas explicitement synchronisé avec la politique du domaine cible — à vérifier au déploiement.

---

# 8. Prompt de reprise de contexte

Bloc de contexte dense, à coller en début d'une nouvelle conversation pour reprendre le développement sans perte d'information.

```
CONTEXTE PROJET — Outil de création/gestion déléguée d'utilisateurs Active
Directory (outil générique de délégation, déployable chez tout client
disposant d'un annuaire Active Directory).
VERSION ACTUELLE : 1.1.3 (code applicatif en 1.1.1 ; 1.1.2 = aides à la
config .env commenté + check-config.sh ; 1.1.3 = procédure de préparation
AD sections 1.4-1.6 + cas d'usage documenté).

BUT : appli web interne permettant à des utilisateurs non-informaticiens,
authentifiés avec leur propre compte AD et membres d'un groupe d'accès
dédié, de créer des comptes AD (identifiant/mot de passe/groupes/OU
générés automatiquement selon un "profil" choisi), de rechercher/lister
les comptes existants, et de les gérer (reset mdp, réactivation,
changement de profil), avec génération automatique de 3 documents PDF
(identifiants+charte, RGPD, règlement intérieur) via Typst.

STACK : FastAPI (Python 3.12) + Jinja2 (HTML et templates Typst) + ldap3
+ package Python `typst` (compilation PDF en mémoire) + slowapi (rate
limiting) + Docker/Docker Compose. AD sous Windows Server 2022 (AD DS +
AD CS pour LDAPS). Frontend HTML/CSS simple (pas de framework JS), une
seule feuille de style app/static/style.css avec variables CSS en tête.

RÈGLES D'ARCHITECTURE NON NÉGOCIABLES :
1. Authentification (bind LDAP creds utilisateur) ≠ Autorisation (vérif
   groupe via compte de service) ≠ Action (toute écriture AD via le compte
   de service svc-usercreator, jamais via les creds utilisateur).
2. Compte de service à privilèges strictement délégués, délégation posée
   avec portée "Cet objet et tous les objets descendants" (piège vécu :
   "Descendants uniquement" bloque Move-ADObject sur les objets à la
   racine de l'OU).
3. LDAPS obligatoire (port 636) pour écrire un mot de passe. Validation du
   certificat configurable via LDAP_CA_CERT_PATH (vide = désactivée/lab,
   chemin PEM = activée/prod).
4. Un "profil" = une OU cible (DN dans l'attribut 'info' du groupe
   PROFIL-<nom>) + des groupes GRP-* (membres du groupe PROFIL-<nom>).
   Tout piloté depuis l'AD, aucune config en dur.
5. Changement de profil = remplacement TOTAL des groupes + déplacement
   d'OU (modify_dn).
6. DN basé sur le nom affiché (lisible dans ADUC), suffixe "(2)" si
   homonyme, jamais sur le SamAccountName. SamAccountName = initiale
   prénom + 2 lettres nom (extensible si doublon ; initiales de chaque
   partie pour un nom composé).
7. escape_filter_chars() sur TOUTE valeur injectée dans un filtre LDAP.
8. Mots de passe générés sans caractères ambigus (0, i, l exclus) ; champ
   de saisie manuelle toujours disponible.
9. Documents PDF = templates Jinja2 (.typ.j2) compilés en mémoire via le
   package `typst`. Stockage data/<date>/<sam>/*.pdf, dossier retrouvé par
   glob (data/*/<sam>). URLs avec ?v=<mtime> anti-cache.
10. Toute la charte graphique dans un seul CSS avec variables en tête.
11. Marqueurs "🔧 ADAPTATION CLIENT" partout où une convention est propre
    au déploiement.
12. Le public cible pour l'adaptation peut ne PAS être développeur :
    privilégier des blocs de code à copier-coller intégralement
    (cat > fichier << 'EOF' ... EOF) plutôt que des instructions
    "modifie la ligne X".

RÈGLES DE SÉCURITÉ (v1.1.0) — à conserver dans toute évolution :
S1. Documents servis par une route FastAPI protégée par session (jamais en
    StaticFiles public), avec liste blanche de noms de fichiers et
    protection anti-traversée de répertoire.
S2. Jeton CSRF (lié à la session, comparé à temps constant, renouvelé après
    login) sur TOUS les formulaires POST : login, create, reset-password,
    reactivate, change-profile, regenerate-documents.
S3. Rate limiting sur /login via slowapi (RATE_LIMIT_LOGIN, défaut
    5/minute, fenêtre fixe alignée horloge).
S4. En-têtes de sécurité HTTP sur toutes les réponses (X-Content-Type-
    Options, X-Frame-Options DENY, Referrer-Policy, CSP restrictive, HSTS
    si COOKIE_SECURE).
S5. /docs, /redoc, /openapi.json désactivés (FastAPI(docs_url=None,
    redoc_url=None, openapi_url=None)).
S6. Messages d'erreur génériques à l'écran via _safe_error() ; détail
    complet journalisé (logs uvicorn + data/audit.log).
S7. Journal d'audit app/audit.py (JSON Lines dans data/audit.log) sur
    chaque action sensible.
S8. Cookies SessionMiddleware : same_site=lax, https_only=COOKIE_SECURE,
    max_age 8h.
S9. Conteneur non-root (entrypoint.sh bascule sur appuser uid 1000).
S10. [v1.1.1] Toutes les connexions LDAP du compte de service fermées en
    try/finally : gestionnaire de contexte service_connection() dans main.py
    (toutes les routes), et try/finally interne dans create_user(). Ne jamais
    revenir au motif "conn = get_service_connection() ... conn.unbind()" nu.
S11. [v1.1.1] Validation d'entrée côté serveur via validate_user_input()
    (prénom/nom/email) AVANT toute connexion à l'AD ; lève ValidationError
    (message sûr à afficher). _safe_error() traite ValidationError comme un
    refus de validation (message explicite) et non comme une erreur système.
    /api/generate-password est rate-limité comme /login.
Le JS du bouton "Générer" est externalisé dans app/static/js/manage.js
(pas de inline script, pour respecter la CSP).

FICHIERS : app/main.py (routes + sécurité), app/config.py, app/audit.py,
app/auth/ldap_auth.py, app/ad/ad_service.py, app/documents/typst_gen.py +
3 templates .typ.j2, app/templates/*.html, app/static/style.css,
app/static/js/manage.js, Dockerfile, entrypoint.sh, docker-compose.yml,
requirements.txt (+ slowapi), .env (+ LDAP_CA_CERT_PATH, COOKIE_SECURE,
RATE_LIMIT_LOGIN, AUDIT_LOG_PATH).

ÉTAT ACTUEL : fonctionnel de bout en bout sur un lab Proxmox (DC Windows
Server 2022 "lab.local" + VM Debian 12 en Docker). Toutes les
fonctionnalités, les 5 tests de sécurité (accès document sans session,
audit, rate limiting, /docs désactivé, messages génériques) et les
correctifs v1.1.1 (fermeture de connexion garantie testée sous exception,
validation d'entrée testée) validés.
Interface aux couleurs du thème par défaut (bleu-teal par défaut (#164A5A / #2F8F82), logo intégré).

LIMITATIONS RESTANTES AVANT PROD RÉELLE : secret du compte de service en
clair dans .env (à vault-iser) ; HTTP simple, prévoir reverse proxy TLS +
COOKIE_SECURE=true ; validation cert LDAPS à activer (LDAP_CA_CERT_PATH) ;
pas de pagination sur la recherche ; générateur de mdp à vérifier contre la
politique du domaine cible.

PROCHAINES ÉTAPES POSSIBLES : reverse proxy TLS, vault pour le secret,
activation validation cert LDAPS, pagination, adaptation
SamAccountName/OU/groupes et textes juridiques pour un autre client.
```

---

**Fin de l'étape 1 (v1.1.1).** Prêt pour l'étape 2 : code source intégral commenté de chaque fichier applicatif dans sa version sécurisée.
