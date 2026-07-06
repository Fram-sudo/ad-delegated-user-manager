# Cas d'usage documenté — De l'AD existant au premier compte créé

**Version de l'outil : 1.1.3**

Ce document déroule un exemple **complet et concret** d'une mise en service de l'outil de gestion déléguée des accès Active Directory, depuis un annuaire déjà en place jusqu'à la création d'un compte par un utilisateur métier. Il illustre, sur un scénario fictif, les procédures décrites en détail dans la documentation technique (étapes 1 et 2) et la fiche d'adaptation.

> **Note de lecture** : les sorties d'écran de l'application et de l'AD (identifiants générés, PDF, journal d'audit) sont des **exemples réalistes reconstitués** à partir de la logique réelle du code, pas des captures d'un système en production. Les valeurs (noms, identifiants, chemins) sont toutefois exactes : elles suivent précisément les règles implémentées (génération d'identifiant, placement en OU, attribution de groupes).

---

## Le scénario

Une petite société de services numériques, **Northwind Conseil**, dispose déjà d'un Active Directory fonctionnel. Elle souhaite déléguer la création des comptes de ses nouveaux salariés à son assistante RH, **Sophie Martin**, sans lui donner d'accès aux outils d'administration Windows.

Valeurs concrètes utilisées tout au long de l'exemple :

| Élément | Valeur dans le scénario |
|---|---|
| Domaine AD | `northwind.local` (NetBIOS `NORTHWIND`) |
| Contrôleur de domaine | `10.0.5.10`, LDAPS déjà actif (port 636) |
| Serveur applicatif | VM Debian 12, IP `10.0.5.40` |
| Utilisatrice de l'outil (RH) | Sophie Martin — compte AD `sma` |
| Profil métier illustré | `Commercial` |
| Nouveau salarié à créer | Julien Dubois, email `j.dubois@northwind.fr` |

**État de départ (déjà en place, hors périmètre de ce document) :** le domaine `northwind.local`, le contrôleur de domaine, la résolution DNS, et LDAPS fonctionnel (vérifié avec `openssl s_client -connect 10.0.5.10:636 -showcerts`). On part donc du principe que l'AD « existe et marche ».

**Ce qu'on va construire :** la structure de délégation dans l'AD, le compte de service, l'installation de l'outil sur la VM, sa configuration, puis la création du premier compte par Sophie.

---

## Acte 1 — Préparer la structure dans l'Active Directory

Sur le contrôleur de domaine, dans une console PowerShell administrateur (procédure détaillée en sections 1.4 à 1.6 de la documentation étape 1 — ici on l'applique avec les valeurs de Northwind).

```powershell
Import-Module ActiveDirectory
$base = "DC=northwind,DC=local"
$root = "OU=Delegation-UserCreator,$base"

# 1.4.a — Les OU
New-ADOrganizationalUnit -Name "Delegation-UserCreator" -Path $base
New-ADOrganizationalUnit -Name "Utilisateurs" -Path $root
New-ADOrganizationalUnit -Name "Groupes"      -Path $root
New-ADOrganizationalUnit -Name "Profils"      -Path $root
$ouUsers = "OU=Utilisateurs,$root"
New-ADOrganizationalUnit -Name "Commercial"   -Path $ouUsers

# 1.4.b — Les groupes
$ouGroups = "OU=Groupes,$root"
New-ADGroup -Name "APP-UserCreator-Access" -GroupScope Global -GroupCategory Security -Path $ouGroups
New-ADGroup -Name "GRP-Commercial"         -GroupScope Global -GroupCategory Security -Path $ouGroups

# 1.4.c — Le profil : info = OU cible, member = GRP-Commercial
$ouProfils = "OU=Profils,$root"
New-ADGroup -Name "PROFIL-Commercial" -GroupScope Global -GroupCategory Security -Path $ouProfils `
    -OtherAttributes @{ info = "OU=Commercial,$ouUsers" }
Add-ADGroupMember -Identity "PROFIL-Commercial" -Members "GRP-Commercial"

# 1.4.d — Autoriser Sophie à utiliser l'outil
Add-ADGroupMember -Identity "APP-UserCreator-Access" -Members "sma"
```

À ce stade, l'arborescence ressemble à :

```
DC=northwind,DC=local
└── OU=Delegation-UserCreator
    ├── OU=Utilisateurs
    │   └── OU=Commercial              (vide pour l'instant)
    ├── OU=Groupes
    │   ├── APP-UserCreator-Access     (membre : sma)
    │   └── GRP-Commercial
    └── OU=Profils
        └── PROFIL-Commercial          (info = OU=Commercial,... ; member = GRP-Commercial)
```

## Acte 2 — Créer et déléguer le compte de service

Toujours sur le DC (sections 1.5 et 1.6) :

```powershell
# 1.5 — Le compte de service
$pwd = Read-Host -AsSecureString "Mot de passe du compte de service"
New-ADUser -Name "svc-usercreator" -SamAccountName "svc-usercreator" `
    -UserPrincipalName "svc-usercreator@northwind.local" `
    -Path "CN=Users,$base" -AccountPassword $pwd -Enabled $true -PasswordNeverExpires $true

# 1.6 — La délégation (portée : cet objet + tous les descendants pour le déplacement d'OU)
$svc = "NORTHWIND\svc-usercreator"
dsacls "$root" /I:T /G "${svc}:CCDC;user"
dsacls "$root" /I:S /G "${svc}:CA;Reset Password;user"
dsacls "$root" /I:S /G "${svc}:WP;;user"
dsacls "$root" /I:S /G "${svc}:RPWP;member;group"
```

Le compte `svc-usercreator` peut désormais créer des utilisateurs, réinitialiser leurs mots de passe, modifier leurs attributs, gérer leur appartenance aux groupes et les déplacer entre OU — **uniquement** sous `OU=Delegation-UserCreator`, rien d'autre.

## Acte 3 — Installer l'outil sur la VM Debian

Sur la VM `10.0.5.40` (Docker déjà installé — voir fiche d'adaptation §0). On copie le script, on le rend exécutable, on le lance :

```bash
chmod +x install-ad-usercreator.sh
./install-ad-usercreator.sh
```

Sortie (extrait) :

```
==============================================
 Installation de l'outil de gestion des accès AD (v1.1.3)
 Dossier cible : app-usercreator
==============================================

--> Vérification des prérequis...
    Docker et Docker Compose sont présents.
--> Création de l'arborescence dans : app-usercreator
    Arborescence créée.
--> Écriture de tous les fichiers du projet...
    Tous les fichiers ont été écrits.
--> Génération du fichier .env (commenté)...
    Fichier .env créé (commenté) avec une clé de session unique générée.
--> Tentative de téléchargement du logo...
    Logo téléchargé avec succès.

==============================================
 Fichiers installés (v1.1.3).
==============================================
```

## Acte 4 — Configurer et vérifier

On édite le `.env` généré (il est commenté). Les valeurs du lab sont remplacées par celles de Northwind :

```bash
nano app-usercreator/.env
```

Extrait du `.env` **après** édition (les lignes de commentaires sont conservées, omises ici pour la lisibilité) :

```bash
LDAP_SERVER=10.0.5.10
LDAP_DOMAIN=NORTHWIND
LDAP_BASE_DN=DC=northwind,DC=local
LDAP_USERS_OU=OU=Utilisateurs,OU=Delegation-UserCreator,DC=northwind,DC=local
LDAP_PROFILS_OU=OU=Profils,OU=Delegation-UserCreator,DC=northwind,DC=local
LDAP_ACCESS_GROUP=APP-UserCreator-Access
LDAP_CA_CERT_PATH=
SVC_USER=svc-usercreator
SVC_PASSWORD=<le mot de passe défini à l'acte 2>
ENTREPRISE_NOM=Northwind Conseil
RGPD_CONTACT_DPO=dpo@northwind.fr
SESSION_SECRET=<généré automatiquement par le script, non modifié>
COOKIE_SECURE=false
RATE_LIMIT_LOGIN=5/minute
AUDIT_LOG_PATH=data/audit.log
```

On vérifie avec le script fourni **avant** de lancer quoi que ce soit :

```bash
cd app-usercreator
./check-config.sh
```

Sortie attendue (configuration correcte, DC joignable) :

```
==============================================
 Vérification de la configuration
==============================================

1. Fichier .env
  [OK]   Fichier .env présent.

2. Variables obligatoires
  [OK]   LDAP_SERVER renseignée.
  [OK]   ... (toutes les variables obligatoires)

3. Valeurs par défaut du lab (à changer en production)
  [OK]   SVC_PASSWORD a été modifié.
  [OK]   SESSION_SECRET a une valeur.
  [OK]   LDAP_SERVER personnalisé.

4. Clé de session
  [OK]   SESSION_SECRET fait 64 caractères (suffisant).

5. Cohérence production (avertissements)
  [? ]   COOKIE_SECURE=false : acceptable en HTTP/lab, à passer à true derrière un reverse proxy HTTPS.
  [? ]   LDAP_CA_CERT_PATH vide : validation du certificat LDAPS désactivée (OK en lab, à activer en prod).

6. Logo
  [OK]   Logo présent (app/static/img/logo.png).

7. Connectivité vers le contrôleur de domaine (LDAPS, port 636)
  [OK]   Le port 636 (LDAPS) répond sur 10.0.5.10.

==============================================
 Configuration OK (2 avertissement(s)).
 Vous pouvez lancer : docker compose up --build -d
==============================================
```

Les deux avertissements sont normaux pour un premier déploiement interne : ils rappellent le durcissement à faire avant une exposition élargie (reverse proxy HTTPS + validation du certificat LDAPS).

## Acte 5 — Lancer l'application

```bash
docker compose up --build -d
docker compose logs -f
```

Après quelques secondes, le conteneur est en statut `Up` et les logs montrent le démarrage d'uvicorn. L'application est accessible sur `http://10.0.5.40:8000/login`.

## Acte 6 — Sophie crée son premier compte

### Connexion

Sophie ouvre `http://10.0.5.40:8000/login` et saisit ses identifiants Windows habituels (`sma` + son mot de passe). L'application :
1. valide son identité (bind LDAP avec ses propres identifiants) ;
2. vérifie qu'elle est bien membre de `APP-UserCreator-Access` ;
3. ouvre sa session et l'amène au tableau de bord.

Dans `data/audit.log`, une ligne apparaît :

```json
{"timestamp": "2026-07-06T09:12:03+00:00", "actor": "sma", "action": "login", "target": "", "outcome": "success", "details": ""}
```

### Création du compte de Julien Dubois

Sophie clique sur **Créer**, remplit le formulaire :
- Prénom : `Julien`
- Nom : `Dubois`
- Email : `j.dubois@northwind.fr`
- Profil : `Commercial` (choisi dans la liste, qui provient des groupes `PROFIL-*` de l'AD)

Elle valide. En coulisses, l'application (via le compte de service) :
1. génère l'identifiant unique **`jdu`** (initiale du prénom + 2 lettres du nom ; étendu automatiquement s'il existait déjà un `jdu`) ;
2. génère un mot de passe robuste sans caractères ambigus ;
3. lit l'OU cible du profil Commercial dans l'attribut `info` de `PROFIL-Commercial` → `OU=Commercial,OU=Utilisateurs,...` ;
4. crée le compte `Julien DUBOIS` dans cette OU ;
5. définit le mot de passe (via LDAPS) et active le compte ;
6. l'ajoute aux groupes du profil (ici `GRP-Commercial`) ;
7. génère les 3 documents PDF.

L'écran de résultat affiche :

| Champ | Valeur |
|---|---|
| Nom complet | Julien DUBOIS |
| Identifiant | `jdu` |
| UPN / email | `j.dubois@northwind.fr` |
| Mot de passe | `Kx7-Bpq9Rw2Qmn4t` *(exemple ; généré aléatoirement)* |
| Groupes | GRP-Commercial |

…avec trois liens : **Identifiants + charte**, **Formulaire RGPD**, **Règlement intérieur**.

Côté AD, on peut vérifier dans ADUC (ou en PowerShell) que le compte est bien là, au bon endroit, avec le bon groupe :

```powershell
Get-ADUser jdu -Properties displayName,memberOf,distinguishedName |
    Select-Object displayName,distinguishedName,memberOf
# displayName       : Julien DUBOIS
# distinguishedName : CN=Julien DUBOIS,OU=Commercial,OU=Utilisateurs,OU=Delegation-UserCreator,DC=northwind,DC=local
# memberOf          : {CN=GRP-Commercial,OU=Groupes,OU=Delegation-UserCreator,DC=northwind,DC=local}
```

Le journal d'audit trace l'opération :

```json
{"timestamp": "2026-07-06T09:14:27+00:00", "actor": "sma", "action": "create_user", "target": "jdu", "outcome": "success", "details": ""}
```

### Un exemple de gestion : réinitialiser un mot de passe

Deux semaines plus tard, Julien a oublié son mot de passe. Sophie va dans **Rechercher**, tape `dubois`, clique sur `jdu`, puis dans sa fiche clique sur **Générer** (nouveau mot de passe proposé) et **Valider**. L'application réinitialise le mot de passe et régénère automatiquement le document *Identifiants + charte* avec le nouveau. L'audit note :

```json
{"timestamp": "2026-07-20T14:03:11+00:00", "actor": "sma", "action": "reset_password", "target": "jdu", "outcome": "success", "details": ""}
```

Sophie n'a jamais eu besoin d'ouvrir ADUC, de PowerShell, ni d'aucun droit d'administration sur l'annuaire.

---

## Récapitulatif du flux

```
AD existant (DC + LDAPS)
   │
   ├─ Acte 1 : structure de délégation (OU, groupes, profils)       ── administrateur, une fois
   ├─ Acte 2 : compte de service + délégation des droits            ── administrateur, une fois
   │
   ├─ Acte 3 : installation de l'outil sur la VM                    ── administrateur, une fois
   ├─ Acte 4 : configuration (.env) + vérification (check-config)   ── administrateur, une fois
   ├─ Acte 5 : lancement (docker compose up)                        ── administrateur, une fois
   │
   └─ Acte 6 : création/gestion de comptes au quotidien            ── RH (Sophie), sans droits AD
```

Les actes 1 à 5 sont réalisés une seule fois, à la mise en service, par l'administrateur infrastructure. L'acte 6 est l'usage quotidien, par un utilisateur métier sans compétence ni droit d'administration Active Directory — ce qui est précisément l'objectif de l'outil.
