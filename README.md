# NPM Manager

Application web de gestion centralisée de plusieurs instances **Nginx Proxy Manager**.

Un seul écran pour voir tous les proxy hosts, tous les certificats et leurs
expirations, sur toutes les instances, et les modifier sans se connecter à
chacune.

## Sommaire

- [Ce qu'elle fait](#ce-quelle-fait)
- [Modèle de sécurité](#modèle-de-sécurité)
- [Prérequis](#prérequis)
- [Installation](#installation)
- [Première connexion](#première-connexion)
- [Exposer sur le réseau local](#exposer-sur-le-réseau-local)
- [Via un VPN (WireGuard)](#via-un-vpn-wireguard)
- [Changer ou réinitialiser le mot de passe](#changer-ou-réinitialiser-le-mot-de-passe)
- [Configuration](#configuration)
- [Ajouter une instance](#ajouter-une-instance)
- [Gérer le HTTPS et les certificats](#gérer-le-https-et-les-certificats)
- [Sauvegarde et restauration](#sauvegarde-et-restauration)
- [Exploitation](#exploitation)
- [Dépannage](#dépannage)
- [Tests](#tests)
- [Structure du projet](#structure-du-projet)

## Ce qu'elle fait

- **Tableau de bord** : instances en ligne / hors ligne, nombre de hosts et de
  certificats, alertes sur les certificats qui expirent (≤ 21 jours)
- **Vue unifiée des proxy hosts**, toutes instances confondues : domaines,
  destination, état SSL, actif/inactif
- **Création, activation/désactivation et suppression** de proxy hosts
- **HTTPS et certificats** : demande de certificats Let's Encrypt, assignation et
  HTTPS forcé / HTTP/2 / HSTS par host, suivi des expirations, suppression
- **Journal d'audit** : chaque modification et chaque tentative de connexion
- Interrogation **en parallèle** : une instance injoignable n'empêche pas les
  autres de s'afficher

Elle ne remplace pas NPM : la configuration fine (certificats Let's Encrypt,
access lists, configuration avancée) reste dans l'interface NPM d'origine.

## Modèle de sécurité

⚠️ **Cette application détient les identifiants administrateur de tous les
reverse proxies déclarés.** Quiconque y accède peut rediriger n'importe lequel
de vos domaines. Elle se traite comme un bastion, pas comme un outil anodin.

Ce qui est en place :

| Défense | Détail |
|---|---|
| Mot de passe | Hash **scrypt**, jamais en clair ; relu à chaque connexion, modifiable depuis l'interface |
| Identifiants NPM | Chiffrés au repos (**Fernet**), clé stockée **hors de la base** |
| Anti-bruteforce | 5 tentatives par IP, puis blocage 5 minutes |
| CSRF | Jeton exigé sur toute requête modifiante |
| Sessions | Cookie `HttpOnly`, `SameSite=Lax`, `Secure` derrière HTTPS, expiration 12 h |
| En-têtes | CSP stricte (aucune ressource externe), `X-Frame-Options: DENY`, `nosniff` |
| Conteneur | Non-root (uid 1000), `no-new-privileges`, `cap_drop: ALL` |
| Exposition | Bindings sur IP explicites, **jamais `0.0.0.0`** |
| Redirection | Le paramètre `next` n'accepte que des chemins internes |
| Audit | Toute modification et toute connexion sont journalisées |

### Ce qui n'est délibérément pas résolu

- **Le mot de passe NPM doit être déchiffrable par l'application.** Les jetons de
  l'API NPM expirent ; sans le mot de passe, l'outil cesserait de fonctionner au
  bout de 24 h. Le chiffrement protège contre le vol du fichier SQLite seul, pas
  contre une compromission de l'application. → Créez dans NPM un **utilisateur
  dédié** à cet outil plutôt que de réutiliser votre compte principal.
- **La limitation des tentatives est par worker gunicorn** (compteur en mémoire).
  Avec 2 workers, le plafond réel est de 10 tentatives par tranche de 5 minutes.
  Suffisant contre un bruteforce, insuffisant comme rempart unique : n'exposez
  pas cette application sur Internet sans authentification supplémentaire.
- **Pas de HTTPS intégré.** À placer derrière un reverse proxy TLS (le vôtre), et
  à passer alors `SESSION_COOKIE_SECURE=true`.

## Prérequis

- **Docker** et **Docker Compose v2** (commande `docker compose`, pas
  `docker-compose`). Vérifiez : `docker compose version`.
- Pour le **mode VPN** uniquement : Compose **≥ 2.24** (directive `!reset`) et le
  module noyau `wireguard` disponible sur l'hôte (chargé automatiquement par la
  plupart des distributions récentes).
- **Aucune dépendance Python sur l'hôte n'est nécessaire pour faire tourner
  l'application** : tout est dans l'image. Un `python3` + `werkzeug` ne sert qu'à
  générer le hash du mot de passe hors conteneur (voir ci-dessous).

## Installation

```bash
cd /docker_data/npm-manager

# 1. Mot de passe administrateur.
#    genhash a besoin de werkzeug ; un venv jetable évite de polluer l'hôte.
#    Interactif : mot de passe demandé deux fois, jamais affiché (12 car. min).
python3 -m venv .venv && .venv/bin/pip install -q werkzeug
.venv/bin/python bin/genhash.py > secrets/admin_pass_hash
chmod 600 secrets/admin_pass_hash

# 2. Clé de signature des sessions (module `secrets` = stdlib, toujours présent).
python3 -c "import secrets; print(secrets.token_urlsafe(48))" > secrets/flask_secret_key
chmod 600 secrets/flask_secret_key

# 3. Démarrage (construit l'image au passage).
docker compose up -d --build
```

La **clé de chiffrement** (`secrets/encryption.key`) est générée automatiquement
au premier démarrage, en mode `0600`.

> ⚠️ **Sauvegardez `secrets/`.** Sans `encryption.key`, les identifiants NPM
> stockés sont définitivement illisibles et toutes les instances devront être
> ressaisies. Voir [Sauvegarde et restauration](#sauvegarde-et-restauration).

Un fichier `.env` est **facultatif** : toutes les variables ont une valeur par
défaut. Il sert à ajuster la [configuration](#configuration) et, en mode VPN, à
rendre les overlays permanents.

## Première connexion

Accès par défaut : <http://127.0.0.1:5002>. Identifiant `ADMIN_USER` (défaut
`admin`), mot de passe choisi à l'étape 1. Aucune instance n'est déclarée au
départ : commencez par en [ajouter une](#ajouter-une-instance).

## Exposer sur le réseau local

Par défaut l'application n'écoute que sur la boucle locale. Pour y accéder depuis
un autre poste, créez un `docker-compose.override.yml` : Compose le charge
automatiquement, et les ports s'additionnent :

```yaml
services:
  npm-manager:
    ports:
      - "192.0.2.10:5002:5000"   # votre IP LAN
```

Ce fichier est ignoré par git : il ne contient que les spécificités de votre hôte.

## Via un VPN (WireGuard)

Certaines instances ne sont joignables qu'au bout d'un tunnel WireGuard ? Un
**sidecar** dédié porte le tunnel, et npm-manager emprunte sa stack réseau : tout
vit dans Docker, **rien n'est modifié sur l'hôte** (ni `wg0`, ni route, ni
systemd), et npm-manager **reste non-privilégié** (`cap_drop: ALL`) : seul le
sidecar détient `NET_ADMIN`.

```
┌─ npm-wg  (NET_ADMIN : porte le tunnel) ─┐
│   wg0 ──tunnel──▶ 10.20.30.0/24            │
└──────────────────▲───────────────────────┘
                    │ network_mode: service:npm-wg
        npm-manager (non-privilégié, inchangé)
```

1. **Récupère une conf client WireGuard** depuis ton hub (paire de clés dédiée,
   IP de tunnel propre). ⚠️ Ne recopie pas la clé d'un tunnel déjà actif ailleurs :
   deux pairs avec la même clé se disputent l'identité et le hub voit la connexion
   clignoter.

2. **Installe la conf** depuis le modèle :

   ```bash
   cp vpn/wg0.conf.example vpn/wg0.conf   # gitignoré (c'est un secret)
   chmod 600 vpn/wg0.conf
   ```

   Mets `AllowedIPs` sur le **seul** sous-réseau des instances NPM
   (p. ex. `10.20.30.0/24`), **jamais** `0.0.0.0/0` : split-tunnel, le LAN et l'UI
   ne passent pas par le VPN. Retire une éventuelle ligne `DNS` (inutile pour
   joindre des IP, elle écraserait le résolveur partagé). Plusieurs sites → ajoute
   `vpn/wg1.conf`, etc.

3. **Démarre avec l'overlay VPN** (opt-in) :

   ```bash
   docker compose -f docker-compose.yml -f docker-compose.vpn.yml up -d
   ```

Déclare ensuite l'instance normalement, avec son IP de tunnel :
`http://10.20.30.20:81`.

> **Exposition sur le LAN en mode VPN.** Les ports se publient sur `npm-wg` (un
> conteneur en `network_mode` ne peut pas publier les siens), et passer `-f`
> désactive le `docker-compose.override.yml` automatique. Pour le LAN, ajoute un
> overlay ciblant **`npm-wg`** (modèle fourni) :
>
> ```bash
> cp docker-compose.vpn.local.yml.example docker-compose.vpn.local.yml   # gitignoré
> # remplace l'IP par celle de ton hôte, puis :
> docker compose -f docker-compose.yml -f docker-compose.vpn.yml -f docker-compose.vpn.local.yml up -d
> ```
>
> Compose additionne les ports : la boucle locale reste, le binding LAN s'ajoute.

> **Astuce : rendre le mode VPN permanent.** Pour ne pas répéter les `-f` (et
> éviter qu'un `docker compose up -d` nu ne fasse retomber la pile en mode
> normal), mettez dans `.env` :
>
> ```
> COMPOSE_FILE=docker-compose.yml:docker-compose.vpn.yml:docker-compose.vpn.local.yml
> ```
>
> Toutes les commandes `docker compose` chargent alors les trois fichiers. Pour
> revenir en mode normal : retirez cette ligne, `docker compose up -d`, puis
> `docker rm -f npm-wg`.

**Le compromis à connaître.** Toute la stack réseau de npm-manager transite par le
sidecar. Si le **tunnel** tombe (sidecar vivant), seules les instances VPN passent
« hors ligne », le LAN continue, dégradation propre. Mais si le **conteneur
sidecar** meurt, npm-manager perd tout accès réseau : `restart: unless-stopped` le
relève, mais l'app est indisponible entre-temps. C'est le prix de l'autonomie
vis-à-vis de l'hôte ; l'alternative (fiabiliser un `wg0` d'hôte au boot) évite ce
couplage mais suppose d'agir côté hôte.

Vérifier le tunnel : `docker exec npm-wg wg show` : un `latest handshake` récent
signifie que le tunnel est établi.

## Changer ou réinitialiser le mot de passe

**Depuis l'interface (recommandé).** Une fois connecté, allez dans **Compte**,
section **Changer le mot de passe** : mot de passe actuel, nouveau (12 caractères
minimum), confirmation. Le changement est **immédiat**, sans redémarrage, et
journalisé (jamais le mot de passe lui-même). Le hash est relu à chaque connexion,
la bascule vaut donc aussitôt pour les deux workers gunicorn.

**Mot de passe perdu (connexion impossible).** Réécrivez le hash en ligne de
commande. Il est relu à la connexion suivante, aucun redémarrage n'est nécessaire.

Conteneur démarré, via l'image (aucune dépendance sur l'hôte) :

```bash
# Interactif : nouveau mot de passe demandé deux fois, jamais affiché (12 car. min).
# Le redirect s'exécute DANS le conteneur : les invites restent à l'écran, seul le
# hash est écrit dans le fichier monté (droits 600 préservés).
docker compose exec npm-manager sh -c 'python3 bin/genhash.py > /app/secrets/admin_pass_hash'
```

Sans conteneur (ou avant le premier démarrage), via un venv :

```bash
python3 -m venv .venv && .venv/bin/pip install -q werkzeug
.venv/bin/python bin/genhash.py > secrets/admin_pass_hash
chmod 600 secrets/admin_pass_hash
docker compose up -d
```

> L'identifiant de connexion est `ADMIN_USER` (défaut `admin`), inchangé par ces
> opérations. Le hash contient des `$` : ne le passez **jamais** par `env_file`,
> uniquement par fichier (`ADMIN_PASS_HASH_FILE`, dans le volume inscriptible
> `secrets/`), sinon le sel est amputé silencieusement.

## Configuration

| Variable | Rôle | Défaut |
|---|---|---|
| `ADMIN_USER` | Identifiant de connexion | `admin` |
| `ADMIN_PASS_HASH_FILE` | Fichier contenant le hash scrypt | *(obligatoire)* |
| `FLASK_SECRET_KEY_FILE` | Fichier contenant la clé de session | *(généré si absent)* |
| `HTTP_PORT` | Port publié sur l'hôte (côté conteneur : 5000) | `5002` |
| `SESSION_COOKIE_SECURE` | `true` **uniquement** derrière HTTPS | `false` |
| `SESSION_HOURS` | Durée de session | `12` |
| `TRUSTED_PROXY_IPS` | Proxies autorisés à fixer `X-Forwarded-For` | *(vide)* |
| `TRUSTED_PROXY_HOPS` | Nombre de reverse proxies traversés | `1` |
| `DATA_DIR` / `SECRETS_DIR` | Emplacements des volumes | `/app/data`, `/app/secrets` |

> Les secrets passent par des **fichiers**, jamais par `env_file` : un hash scrypt
> contient des `$` que Docker Compose interpolerait, amputant le sel
> silencieusement, l'authentification échouerait sans message clair.

> `TRUSTED_PROXY_IPS` vide = `X-Forwarded-For` ignoré. Ne le remplissez qu'avec
> l'IP de votre reverse proxy : sinon n'importe qui peut usurper son IP et
> réinitialiser son compteur de tentatives.

> `TRUSTED_PROXY_HOPS` doit valoir le nombre **exact** de reverse proxies que la
> requête traverse chez vous — 1 pour un unique NPM devant l'application, ce qui
> est le cas courant. C'est ce chiffre qui dit quelle position de
> `X-Forwarded-For` a été écrite par vos proxies plutôt que par le client :
> chaque proxy nginx ajoute l'adresse de son client à la fin de l'en-tête, et
> tout ce qui est à gauche est du texte fourni par le visiteur. En annoncer un de
> trop revient à laisser le client choisir l'adresse sous laquelle ses tentatives
> sont comptées, donc à rendre la limitation inopérante.
>
> Cela suppose que votre proxy **ajoute** l'adresse à l'en-tête
> (`$proxy_add_x_forwarded_for`, le comportement de NPM et le réglage par défaut
> de nginx) ou qu'il la **remplace** (`$remote_addr`). Un proxy configuré pour
> recopier tel quel l'en-tête du client ne permet à personne, ici ou ailleurs, de
> distinguer les visiteurs.

## Ajouter une instance

Onglet **Instances** → *Ajouter*. L'URL est celle de l'interface d'administration
(port `81` par défaut), l'e-mail et le mot de passe sont ceux d'un compte NPM.

La connexion est **testée avant l'enregistrement** : une instance stockée est une
instance qui fonctionne.

Pour une instance à certificat auto-signé, décochez « vérifier le certificat »,
et uniquement dans ce cas.

## Gérer le HTTPS et les certificats

L'onglet **Certificats** liste tous les certificats de toutes les instances
(domaines, fournisseur, expiration triée du plus urgent au moins urgent) et permet
d'en **demander un à Let's Encrypt** : choix de l'instance, domaine(s), e-mail,
acceptation des conditions. Le(s) domaine(s) doivent déjà pointer vers l'instance
(challenge HTTP) ; l'émission peut prendre jusqu'à une minute.

Pour **activer le HTTPS sur un host**, page **Hosts**, bouton **HTTPS** de la
ligne : on choisit le certificat à assigner (ou « Aucun » pour repasser en HTTP),
puis on coche **Forcer HTTPS**, **HTTP/2**, **HSTS**, **HSTS sous-domaines**. Sans
certificat assigné, ces options sont ignorées (rien à forcer). La modification est
appliquée directement sur l'instance et journalisée.

> Le host est **relu puis réécrit** : seuls ses champs SSL changent, le reste de sa
> configuration est préservé. En cas de refus de l'instance, rien n'est modifié et
> un message l'indique.

Supprimer un certificat encore utilisé par un host retire le HTTPS de ce host.

## Sauvegarde et restauration

Deux répertoires contiennent tout l'état persistant :

| Répertoire | Contenu | Criticité |
|---|---|---|
| `secrets/` | `encryption.key` (déchiffre les mots de passe NPM), `admin_pass_hash`, `flask_secret_key` | **vitale** |
| `data/` | `npm-manager.db` : instances déclarées + journal d'audit | importante |

⚠️ **Sans `secrets/encryption.key`, les mots de passe NPM stockés sont
définitivement illisibles** : toutes les instances devraient être ressaisies.
Sauvegardez `secrets/` hors de la machine, avec des droits stricts.

```bash
# Sauvegarde
tar czf npm-manager-backup-$(date +%F).tar.gz secrets/ data/

# Restauration : décompresser à la racine du projet, puis
chmod 600 secrets/*
docker compose up -d
```

En mode VPN, `vpn/*.conf`, `.env` et `docker-compose.vpn.local.yml` sont aussi
spécifiques à l'hôte, régénérables depuis votre hub et cette doc, mais à
sauvegarder si vous voulez éviter de les refaire.

## Exploitation

- **Logs** : `docker compose logs -f npm-manager` (et `docker logs npm-wg` pour le
  tunnel en mode VPN)
- **Sonde de santé** : `GET /healthz` (publique, ne révèle rien)
- **État** : `docker compose ps`
- **Mise à jour** : `docker compose up -d --build`
- **Redémarrage** : `docker compose restart npm-manager`

### Bindings réseau

L'application n'écoute jamais sur `0.0.0.0` : par défaut la boucle locale, plus ce
que vous ajoutez dans `docker-compose.override.yml` (ou sur `npm-wg` en mode VPN).

⚠️ **N'y mettez pas l'IP d'une interface VPN** (WireGuard, OpenVPN…). Docker refuse
de démarrer un conteneur dont l'adresse de binding n'existe pas encore, et un
tunnel monte souvent *après* le démon : le conteneur reste alors éteint après un
redémarrage, sans que `restart: always` n'y change rien et sans qu'aucune alerte
ne le signale. Le symptôme est silencieux et peut durer des jours. Pour joindre
des instances derrière un VPN, utilisez plutôt le [mode
sidecar](#via-un-vpn-wireguard) : l'accès aux instances se fait en **sortie** par
le tunnel, ce qui ne nécessite aucun binding entrant.

## Dépannage

| Symptôme | Cause probable / vérification |
|---|---|
| **La connexion boucle** sans message d'erreur | `SESSION_COOKIE_SECURE=true` en HTTP : le cookie n'est jamais émis. Repassez à `false`, ou servez en HTTPS. |
| **« Identifiants incorrects »** avec le bon mot de passe | Hash mal écrit (passé par `env_file`, sel amputé) ou conteneur non redémarré après réécriture. → [Réinitialiser le mot de passe](#réinitialiser-le-mot-de-passe-administrateur). |
| **Une instance reste « hors ligne »** | Injoignable depuis le conteneur (réseau/port/identifiants). En mode VPN, vérifiez le tunnel : `docker exec npm-wg wg show`. |
| **`docker compose up` échoue sur `!reset`** | Docker Compose trop ancien : le mode VPN exige **≥ 2.24** (`docker compose version`). |
| **`cannot assign requested address`** au démarrage | Binding sur une IP qui n'existe pas encore (souvent une IP VPN). Voir [Bindings réseau](#bindings-réseau). |
| **Le sidecar `npm-wg` ne devient pas `healthy`** | Conf WireGuard invalide : `docker logs npm-wg`. npm-manager démarre malgré tout et sert le LAN. |

## Tests

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest tests/ -q
```

47 tests, centrés sur les propriétés de sécurité et de correction : chiffrement au
repos, anti-bruteforce, CSRF, changement de mot de passe, gestion SSL (fusion des
champs du host, options TLS sans certificat), non-fuite d'identifiants dans les
traces, refus des redirections externes, en-têtes de sécurité.

## Structure du projet

```
app/            application Flask (auth, crypto, client NPM, service, vues, gabarits)
bin/genhash.py  génération du hash de mot de passe administrateur
wsgi.py         point d'entrée gunicorn
data/           base SQLite (instances + audit)            - volume, non versionné
secrets/        hash, clé de session, clé de chiffrement   - volume, non versionné
vpn/            confs WireGuard du sidecar (mode VPN)       - *.conf non versionnés
docker-compose.yml             pile de base (boucle locale)
docker-compose.override.yml    binding LAN (mode normal)   - non versionné
docker-compose.vpn.yml         sidecar WireGuard (opt-in)
docker-compose.vpn.local.yml   binding LAN en mode VPN      - non versionné
```
