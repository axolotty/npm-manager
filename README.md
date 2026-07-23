# NPM Manager

Application web de gestion centralisée de plusieurs instances **Nginx Proxy Manager**.

Un seul écran pour voir tous les proxy hosts, tous les certificats et leurs
expirations, sur toutes les instances — et les modifier sans se connecter à
chacune.

## Ce qu'elle fait

- **Tableau de bord** : instances en ligne / hors ligne, nombre de hosts et de
  certificats, alertes sur les certificats qui expirent (≤ 21 jours)
- **Vue unifiée des proxy hosts**, toutes instances confondues : domaines,
  destination, état SSL, actif/inactif
- **Création, activation/désactivation et suppression** de proxy hosts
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
| Mot de passe | Hash **scrypt**, jamais stocké en clair, lu depuis un fichier secret |
| Identifiants NPM | Chiffrés au repos (**Fernet**), clé stockée **hors de la base** |
| Anti-bruteforce | 5 tentatives par IP, puis blocage 5 minutes |
| CSRF | Jeton exigé sur toute requête modifiante |
| Sessions | Cookie `HttpOnly`, `SameSite=Lax`, `Secure` derrière HTTPS, expiration 12 h |
| En-têtes | CSP stricte (aucune ressource externe), `X-Frame-Options: DENY`, `nosniff` |
| Conteneur | Non-root (uid 1000), `no-new-privileges`, `cap_drop: ALL` |
| Exposition | Bindings sur IP explicites — **jamais `0.0.0.0`** |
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

## Installation

```bash
cd /docker_data/npm-manager

# 1. Mot de passe administrateur
python3 bin/genhash.py > secrets/admin_pass_hash
chmod 600 secrets/admin_pass_hash

# 2. Clé de signature des sessions
python3 -c "import secrets; print(secrets.token_urlsafe(48))" > secrets/flask_secret_key
chmod 600 secrets/flask_secret_key

# 3. Configuration (aucun secret dedans)
cp .env.example .env

# 4. Démarrage
docker compose up -d --build
```

La **clé de chiffrement** (`secrets/encryption.key`) est générée automatiquement
au premier démarrage, en mode `0600`.

> ⚠️ **Sauvegardez `secrets/`.** Sans `encryption.key`, les identifiants NPM
> stockés sont définitivement illisibles et toutes les instances devront être
> ressaisies.

Accès : <http://127.0.0.1:5002>

### Exposer sur le réseau local

Par défaut l'application n'écoute que sur la boucle locale. Pour y accéder depuis
un autre poste, créez un `docker-compose.override.yml` — Compose le charge
automatiquement, et les ports s'additionnent :

```yaml
services:
  npm-manager:
    ports:
      - "192.0.2.10:5002:5000"   # votre IP LAN
```

Ce fichier est ignoré par git : il ne contient que les spécificités de votre hôte.

### Via un VPN (WireGuard), sans toucher au réseau de l'hôte

Certaines instances ne sont joignables qu'au bout d'un tunnel WireGuard ? Un
**sidecar** dédié porte le tunnel, et npm-manager emprunte sa stack réseau — tout
vit dans Docker, **rien n'est modifié sur l'hôte** (ni `wg0`, ni route, ni
systemd), et npm-manager **reste non-privilégié** (`cap_drop: ALL`) : seul le
sidecar détient `NET_ADMIN`.

```
┌─ npm-wg  (NET_ADMIN — porte le tunnel) ─┐
│   wg0 ──tunnel──▶ 10.10.10.0/24          │
└──────────────────▲───────────────────────┘
                    │ network_mode: service:npm-wg
        npm-manager (non-privilégié, inchangé)
```

1. **Génère un pair dédié sur ton hub** (nouvelle paire de clés, IP de tunnel
   propre). ⚠️ Ne recopie pas la clé du `wg0` de l'hôte : deux pairs avec la même
   clé se disputent l'identité et le hub voit la connexion clignoter.

2. **Crée la conf** depuis le modèle et colle-y tes valeurs :

   ```bash
   cp vpn/wg0.conf.example vpn/wg0.conf   # gitignoré (c'est un secret)
   ```

   Laisse `AllowedIPs` sur le **seul** sous-réseau des instances NPM
   (p. ex. `10.10.10.0/24`), **jamais** `0.0.0.0/0` : split-tunnel, le LAN et l'UI
   ne passent pas par le VPN. Plusieurs sites → ajoute `vpn/wg1.conf`, etc.

3. **Démarre avec l'overlay VPN** (opt-in) :

   ```bash
   docker compose -f docker-compose.yml -f docker-compose.vpn.yml up -d
   ```

Déclare ensuite l'instance normalement, avec son IP de tunnel :
`http://10.10.10.20:81`.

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

**Le compromis à connaître.** Toute la stack réseau de npm-manager transite par le
sidecar. Si le **tunnel** tombe (sidecar vivant), seules les instances VPN passent
« hors ligne », le LAN continue — dégradation propre. Mais si le **conteneur
sidecar** meurt, npm-manager perd tout accès réseau : `restart: unless-stopped` le
relève, mais l'app est indisponible entre-temps. C'est le prix de l'autonomie
vis-à-vis de l'hôte ; l'alternative (fiabiliser le `wg0` de l'hôte au boot) évite
ce couplage mais suppose d'agir côté hôte.

## Configuration

| Variable | Rôle | Défaut |
|---|---|---|
| `ADMIN_USER` | Identifiant de connexion | `admin` |
| `ADMIN_PASS_HASH_FILE` | Fichier contenant le hash scrypt | *(obligatoire)* |
| `FLASK_SECRET_KEY_FILE` | Fichier contenant la clé de session | *(généré si absent)* |
| `SESSION_COOKIE_SECURE` | `true` **uniquement** derrière HTTPS | `false` |
| `SESSION_HOURS` | Durée de session | `12` |
| `TRUSTED_PROXY_IPS` | Proxies autorisés à fixer `X-Forwarded-For` | *(vide)* |
| `DATA_DIR` / `SECRETS_DIR` | Emplacements des volumes | `/app/data`, `/app/secrets` |

> Les secrets passent par des **fichiers**, jamais par `env_file` : un hash scrypt
> contient des `$` que Docker Compose interpolerait, amputant le sel
> silencieusement — l'authentification échouerait sans message clair.

> `TRUSTED_PROXY_IPS` vide = `X-Forwarded-For` ignoré. Ne le remplissez qu'avec
> l'IP de votre reverse proxy : sinon n'importe qui peut usurper son IP et
> réinitialiser son compteur de tentatives.

## Ajouter une instance

Onglet **Instances** → *Ajouter*. L'URL est celle de l'interface d'administration
(port `81` par défaut), l'e-mail et le mot de passe sont ceux d'un compte NPM.

La connexion est **testée avant l'enregistrement** : une instance stockée est une
instance qui fonctionne.

Pour une instance à certificat auto-signé, décochez « vérifier le certificat » —
et uniquement dans ce cas.

## Tests

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest tests/ -q
```

34 tests, centrés sur les propriétés de sécurité : chiffrement au repos,
anti-bruteforce, CSRF, non-fuite d'identifiants dans les traces, refus des
redirections externes, en-têtes de sécurité.

## Exploitation

- **Données** : `data/npm-manager.db` (instances + audit) — à sauvegarder avec
  `secrets/`
- **Logs** : `docker compose logs -f npm-manager`
- **Sonde** : `GET /healthz` (publique, ne révèle rien)
- **Mise à jour** : `docker compose up -d --build`

### Bindings réseau

L'application n'écoute jamais sur `0.0.0.0` : par défaut la boucle locale, plus ce
que vous ajoutez dans `docker-compose.override.yml`.

⚠️ **N'y mettez pas l'IP d'une interface VPN** (WireGuard, OpenVPN…). Docker refuse
de démarrer un conteneur dont l'adresse de binding n'existe pas encore, et un
tunnel monte souvent *après* le démon : le conteneur reste alors éteint après un
redémarrage, sans que `restart: always` n'y change rien et sans qu'aucune alerte
ne le signale. Le symptôme est silencieux et peut durer des jours.

C'est inutile de toute façon : l'accès aux instances distantes se fait en
**sortie** par le tunnel, ce qui ne nécessite aucun binding entrant.
