"""Authentification de l'application, protection CSRF et limitation des tentatives.

L'application détient les identifiants admin de tous les reverse proxies déclarés :
c'est une cible de choix. D'où trois défenses, indépendantes les unes des autres :

* mot de passe vérifié contre un hash **scrypt** (jamais de mot de passe en clair,
  ni en configuration ni en base) ;
* **limitation des tentatives** par IP, pour rendre le bruteforce impraticable ;
* **jeton CSRF** exigé sur toute requête qui modifie quelque chose.
"""

from __future__ import annotations

import functools
import hmac
import os
import secrets
import threading
import time
from collections import defaultdict
from pathlib import Path
from typing import Callable

from flask import Response, current_app, redirect, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

SESSION_USER = "user"
SESSION_CSRF = "csrf_token"

MAX_ATTEMPTS = 5
LOCKOUT_SECONDS = 300
MIN_PASSWORD_LENGTH = 12


class _RateLimiter:
    """Compteur de tentatives par IP, en mémoire.

    Suffisant pour une application mono-processus derrière un reverse proxy. Avec
    plusieurs workers gunicorn, chaque worker a le sien : le plafond réel est donc
    MAX_ATTEMPTS × workers. C'est assumé — voir le README.
    """

    def __init__(self) -> None:
        self._attempts: dict[str, list[float]] = defaultdict(list)
        self._lock = threading.Lock()

    def _prune(self, key: str, now: float) -> list[float]:
        recent = [t for t in self._attempts[key] if now - t < LOCKOUT_SECONDS]
        self._attempts[key] = recent
        return recent

    def blocked_for(self, key: str) -> int:
        """Secondes restantes avant de pouvoir réessayer (0 si non bloqué)."""
        now = time.time()
        with self._lock:
            recent = self._prune(key, now)
            if len(recent) < MAX_ATTEMPTS:
                return 0
            return max(0, int(LOCKOUT_SECONDS - (now - min(recent))) + 1)

    def record_failure(self, key: str) -> None:
        with self._lock:
            self._attempts[key].append(time.time())
            self._forget_stale(time.time())

    def _forget_stale(self, now: float) -> None:
        """Oublie les IP dont toutes les tentatives ont expiré.

        Sans ça, le dictionnaire ne fait que grandir : une IP vue une seule fois y
        laissait une entrée pour toujours. Derrière un proxy, où l'adresse vient
        d'un en-tête, cela suffisait à faire enfler la mémoire du worker
        indéfiniment. Appelé sous le verrou.
        """
        perimees = [
            key
            for key, tentatives in self._attempts.items()
            if not any(now - t < LOCKOUT_SECONDS for t in tentatives)
        ]
        for key in perimees:
            del self._attempts[key]

    def reset(self, key: str) -> None:
        with self._lock:
            self._attempts.pop(key, None)


rate_limiter = _RateLimiter()


def load_password_hash(hash_value: str | None, hash_file: str | None) -> str:
    """Lit le hash du mot de passe admin, de préférence depuis un fichier.

    Un hash scrypt contient des « $ » : passé par `env_file`, Docker Compose les
    interpole et ampute le sel silencieusement. Le fichier est donc le chemin sûr,
    et celui que l'on recommande.
    """
    if hash_file:
        path = Path(hash_file)
        if not path.is_file():
            raise RuntimeError(f"ADMIN_PASS_HASH_FILE introuvable : {hash_file}")
        value = path.read_text(encoding="utf-8").strip()
        if not value:
            raise RuntimeError(f"ADMIN_PASS_HASH_FILE vide : {hash_file}")
        return value

    if hash_value:
        return hash_value.strip()

    raise RuntimeError(
        "Aucun mot de passe administrateur configuré : définissez "
        "ADMIN_PASS_HASH_FILE (recommandé) ou ADMIN_PASS_HASH."
    )


def current_password_hash() -> str:
    """Hash courant du mot de passe admin, relu depuis le fichier à chaque appel.

    Ne PAS figer la valeur du démarrage : c'est cette relecture qui fait qu'un
    changement de mot de passe prend effet tout de suite sur TOUS les workers
    gunicorn (chacun a sa propre mémoire). Repli sur la valeur chargée au démarrage
    si aucun fichier n'est configuré (mot de passe fourni par variable
    d'environnement, alors non modifiable depuis l'interface).
    """
    path = current_app.config.get("ADMIN_PASS_HASH_FILE")
    if path:
        try:
            value = Path(path).read_text(encoding="utf-8").strip()
            if value:
                return value
        except OSError:
            pass
    return current_app.config["ADMIN_PASS_HASH"]


def _write_hash_atomically(path: Path, value: str) -> None:
    """Écrit le hash en 0600 puis renomme atomiquement : un autre worker qui relit
    le fichier au même instant ne voit jamais un contenu tronqué, seulement l'ancien
    ou le nouveau."""
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(value + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def change_password(current_password: str, new_password: str) -> None:
    """Vérifie l'ancien mot de passe et persiste le nouveau. Lève `ValueError` si refus.

    Le hash est réécrit dans `ADMIN_PASS_HASH_FILE`, qui doit donc être inscriptible
    (un fichier de `SECRETS_DIR`, pas un secret Docker monté en lecture seule).
    """
    path = current_app.config.get("ADMIN_PASS_HASH_FILE")
    if not path:
        raise ValueError(
            "Changement impossible : le mot de passe provient d'une variable "
            "d'environnement (ADMIN_PASS_HASH), pas d'un fichier inscriptible."
        )
    if not check_password_hash(current_password_hash(), current_password):
        raise ValueError("Mot de passe actuel incorrect.")
    if len(new_password) < MIN_PASSWORD_LENGTH:
        raise ValueError(
            f"Le nouveau mot de passe doit faire au moins {MIN_PASSWORD_LENGTH} caractères."
        )
    if check_password_hash(current_password_hash(), new_password):
        raise ValueError("Le nouveau mot de passe doit différer de l'actuel.")

    new_hash = generate_password_hash(new_password, method="scrypt")
    _write_hash_atomically(Path(path), new_hash)
    # Tenu à jour aussi en mémoire, au cas où le fichier deviendrait illisible.
    current_app.config["ADMIN_PASS_HASH"] = new_hash


def _equal(sent: str, expected: str) -> bool:
    """Comparaison à temps constant, sûre quel que soit le texte reçu.

    `hmac.compare_digest` refuse les chaînes non-ASCII : appelée directement sur
    une saisie d'utilisateur, elle lève `TypeError`, et une simple lettre accentuée
    dans le formulaire de connexion suffisait à renvoyer une erreur 500. On compare
    donc les octets, ce que la fonction accepte toujours.
    """
    return hmac.compare_digest(sent.encode("utf-8"), expected.encode("utf-8"))


def client_ip() -> str:
    """IP réelle du client, en ne faisant confiance qu'aux proxies déclarés.

    On compte les positions **depuis la droite**, et c'est tout l'enjeu. Chaque
    proxy AJOUTE l'adresse de son propre client à la fin de `X-Forwarded-For`
    (c'est ce que fait `$proxy_add_x_forwarded_for` chez nginx, donc chez Nginx
    Proxy Manager, exactement ce derrière quoi cette application est censée
    tourner). Le dernier élément est donc écrit par notre proxy, pas par le
    client ; tout ce qui se trouve à sa gauche vient du client, qui y met ce
    qu'il veut.

    Prendre la valeur la plus à gauche, comme on le faisait, laissait n'importe
    qui choisir la clé sous laquelle ses tentatives étaient comptées : il
    suffisait de changer d'adresse déclarée à chaque essai pour ne jamais être
    bloqué.

    Le nombre de sauts n'est pas devinable depuis l'en-tête — un attaquant peut
    fabriquer une chaîne qui ressemble à ce qu'il veut, y compris aux adresses de
    nos propres proxies. Il doit donc être **déclaré** : `TRUSTED_PROXY_HOPS`
    vaut le nombre de reverse proxies que la requête traverse chez nous (1 par
    défaut, le cas d'un unique NPM devant l'application).
    """
    trusted = current_app.config.get("TRUSTED_PROXY_IPS", set())
    remote = request.remote_addr or "inconnu"
    if not trusted or remote not in trusted:
        # Connexion directe, ou proxy non déclaré : l'adresse de la socket est la
        # seule qui ne puisse pas être inventée.
        return remote

    hops = current_app.config.get("TRUSTED_PROXY_HOPS", 1)
    chain = [p.strip() for p in request.headers.get("X-Forwarded-For", "").split(",") if p.strip()]
    if len(chain) < hops:
        # Chaîne plus courte qu'annoncé : le proxy n'a pas ajouté ce qu'on
        # attendait. On ne devine pas, on retombe sur la socket.
        return remote
    return chain[-hops]


def verify_login(username: str, password: str) -> bool:
    expected_user = current_app.config["ADMIN_USER"]
    expected_hash = current_password_hash()
    # Comparaison à temps constant sur le nom : évite de distinguer « mauvais
    # user » de « mauvais mot de passe » par le temps de réponse.
    user_ok = _equal(username, expected_user)
    pass_ok = check_password_hash(expected_hash, password)
    return user_ok and pass_ok


def login_user(username: str) -> None:
    session.clear()
    session[SESSION_USER] = username
    session[SESSION_CSRF] = secrets.token_urlsafe(32)
    session.permanent = True


def logout_user() -> None:
    session.clear()


def current_user() -> str | None:
    return session.get(SESSION_USER)


def csrf_token() -> str:
    token = session.get(SESSION_CSRF)
    if not token:
        token = secrets.token_urlsafe(32)
        session[SESSION_CSRF] = token
    return token


def csrf_ok() -> bool:
    sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
    expected = session.get(SESSION_CSRF, "")
    return bool(expected) and _equal(sent, expected)


def login_required(view: Callable) -> Callable:
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if not current_user():
            return redirect(url_for("views.login", next=request.path))
        if request.method in ("POST", "PUT", "DELETE", "PATCH") and not csrf_ok():
            return Response("Jeton CSRF invalide ou expiré.", status=400)
        return view(*args, **kwargs)

    return wrapped
