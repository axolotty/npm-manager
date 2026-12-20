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

    def reset(self, key: str) -> None:
        with self._lock:
            self._attempts.pop(key, None)


rate_limiter = _RateLimiter()


def load_password_hash(hash_file: str | None) -> str:
    """Lit le hash du mot de passe admin depuis le fichier configuré.

    Un hash scrypt contient des « $ » : passé par `env_file`, Docker Compose les
    interpole et ampute le sel silencieusement. Le fichier est donc le seul chemin.
    """
    if not hash_file:
        raise RuntimeError(
            "Aucun mot de passe administrateur configuré : définissez "
            "ADMIN_PASS_HASH_FILE."
        )
    path = Path(hash_file)
    if not path.is_file():
        raise RuntimeError(f"ADMIN_PASS_HASH_FILE introuvable : {hash_file}")
    value = path.read_text(encoding="utf-8").strip()
    if not value:
        raise RuntimeError(f"ADMIN_PASS_HASH_FILE vide : {hash_file}")
    return value


def current_password_hash() -> str:
    """Hash courant du mot de passe admin, relu depuis le fichier à chaque appel.

    Ne PAS figer la valeur du démarrage : c'est cette relecture qui fait qu'un
    changement de mot de passe prend effet tout de suite sur TOUS les workers
    gunicorn (chacun a sa propre mémoire).
    """
    return load_password_hash(current_app.config["ADMIN_PASS_HASH_FILE"])


def _write_hash_atomically(path: Path, value: str) -> None:
    """Écrit le hash en 0600 puis renomme atomiquement : un autre worker qui relit
    le fichier au même instant ne voit jamais un contenu tronqué, seulement l'ancien
    ou le nouveau."""
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (value + "\n").encode("utf-8"))
    finally:
        os.close(fd)
    os.replace(tmp, path)


def change_password(current_password: str, new_password: str) -> None:
    """Vérifie l'ancien mot de passe et persiste le nouveau. Lève `ValueError` si refus.

    Le hash est réécrit dans `ADMIN_PASS_HASH_FILE`, qui doit donc être inscriptible
    (un fichier de `SECRETS_DIR`, pas un secret Docker monté en lecture seule).
    """
    path = current_app.config["ADMIN_PASS_HASH_FILE"]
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


def _equal(sent: str, expected: str) -> bool:
    """Comparaison à temps constant, sûre quel que soit le texte reçu.

    `hmac.compare_digest` lève `TypeError` sur une chaîne non-ASCII : un simple
    accent dans le formulaire renvoyait une erreur 500. On compare les octets.
    """
    return hmac.compare_digest(sent.encode("utf-8"), expected.encode("utf-8"))


def verify_login(username: str, password: str) -> bool:
    expected_user = current_app.config["ADMIN_USER"]
    expected_hash = current_password_hash()
    # Temps constant sur le nom : évite de distinguer « mauvais user » de
    # « mauvais mot de passe » par le temps de réponse.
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
