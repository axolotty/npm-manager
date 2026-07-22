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
import secrets
import threading
import time
from collections import defaultdict
from pathlib import Path
from typing import Callable

from flask import Response, current_app, redirect, request, session, url_for
from werkzeug.security import check_password_hash

SESSION_USER = "user"
SESSION_CSRF = "csrf_token"

MAX_ATTEMPTS = 5
LOCKOUT_SECONDS = 300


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


def client_ip() -> str:
    """IP réelle du client, en ne faisant confiance qu'aux proxies déclarés."""
    trusted = current_app.config.get("TRUSTED_PROXY_IPS", set())
    if request.remote_addr in trusted:
        forwarded = request.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.remote_addr or "inconnu"


def verify_login(username: str, password: str) -> bool:
    expected_user = current_app.config["ADMIN_USER"]
    expected_hash = current_app.config["ADMIN_PASS_HASH"]
    # compare_digest sur le nom : évite de distinguer « mauvais user » de
    # « mauvais mot de passe » par le temps de réponse.
    user_ok = hmac.compare_digest(username, expected_user)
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
    return bool(expected) and hmac.compare_digest(sent, expected)


def login_required(view: Callable) -> Callable:
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if not current_user():
            return redirect(url_for("views.login", next=request.path))
        if request.method in ("POST", "PUT", "DELETE", "PATCH") and not csrf_ok():
            return Response("Jeton CSRF invalide ou expiré.", status=400)
        return view(*args, **kwargs)

    return wrapped
