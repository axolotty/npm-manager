"""Fabrique de l'application Flask."""

from __future__ import annotations

import os
import secrets
from datetime import timedelta
from pathlib import Path

from flask import Flask

from .auth import load_password_hash
from .crypto import SecretBox, load_or_create_key
from .service import NPMService
from .store import Store

__version__ = "1.0.0"


def _read_secret(env_name: str) -> str | None:
    """Lit une valeur, en privilégiant le fichier pointé par <ENV>_FILE.

    Les valeurs contenant des « $ » (hash scrypt, clés) sont interpolées par Docker
    Compose quand elles passent par `env_file` : le fichier est le seul chemin sûr.
    """
    file_var = os.environ.get(f"{env_name}_FILE")
    if file_var:
        path = Path(file_var)
        if not path.is_file():
            raise RuntimeError(f"{env_name}_FILE introuvable : {file_var}")
        return path.read_text(encoding="utf-8").strip()
    return os.environ.get(env_name)


def create_app() -> Flask:
    app = Flask(__name__)

    data_dir = Path(os.environ.get("DATA_DIR", "/app/data"))
    secrets_dir = Path(os.environ.get("SECRETS_DIR", "/app/secrets"))

    # --- Secrets ------------------------------------------------------------
    flask_secret = _read_secret("FLASK_SECRET_KEY")
    if not flask_secret:
        # Sans clé stable, toutes les sessions sautent à chaque redémarrage.
        flask_secret = secrets.token_urlsafe(48)
        app.logger.warning(
            "FLASK_SECRET_KEY absente — clé éphémère générée : les sessions seront "
            "invalidées à chaque redémarrage."
        )

    app.config.update(
        SECRET_KEY=flask_secret,
        ADMIN_USER=os.environ.get("ADMIN_USER", "admin"),
        ADMIN_PASS_HASH=load_password_hash(
            os.environ.get("ADMIN_PASS_HASH"), os.environ.get("ADMIN_PASS_HASH_FILE")
        ),
        # Chemin du hash pour la relecture à chaud et le changement de mot de passe
        # depuis l'interface. Doit être inscriptible (SECRETS_DIR), pas un secret
        # Docker en lecture seule — voir docker-compose.yml.
        ADMIN_PASS_HASH_FILE=os.environ.get("ADMIN_PASS_HASH_FILE"),
        TRUSTED_PROXY_IPS={
            ip.strip()
            for ip in os.environ.get("TRUSTED_PROXY_IPS", "").split(",")
            if ip.strip()
        },
        # Nombre de reverse proxies traversés avant d'arriver ici. Sert à savoir
        # quelle position de X-Forwarded-For est écrite par NOS proxies plutôt
        # que par le client — voir auth.client_ip. Un de trop, et le client
        # choisit l'adresse sous laquelle ses tentatives sont comptées.
        TRUSTED_PROXY_HOPS=max(1, int(os.environ.get("TRUSTED_PROXY_HOPS", "1"))),
        # --- Cookies de session ---
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "true").lower()
        in ("1", "true", "yes"),
        PERMANENT_SESSION_LIFETIME=timedelta(
            hours=int(os.environ.get("SESSION_HOURS", "12"))
        ),
        MAX_CONTENT_LENGTH=1024 * 1024,  # 1 Mo : aucune raison d'envoyer plus
        VERSION=__version__,
    )

    # --- Stockage et chiffrement -------------------------------------------
    box = SecretBox(load_or_create_key(secrets_dir / "encryption.key"))
    store = Store(data_dir / "npm-manager.db")

    app.extensions["store"] = store
    app.extensions["service"] = NPMService(store, box)
    app.extensions["box"] = box

    from .views import bp as views_bp

    app.register_blueprint(views_bp)

    @app.after_request
    def security_headers(response):
        # CSP stricte : ni script ni style externes, pas d'iframe. L'application
        # n'embarque que ses propres fichiers, donc rien à assouplir.
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self'; "
            "script-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
            "form-action 'self'",
        )
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
        )
        # Le HTML n'est jamais mis en cache : le navigateur récupère toujours la
        # page à jour, donc la dernière version du CSS (via son paramètre ?v=).
        if response.mimetype == "text/html":
            response.headers["Cache-Control"] = "no-store"
        return response

    return app
