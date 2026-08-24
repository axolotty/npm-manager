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


def create_app() -> Flask:
    app = Flask(__name__)

    data_dir = Path(os.environ.get("DATA_DIR", "/app/data"))
    secrets_dir = Path(os.environ.get("SECRETS_DIR", "/app/secrets"))

    # --- Secrets ------------------------------------------------------------
    # La clé passe de préférence par un fichier : une valeur contenant des « $ »
    # serait interpolée par Docker Compose si elle passait par `env_file`.
    secret_file = os.environ.get("FLASK_SECRET_KEY_FILE")
    if secret_file:
        flask_secret = Path(secret_file).read_text(encoding="utf-8").strip()
    else:
        flask_secret = os.environ.get("FLASK_SECRET_KEY")
    if not flask_secret:
        # Sans clé stable, toutes les sessions sautent à chaque redémarrage.
        flask_secret = secrets.token_urlsafe(48)
        app.logger.warning(
            "FLASK_SECRET_KEY absente — clé éphémère générée : les sessions seront "
            "invalidées à chaque redémarrage."
        )

    # Validation au démarrage : mieux vaut échouer tout de suite qu'au premier login.
    admin_hash_file = os.environ.get("ADMIN_PASS_HASH_FILE")
    load_password_hash(admin_hash_file)

    app.config.update(
        SECRET_KEY=flask_secret,
        ADMIN_USER=os.environ.get("ADMIN_USER", "admin"),
        # Chemin du hash, relu à chaque connexion et réécrit lors d'un changement
        # de mot de passe depuis l'interface. Doit être inscriptible (SECRETS_DIR),
        # pas un secret Docker en lecture seule : voir docker-compose.yml.
        ADMIN_PASS_HASH_FILE=admin_hash_file,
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
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
        )
        # Le HTML n'est jamais mis en cache : le navigateur récupère toujours la
        # page à jour ; le CSS est revalidé par Flask (ETag / Last-Modified).
        if response.mimetype == "text/html":
            response.headers["Cache-Control"] = "no-store"
        return response

    return app
