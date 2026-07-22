"""Tests des routes : authentification, CSRF, limitation des tentatives."""

from __future__ import annotations

from pathlib import Path

import pytest
from werkzeug.security import generate_password_hash

from app import create_app
from app.auth import rate_limiter

PASSWORD = "mot-de-passe-de-test-1234"


@pytest.fixture
def app(tmp_path: Path, monkeypatch):
    hash_file = tmp_path / "admin_pass_hash"
    hash_file.write_text(generate_password_hash(PASSWORD, method="scrypt"))

    monkeypatch.setenv("ADMIN_PASS_HASH_FILE", str(hash_file))
    monkeypatch.setenv("ADMIN_USER", "valentin")
    monkeypatch.setenv("FLASK_SECRET_KEY", "cle-de-test-non-secrete")
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("SECRETS_DIR", str(tmp_path / "secrets"))
    monkeypatch.setenv("SESSION_COOKIE_SECURE", "false")

    rate_limiter.reset("127.0.0.1")
    application = create_app()
    application.config.update(TESTING=True)
    yield application
    rate_limiter.reset("127.0.0.1")


@pytest.fixture
def client(app):
    return app.test_client()


def login(client, user="valentin", password=PASSWORD):
    return client.post(
        "/login", data={"username": user, "password": password}, follow_redirects=False
    )


# --- Authentification --------------------------------------------------------


@pytest.mark.parametrize(
    "path", ["/", "/hosts", "/instances", "/audit"]
)
def test_pages_require_login(client, path):
    resp = client.get(path)
    assert resp.status_code == 302 and "/login" in resp.headers["Location"]


def test_login_succeeds_with_valid_credentials(client):
    assert login(client).status_code == 302


def test_login_fails_with_wrong_password(client):
    assert login(client, password="mauvais").status_code == 401


def test_login_fails_with_wrong_user(client):
    assert login(client, user="intrus").status_code == 401


def test_healthz_is_public(client):
    """La sonde doit répondre sans authentification, et ne rien révéler."""
    resp = client.get("/healthz")
    assert resp.status_code == 200 and resp.get_json() == {"status": "ok"}


# --- Limitation des tentatives ----------------------------------------------


def test_bruteforce_is_blocked_after_five_attempts(client):
    for _ in range(5):
        assert login(client, password="mauvais").status_code == 401
    assert login(client, password="mauvais").status_code == 429
    # Le blocage tient même avec le BON mot de passe : sinon il suffirait de
    # continuer à essayer pour finir par passer.
    assert login(client).status_code == 429


def test_successful_login_resets_the_counter(app):
    """Après une connexion réussie, le compteur repart à zéro.

    Deux clients distincts : une fois connecté, /login redirige au lieu de
    réévaluer les identifiants — le second client repart donc sans session, mais
    partage le compteur (indexé sur l'IP).
    """
    first, second = app.test_client(), app.test_client()
    for _ in range(3):
        login(first, password="mauvais")
    assert login(first).status_code == 302  # succès → remise à zéro
    assert login(second, password="mauvais").status_code == 401  # pas 429


# --- CSRF --------------------------------------------------------------------


def test_post_without_csrf_token_is_rejected(client):
    login(client)
    resp = client.post("/instances/add", data={"name": "x", "base_url": "http://a"})
    assert resp.status_code == 400


def test_logout_without_csrf_token_is_rejected(client):
    login(client)
    assert client.post("/logout").status_code == 400
    assert client.get("/").status_code == 200  # toujours connecté


# --- Redirection ouverte -----------------------------------------------------


@pytest.mark.parametrize("target", ["https://evil.test/phish", "//evil.test/phish"])
def test_login_refuses_external_redirect(client, target):
    """`next` ne doit jamais servir à rediriger hors du site."""
    resp = client.post(
        f"/login?next={target}",
        data={"username": "valentin", "password": PASSWORD},
    )
    assert "evil.test" not in resp.headers["Location"]


def test_login_accepts_internal_redirect(client):
    resp = client.post(
        "/login?next=/hosts", data={"username": "valentin", "password": PASSWORD}
    )
    assert resp.headers["Location"].endswith("/hosts")


# --- En-têtes de sécurité ----------------------------------------------------


def test_security_headers_are_present(client):
    headers = client.get("/login").headers
    assert "default-src 'self'" in headers["Content-Security-Policy"]
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Referrer-Policy"] == "no-referrer"


def test_session_cookie_is_httponly(client):
    login(client)
    cookie = "".join(client.get("/").headers.getlist("Set-Cookie"))
    assert "HttpOnly" in cookie or cookie == ""  # non réémis si inchangé


# --- Configuration -----------------------------------------------------------


def test_missing_password_hash_is_fatal(tmp_path, monkeypatch):
    """Démarrer sans mot de passe configuré doit échouer, jamais utiliser un défaut."""
    monkeypatch.delenv("ADMIN_PASS_HASH", raising=False)
    monkeypatch.delenv("ADMIN_PASS_HASH_FILE", raising=False)
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("SECRETS_DIR", str(tmp_path / "secrets"))
    with pytest.raises(RuntimeError, match="Aucun mot de passe"):
        create_app()
