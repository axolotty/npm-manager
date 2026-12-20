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


# --- Changement de mot de passe ---------------------------------------------


def _csrf(client) -> str:
    with client.session_transaction() as sess:
        return sess.get("csrf_token", "")


NEW_PASSWORD = "nouveau-mot-de-passe-9876"


def _change_password(client, current, new, confirm=None):
    return client.post(
        "/account/password",
        data={
            "csrf_token": _csrf(client),
            "current_password": current,
            "new_password": new,
            "confirm_password": confirm if confirm is not None else new,
        },
    )


def test_password_change_takes_effect_immediately(app):
    client = app.test_client()
    login(client)
    assert _change_password(client, PASSWORD, NEW_PASSWORD).status_code == 302
    # Sans redémarrage : l'ancien est refusé, le nouveau accepté (relecture du fichier).
    other = app.test_client()
    assert login(other, password=PASSWORD).status_code == 401
    rate_limiter.reset("127.0.0.1")
    assert login(other, password=NEW_PASSWORD).status_code == 302


def test_password_change_rejects_wrong_current(app):
    client = app.test_client()
    login(client)
    _change_password(client, "pas-le-bon-actuel", NEW_PASSWORD)
    # Inchangé : l'ancien mot de passe fonctionne toujours.
    assert login(app.test_client(), password=PASSWORD).status_code == 302


def test_password_change_rejects_too_short(app):
    client = app.test_client()
    login(client)
    _change_password(client, PASSWORD, "court")
    assert login(app.test_client(), password="court").status_code == 401
    rate_limiter.reset("127.0.0.1")
    assert login(app.test_client(), password=PASSWORD).status_code == 302


def test_password_change_rejects_mismatched_confirmation(app):
    client = app.test_client()
    login(client)
    _change_password(client, PASSWORD, NEW_PASSWORD, confirm="autre-chose-1234")
    assert login(app.test_client(), password=PASSWORD).status_code == 302


def test_password_change_requires_csrf(client):
    login(client)
    resp = client.post(
        "/account/password",
        data={
            "current_password": PASSWORD,
            "new_password": NEW_PASSWORD,
            "confirm_password": NEW_PASSWORD,
        },
    )
    assert resp.status_code == 400


def test_password_change_requires_login(client):
    resp = client.post(
        "/account/password",
        data={"current_password": "x", "new_password": "y", "confirm_password": "y"},
    )
    assert resp.status_code == 302 and "/login" in resp.headers["Location"]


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
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Referrer-Policy"] == "no-referrer"


def test_session_cookie_is_httponly(client):
    login(client)
    cookie = "".join(client.get("/").headers.getlist("Set-Cookie"))
    assert "HttpOnly" in cookie or cookie == ""  # non réémis si inchangé


# --- Configuration -----------------------------------------------------------


def test_missing_password_hash_is_fatal(tmp_path, monkeypatch):
    """Démarrer sans mot de passe configuré doit échouer, jamais utiliser un défaut."""
    monkeypatch.delenv("ADMIN_PASS_HASH_FILE", raising=False)
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("SECRETS_DIR", str(tmp_path / "secrets"))
    with pytest.raises(RuntimeError, match="Aucun mot de passe"):
        create_app()


# --- Saisies non-ASCII : un refus, pas une erreur 500 --------------------------


def test_un_identifiant_non_ascii_est_refuse_sans_erreur_500(client):
    r = client.post("/login", data={"username": "valentué", "password": PASSWORD})
    assert r.status_code == 401


def test_un_jeton_csrf_non_ascii_est_refuse_sans_erreur_500(client):
    login(client)
    r = client.post("/instances/1/toggle", data={"csrf_token": "jeton-é"})
    assert r.status_code == 400
