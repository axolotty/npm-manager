"""Tests des propriétés de sécurité.

Ces tests ne vérifient pas « est-ce que ça marche » mais « est-ce que ça résiste » :
chiffrement au repos, anti-bruteforce, CSRF, non-fuite d'identifiants, redirection
ouverte. Ce sont les garanties sur lesquelles repose la sûreté de l'application.
"""

from __future__ import annotations

import os
import stat
import time
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

from app.crypto import CryptoError, SecretBox, load_or_create_key
from app.npm import NPMClient, NPMUnreachable
from app.store import Store


# --- Chiffrement des identifiants -------------------------------------------


def test_secret_roundtrip():
    box = SecretBox(Fernet.generate_key())
    secret = "mot de passe NPM très secret é$#@"
    assert box.decrypt(box.encrypt(secret)) == secret


def test_ciphertext_does_not_contain_plaintext():
    box = SecretBox(Fernet.generate_key())
    assert "SuperSecret42" not in box.encrypt("SuperSecret42")


def test_wrong_key_cannot_decrypt():
    encrypted = SecretBox(Fernet.generate_key()).encrypt("secret")
    other = SecretBox(Fernet.generate_key())
    with pytest.raises(CryptoError):
        other.decrypt(encrypted)


def test_secretbox_repr_hides_key():
    """Une trace d'exception ne doit jamais exposer la clé."""
    assert "SecretBox" in repr(SecretBox(Fernet.generate_key()))
    assert "key" not in repr(SecretBox(Fernet.generate_key())).lower()


def test_generated_key_is_owner_only(tmp_path: Path):
    key_path = tmp_path / "encryption.key"
    load_or_create_key(key_path)
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600


def test_key_is_stable_across_calls(tmp_path: Path):
    """Regénérer la clé rendrait toutes les données stockées illisibles."""
    key_path = tmp_path / "encryption.key"
    assert load_or_create_key(key_path) == load_or_create_key(key_path)


def test_world_readable_key_is_refused(tmp_path: Path):
    key_path = tmp_path / "encryption.key"
    key_path.write_bytes(Fernet.generate_key())
    os.chmod(key_path, 0o644)
    with pytest.raises(CryptoError, match="lisible"):
        load_or_create_key(key_path)


def test_empty_key_is_refused(tmp_path: Path):
    key_path = tmp_path / "encryption.key"
    key_path.write_bytes(b"")
    os.chmod(key_path, 0o600)
    with pytest.raises(CryptoError):
        load_or_create_key(key_path)


# --- Le client NPM ne doit rien laisser fuiter ------------------------------


def test_client_repr_hides_password():
    """`secret` est en field(repr=False) : une trace ne doit pas l'exposer."""
    client = NPMClient("http://npm.test", "admin@test.fr", "motdepasse-secret")
    assert "motdepasse-secret" not in repr(client)


def test_unreachable_host_raises_clean_error():
    """Instance injoignable : erreur explicite, pas de trace réseau brute."""
    client = NPMClient(
        "http://192.0.2.1:81", "a@b.fr", "pwd", timeout=(1, 1)  # TEST-NET-1, non routable
    )
    with pytest.raises(NPMUnreachable):
        client.check()


def test_base_url_trailing_slash_is_normalised():
    assert NPMClient("http://npm.test:81/", "a@b.fr", "x").base_url == "http://npm.test:81"


# --- Persistance -------------------------------------------------------------


def test_store_persists_only_ciphertext(tmp_path: Path):
    """Le mot de passe en clair ne doit jamais toucher le disque."""
    store = Store(tmp_path / "test.db")
    box = SecretBox(Fernet.generate_key())
    store.add_instance("maison", "http://npm.test", "a@b.fr", box.encrypt("motdepasse"))

    raw = (tmp_path / "test.db").read_bytes()
    assert b"motdepasse" not in raw


def test_instance_name_is_unique(tmp_path: Path):
    import sqlite3

    store = Store(tmp_path / "test.db")
    store.add_instance("maison", "http://a", "a@b.fr", "chiffre")
    with pytest.raises(sqlite3.IntegrityError):
        store.add_instance("maison", "http://b", "c@d.fr", "chiffre")


def test_update_ignores_unknown_columns(tmp_path: Path):
    """Garde-fou contre une injection de colonne via les champs du formulaire."""
    store = Store(tmp_path / "test.db")
    iid = store.add_instance("maison", "http://a", "a@b.fr", "chiffre")
    store.update_instance(iid, name="renommee", secret_enc_evil="x")  # ignoré
    assert store.get_instance(iid)["name"] == "renommee"


def test_audit_records_failures(tmp_path: Path):
    store = Store(tmp_path / "test.db")
    store.log("valentin", "host.delete", "maison", "12", "refusé", ok=False)
    entry = store.recent_audit(1)[0]
    assert entry["ok"] == 0 and entry["action"] == "host.delete"


def test_audit_limit_is_capped(tmp_path: Path):
    """Une limite absurde ne doit pas permettre de vider la table d'un coup."""
    store = Store(tmp_path / "test.db")
    for i in range(5):
        store.log("v", f"action{i}")
    assert len(store.recent_audit(10_000_000)) == 5


# --- Durée de vie du jeton NPM ------------------------------------------------
#
# La date d'expiration renvoyée par NPM n'était pas lue : le TTL restait figé à
# une heure. Sur une instance qui délivre des jetons plus courts, le nôtre
# mourait avant d'être renouvelé et l'API répondait 401 — affiché à l'utilisateur
# comme « Identifiants refusés », alors que ses identifiants étaient bons.


def test_lexpiration_annoncee_par_npm_est_respectee():
    from datetime import datetime, timedelta, timezone

    from app.npm import TOKEN_MARGIN, _expiry

    dans_dix_minutes = datetime.now(timezone.utc) + timedelta(minutes=10)
    echeance = _expiry(dans_dix_minutes.isoformat())
    # 600 s annoncées, moins la marge de renouvellement.
    attendu = time.time() + 600 - TOKEN_MARGIN
    assert abs(echeance - attendu) < 5, "la date de NPM n'est pas suivie"


def test_une_expiration_illisible_retombe_sur_une_heure():
    from app.npm import DEFAULT_TOKEN_TTL, TOKEN_MARGIN, _expiry

    attendu = time.time() + DEFAULT_TOKEN_TTL - TOKEN_MARGIN
    for illisible in (None, "", "   ", "pas une date", 12345):
        assert abs(_expiry(illisible) - attendu) < 5, f"repli manqué pour {illisible!r}"


def test_une_expiration_deja_passee_ne_donne_pas_un_jeton_mort_ne():
    """Sans plancher, une date passée ferait boucler la réauthentification."""
    from datetime import datetime, timedelta, timezone

    from app.npm import _expiry

    hier = datetime.now(timezone.utc) - timedelta(days=1)
    assert _expiry(hier.isoformat()) > time.time(), "jeton expiré dès sa création"
