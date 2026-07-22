"""Chiffrement des identifiants NPM stockés.

Les mots de passe NPM doivent être conservés en clair *quelque part* : les jetons
de l'API NPM expirent, et sans le mot de passe l'application ne peut plus se
réauthentifier — elle cesserait de fonctionner au bout de 24 h.

Ils sont donc chiffrés au repos (Fernet / AES-128-CBC + HMAC-SHA256) avec une clé
qui vit **hors de la base** : voler le fichier SQLite ne suffit pas à récupérer les
identifiants, il faut aussi la clé.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken


class CryptoError(RuntimeError):
    """Clé absente, illisible, ou déchiffrement impossible."""


def load_or_create_key(path: str | Path) -> bytes:
    """Charge la clé de chiffrement, ou la crée au premier démarrage.

    Le fichier est créé en 0600 dès l'ouverture (et non après écriture) : sans ça,
    la clé existerait brièvement en lecture pour tout le monde.
    """
    path = Path(path)

    if path.exists():
        key = path.read_bytes().strip()
        if not key:
            raise CryptoError(f"Clé de chiffrement vide : {path}")
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            raise CryptoError(
                f"Clé de chiffrement lisible par d'autres utilisateurs ({path}, "
                f"mode {mode:o}) — corrigez avec : chmod 600 {path}"
            )
        _validate(key, path)
        return key

    path.parent.mkdir(parents=True, exist_ok=True)
    key = Fernet.generate_key()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, key)
    finally:
        os.close(fd)
    return key


def _validate(key: bytes, path: Path) -> None:
    try:
        Fernet(key)
    except (ValueError, TypeError) as exc:
        raise CryptoError(f"Clé de chiffrement invalide dans {path}") from exc


class SecretBox:
    """Chiffre et déchiffre les identifiants. Ne journalise jamais son contenu."""

    def __init__(self, key: bytes) -> None:
        self._fernet = Fernet(key)

    def encrypt(self, plaintext: str) -> str:
        return self._fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")

    def decrypt(self, ciphertext: str) -> str:
        try:
            return self._fernet.decrypt(ciphertext.encode("ascii")).decode("utf-8")
        except (InvalidToken, ValueError) as exc:
            # Cas courant : la clé a été régénérée alors que la base existait déjà.
            raise CryptoError(
                "Déchiffrement impossible — la clé ne correspond pas aux données "
                "stockées (clé régénérée ou base restaurée d'un autre hôte ?)"
            ) from exc

    def __repr__(self) -> str:  # évite d'exposer la clé dans une trace
        return "<SecretBox>"
