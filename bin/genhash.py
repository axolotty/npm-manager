#!/usr/bin/env python3
"""Génère le hash du mot de passe administrateur.

    python3 bin/genhash.py > secrets/admin_pass_hash
    chmod 600 secrets/admin_pass_hash

Le hash sort sur stdout ; le mot de passe n'est ni affiché ni journalisé.

Le hash contient des « $ » : ne le passez JAMAIS par `env_file`, Docker Compose
les interpolerait et amputerait le sel silencieusement. Utilisez le fichier, via
ADMIN_PASS_HASH_FILE.
"""

import getpass
import sys

from werkzeug.security import generate_password_hash

MIN_LENGTH = 12


def main() -> int:
    pwd = getpass.getpass("Mot de passe administrateur : ")
    if len(pwd) < MIN_LENGTH:
        print(f"Trop court : {MIN_LENGTH} caractères minimum.", file=sys.stderr)
        return 1
    if pwd != getpass.getpass("Confirmation : "):
        print("Les deux saisies diffèrent.", file=sys.stderr)
        return 1
    print(generate_password_hash(pwd, method="scrypt"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
