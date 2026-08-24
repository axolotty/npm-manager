"""Client de l'API Nginx Proxy Manager (v2.x).

Trois contraintes ont dicté ce code :

* **Un timeout partout.** Une instance injoignable (VPN coupé, VPS éteint) ne doit
  jamais figer le tableau de bord : chaque appel est borné, et l'échec d'une
  instance n'empêche pas les autres de répondre.
* **Aucun identifiant dans les logs.** Les exceptions `requests` peuvent contenir
  l'URL et le corps de la requête ; les messages sont donc reconstruits à la main.
* **Jetons demandés à la première requête.** Le client est construit à chaque
  requête HTTP de l'application : le jeton vit le temps d'une page, pas plus.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import requests

DEFAULT_TIMEOUT = (5, 15)  # (connexion, lecture) en secondes


class NPMError(RuntimeError):
    """Erreur d'API NPM, avec un message sûr à afficher à l'utilisateur."""


@dataclass
class NPMClient:
    base_url: str
    identity: str
    secret: str = field(repr=False)  # jamais dans un repr / une trace
    verify_tls: bool = True
    timeout: tuple[int, int] = DEFAULT_TIMEOUT

    _token: str | None = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        self.base_url = self.base_url.rstrip("/")

    # --- Transport ----------------------------------------------------------

    def _url(self, path: str) -> str:
        return f"{self.base_url}{path}"

    def _request(
        self,
        method: str,
        path: str,
        *,
        auth: bool = True,
        json_body: Any = None,
        timeout: tuple[int, int] | None = None,
    ) -> Any:
        headers = {"Accept": "application/json"}
        if auth:
            headers["Authorization"] = f"Bearer {self._get_token()}"

        try:
            resp = requests.request(
                method,
                self._url(path),
                headers=headers,
                json=json_body,
                timeout=timeout or self.timeout,
                verify=self.verify_tls,
            )
        except requests.exceptions.SSLError as exc:
            raise NPMError(
                "Certificat TLS refusé — si l'instance utilise un certificat "
                "auto-signé, décochez « vérifier le certificat »."
            ) from exc
        except requests.exceptions.Timeout as exc:
            raise NPMError("Délai dépassé : instance injoignable.") from exc
        except requests.exceptions.RequestException as exc:
            # Le message brut peut contenir l'URL complète : on le remplace.
            raise NPMError(
                f"Connexion impossible ({type(exc).__name__})."
            ) from exc

        if resp.status_code in (401, 403):
            self._token = None  # force une réauthentification au prochain appel
            raise NPMError("Identifiants refusés par l'instance.")

        if not resp.ok:
            raise NPMError(self._error_message(resp))

        if not resp.content:
            return None
        try:
            return resp.json()
        except ValueError as exc:
            raise NPMError(
                f"Réponse inattendue de l'instance (HTTP {resp.status_code}, "
                "corps non-JSON) — est-ce bien un Nginx Proxy Manager ?"
            ) from exc

    @staticmethod
    def _error_message(resp: requests.Response) -> str:
        try:
            payload = resp.json()
            msg = payload.get("error", {}).get("message") or payload.get("message")
            if msg:
                return f"HTTP {resp.status_code} : {msg}"
        except ValueError:
            pass
        return f"HTTP {resp.status_code}"

    # --- Authentification ---------------------------------------------------

    def _get_token(self) -> str:
        if not self._token:
            self._token = self._authenticate()
        return self._token

    def _authenticate(self) -> str:
        payload = self._request(
            "POST",
            "/api/tokens",
            auth=False,
            json_body={"identity": self.identity, "secret": self.secret},
        )
        if not isinstance(payload, dict) or not payload.get("token"):
            raise NPMError("Authentification refusée par l'instance.")
        return payload["token"]

    def check(self) -> dict[str, Any]:
        """Ping non authentifié : confirme que c'est un NPM et donne sa version."""
        payload = self._request("GET", "/api/", auth=False)
        if not isinstance(payload, dict) or "version" not in payload:
            raise NPMError("L'URL ne répond pas comme un Nginx Proxy Manager.")
        return payload

    def verify_credentials(self) -> None:
        """Lève NPMError si les identifiants sont mauvais."""
        self._authenticate()

    # --- Lecture ------------------------------------------------------------

    def proxy_hosts(self) -> list[dict[str, Any]]:
        data = self._request(
            "GET", "/api/nginx/proxy-hosts?expand=certificate,access_list"
        )
        return data if isinstance(data, list) else []

    def certificates(self) -> list[dict[str, Any]]:
        data = self._request("GET", "/api/nginx/certificates")
        return data if isinstance(data, list) else []

    # --- Écriture -----------------------------------------------------------

    def get_proxy_host(self, host_id: int) -> dict[str, Any]:
        data = self._request("GET", f"/api/nginx/proxy-hosts/{int(host_id)}")
        return data if isinstance(data, dict) else {}

    def create_proxy_host(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/nginx/proxy-hosts", json_body=payload)

    # --- Certificats --------------------------------------------------------

    # L'émission Let's Encrypt (challenge HTTP + certbot) peut durer bien plus que
    # le timeout de lecture par défaut : on lui laisse largement le temps.
    CERT_ISSUE_TIMEOUT = (5, 120)

    def create_certificate(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request(
            "POST", "/api/nginx/certificates", json_body=payload,
            timeout=self.CERT_ISSUE_TIMEOUT,
        )

    def delete_certificate(self, cert_id: int) -> None:
        self._request("DELETE", f"/api/nginx/certificates/{int(cert_id)}")

    def update_proxy_host(self, host_id: int, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request(
            "PUT", f"/api/nginx/proxy-hosts/{int(host_id)}", json_body=payload
        )

    def delete_proxy_host(self, host_id: int) -> None:
        self._request("DELETE", f"/api/nginx/proxy-hosts/{int(host_id)}")

    def set_proxy_host_enabled(self, host_id: int, enabled: bool) -> None:
        action = "enable" if enabled else "disable"
        self._request("POST", f"/api/nginx/proxy-hosts/{int(host_id)}/{action}")
