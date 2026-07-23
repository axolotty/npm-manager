"""Couche métier : interroge les instances en parallèle et agrège les résultats."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .crypto import SecretBox
from .npm import NPMClient, NPMError
from .store import Store

MAX_WORKERS = 8
CERT_WARN_DAYS = 21


@dataclass
class InstanceView:
    """État d'une instance tel qu'affiché — l'échec est une donnée, pas une exception."""

    id: int
    name: str
    base_url: str
    enabled: bool
    online: bool = False
    error: str | None = None
    version: str | None = None
    hosts: list[dict[str, Any]] = field(default_factory=list)
    certificates: list[dict[str, Any]] = field(default_factory=list)

    @property
    def host_count(self) -> int:
        return len(self.hosts)

    @property
    def cert_count(self) -> int:
        return len(self.certificates)

    @property
    def soonest_expiry_days(self) -> int | None:
        days = [d for d in (_days_until(c.get("expires_on")) for c in self.certificates)
                if d is not None]
        return min(days) if days else None


def _cert_label(cert: dict[str, Any]) -> str:
    """Nom lisible d'un certificat pour un menu déroulant."""
    domains = cert.get("domain_names") or []
    name = cert.get("nice_name") or (domains[0] if domains else f"#{cert.get('id')}")
    extra = f" (+{len(domains) - 1})" if len(domains) > 1 else ""
    return f"{name}{extra}"


def _days_until(iso_date: str | None) -> int | None:
    if not iso_date:
        return None
    try:
        value = str(iso_date).replace("Z", "+00:00")
        expiry = datetime.fromisoformat(value)
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None
    return (expiry - datetime.now(timezone.utc)).days


class NPMService:
    def __init__(self, store: Store, box: SecretBox) -> None:
        self.store = store
        self.box = box

    # Champs modifiables d'un proxy host : on relit le host puis on réécrit ce
    # sous-ensemble en changeant le SSL, sans perdre le reste de sa configuration.
    _HOST_WRITABLE = (
        "domain_names", "forward_scheme", "forward_host", "forward_port",
        "access_list_id", "certificate_id", "ssl_forced", "caching_enabled",
        "block_exploits", "advanced_config", "meta", "allow_websocket_upgrade",
        "http2_support", "hsts_enabled", "hsts_subdomains", "locations",
    )

    def client_for(self, row: dict[str, Any]) -> NPMClient:
        return NPMClient(
            base_url=row["base_url"],
            identity=row["identity"],
            secret=self.box.decrypt(row["secret_enc"]),
            verify_tls=bool(row["verify_tls"]),
        )

    # --- Certificats --------------------------------------------------------

    def request_letsencrypt(
        self, row: dict[str, Any], domains: list[str], email: str
    ) -> dict[str, Any]:
        """Demande un certificat Let's Encrypt (challenge HTTP) pour des domaines."""
        return self.client_for(row).create_certificate(
            {
                "provider": "letsencrypt",
                "domain_names": domains,
                "meta": {
                    "letsencrypt_email": email,
                    "letsencrypt_agree": True,
                    "dns_challenge": False,
                },
            }
        )

    def delete_certificate(self, row: dict[str, Any], cert_id: int) -> None:
        self.client_for(row).delete_certificate(cert_id)

    def set_host_ssl(
        self,
        row: dict[str, Any],
        host_id: int,
        certificate_id: int,
        *,
        ssl_forced: bool,
        http2: bool,
        hsts: bool,
        hsts_subdomains: bool,
    ) -> dict[str, Any]:
        """Assigne (ou retire) un certificat à un host et règle les options TLS.

        On relit le host et on ne réécrit que ses champs modifiables : NPM reçoit un
        objet complet et cohérent, sans qu'on ait à connaître toute sa config.
        """
        client = self.client_for(row)
        current = client.get_proxy_host(host_id)
        payload = {k: current[k] for k in self._HOST_WRITABLE if k in current}

        cert = int(certificate_id) if certificate_id else 0
        has_cert = cert != 0
        payload["certificate_id"] = cert
        # Sans certificat, aucune de ces options n'a de sens : on les force à faux.
        payload["ssl_forced"] = bool(ssl_forced) and has_cert
        payload["http2_support"] = bool(http2) and has_cert
        payload["hsts_enabled"] = bool(hsts) and has_cert
        payload["hsts_subdomains"] = bool(hsts_subdomains) and has_cert and bool(hsts)
        return client.update_proxy_host(host_id, payload)

    def _load_one(self, row: dict[str, Any]) -> InstanceView:
        view = InstanceView(
            id=row["id"],
            name=row["name"],
            base_url=row["base_url"],
            enabled=bool(row["enabled"]),
        )
        if not view.enabled:
            return view

        try:
            client = self.client_for(row)
            status = client.check()
            version = status.get("version", {})
            view.version = ".".join(
                str(version.get(k, "?")) for k in ("major", "minor", "revision")
            )
            view.hosts = client.proxy_hosts()
            view.certificates = client.certificates()
            view.online = True
        except NPMError as exc:
            view.error = str(exc)
        except Exception as exc:  # une instance ne doit jamais casser la page
            view.error = f"Erreur inattendue ({type(exc).__name__})"
        return view

    def load_all(self) -> list[InstanceView]:
        """Interroge toutes les instances en parallèle. Une panne n'en bloque aucune autre."""
        rows = self.store.list_instances()
        if not rows:
            return []
        workers = min(MAX_WORKERS, len(rows))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            return list(pool.map(self._load_one, rows))

    # --- Agrégats pour le tableau de bord -----------------------------------

    @staticmethod
    def summarise(views: list[InstanceView]) -> dict[str, Any]:
        online = [v for v in views if v.online]
        expiring = [
            {
                "instance": v.name,
                "domains": ", ".join(c.get("domain_names") or []) or "(sans nom)",
                "days": _days_until(c.get("expires_on")),
            }
            for v in online
            for c in v.certificates
            if (_days_until(c.get("expires_on")) or 999) <= CERT_WARN_DAYS
        ]
        expiring.sort(key=lambda e: e["days"] if e["days"] is not None else 999)
        return {
            "instances": len(views),
            "online": len(online),
            "offline": [v for v in views if v.enabled and not v.online],
            "hosts": sum(v.host_count for v in online),
            "certificates": sum(v.cert_count for v in online),
            "expiring": expiring,
        }

    @staticmethod
    def flatten_hosts(views: list[InstanceView]) -> list[dict[str, Any]]:
        """Tous les proxy hosts, toutes instances confondues, prêts à afficher."""
        rows = []
        for view in views:
            # Certificats disponibles sur cette instance, pour le menu d'assignation.
            certs = [
                {"id": c.get("id"), "label": _cert_label(c)}
                for c in view.certificates
            ]
            for host in view.hosts:
                rows.append(
                    {
                        "instance_id": view.id,
                        "instance": view.name,
                        "id": host.get("id"),
                        "domains": host.get("domain_names") or [],
                        "forward": "{}://{}:{}".format(
                            host.get("forward_scheme", "http"),
                            host.get("forward_host", "?"),
                            host.get("forward_port", "?"),
                        ),
                        "enabled": bool(host.get("enabled")),
                        "ssl": bool(host.get("certificate_id")),
                        "cert_id": host.get("certificate_id") or 0,
                        "ssl_forced": bool(host.get("ssl_forced")),
                        "http2": bool(host.get("http2_support")),
                        "hsts": bool(host.get("hsts_enabled")),
                        "hsts_subdomains": bool(host.get("hsts_subdomains")),
                        "certs": certs,
                    }
                )
        rows.sort(key=lambda r: (r["domains"][0] if r["domains"] else "", r["instance"]))
        return rows

    @staticmethod
    def flatten_certificates(views: list[InstanceView]) -> list[dict[str, Any]]:
        """Tous les certificats, toutes instances confondues, prêts à afficher."""
        rows = []
        for view in views:
            if not view.online:
                continue
            for cert in view.certificates:
                rows.append(
                    {
                        "instance_id": view.id,
                        "instance": view.name,
                        "id": cert.get("id"),
                        "provider": cert.get("provider") or "?",
                        "domains": cert.get("domain_names") or [],
                        "expires_on": cert.get("expires_on"),
                        "days": _days_until(cert.get("expires_on")),
                    }
                )
        rows.sort(key=lambda r: (r["days"] if r["days"] is not None else 99999))
        return rows

    @staticmethod
    def instances_online(views: list[InstanceView]) -> list[InstanceView]:
        return [v for v in views if v.online]
