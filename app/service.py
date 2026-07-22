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

    def client_for(self, row: dict[str, Any]) -> NPMClient:
        return NPMClient(
            base_url=row["base_url"],
            identity=row["identity"],
            secret=self.box.decrypt(row["secret_enc"]),
            verify_tls=bool(row["verify_tls"]),
        )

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
                        "ssl_forced": bool(host.get("ssl_forced")),
                    }
                )
        rows.sort(key=lambda r: (r["domains"][0] if r["domains"] else "", r["instance"]))
        return rows
