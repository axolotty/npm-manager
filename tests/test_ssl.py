"""Gestion SSL / certificats (couche service), sans réseau."""

from __future__ import annotations

from app.service import InstanceView, NPMService, _cert_label


class _FakeClient:
    """Client NPM factice qui capture le payload du PUT."""

    def __init__(self, host: dict) -> None:
        self._host = host
        self.put_payload: dict | None = None

    def get_proxy_host(self, host_id: int) -> dict:
        return dict(self._host)

    def update_proxy_host(self, host_id: int, payload: dict) -> dict:
        self.put_payload = payload
        return payload


BASE_HOST = {
    "id": 5, "domain_names": ["a.test"], "forward_scheme": "http",
    "forward_host": "10.0.0.5", "forward_port": 8080, "access_list_id": 0,
    "certificate_id": 0, "ssl_forced": False, "caching_enabled": False,
    "block_exploits": True, "advanced_config": "", "meta": {},
    "allow_websocket_upgrade": True, "http2_support": False,
    "hsts_enabled": False, "hsts_subdomains": False, "locations": [],
    # Champs non modifiables : ne doivent PAS être renvoyés dans le PUT.
    "enabled": True, "owner_user_id": 1, "created_on": "hier",
}


def _service_with_fake(host: dict):
    svc = NPMService.__new__(NPMService)  # sans store ni box : on n'en a pas besoin
    fake = _FakeClient(host)
    svc.client_for = lambda row: fake  # type: ignore[method-assign]
    return svc, fake


def test_cert_label_single_domain():
    assert _cert_label({"id": 1, "domain_names": ["x.test"]}) == "x.test"


def test_cert_label_multi_domain():
    assert _cert_label({"id": 1, "domain_names": ["x.test", "y.test"]}) == "x.test (+1)"


def test_set_host_ssl_assigns_certificate_and_forces():
    svc, fake = _service_with_fake(BASE_HOST)
    svc.set_host_ssl({}, 5, 9, ssl_forced=True, http2=True, hsts=True, hsts_subdomains=True)
    p = fake.put_payload
    assert p["certificate_id"] == 9
    assert p["ssl_forced"] and p["http2_support"] and p["hsts_enabled"] and p["hsts_subdomains"]
    # La config existante du host est préservée…
    assert p["forward_host"] == "10.0.0.5" and p["block_exploits"] is True
    # …et les champs non modifiables ne repartent pas.
    assert "owner_user_id" not in p and "enabled" not in p and "created_on" not in p


def test_set_host_ssl_without_cert_forces_options_off():
    svc, fake = _service_with_fake(BASE_HOST)
    # certificate 0 = aucun certificat : toute option TLS doit retomber à faux.
    svc.set_host_ssl({}, 5, 0, ssl_forced=True, http2=True, hsts=True, hsts_subdomains=True)
    p = fake.put_payload
    assert p["certificate_id"] == 0
    assert not p["ssl_forced"] and not p["http2_support"]
    assert not p["hsts_enabled"] and not p["hsts_subdomains"]


def test_set_host_ssl_hsts_subdomains_requires_hsts():
    svc, fake = _service_with_fake(BASE_HOST)
    svc.set_host_ssl({}, 5, 9, ssl_forced=True, http2=False, hsts=False, hsts_subdomains=True)
    # HSTS désactivé : les sous-domaines HSTS ne peuvent pas être actifs.
    assert fake.put_payload["hsts_enabled"] is False
    assert fake.put_payload["hsts_subdomains"] is False


def test_flatten_certificates_sorted_by_expiry():
    v = InstanceView(id=1, name="i", base_url="http://x", enabled=True, online=True)
    v.certificates = [
        {"id": 1, "provider": "letsencrypt", "domain_names": ["a"], "expires_on": "2999-01-01T00:00:00Z"},
        {"id": 2, "provider": "letsencrypt", "domain_names": ["b"], "expires_on": "2000-01-01T00:00:00Z"},
    ]
    rows = NPMService.flatten_certificates([v])
    assert [r["id"] for r in rows] == [2, 1]  # expiration la plus proche en premier
    assert rows[0]["instance"] == "i"


def test_flatten_certificates_skips_offline_instances():
    offline = InstanceView(id=2, name="off", base_url="http://y", enabled=True, online=False)
    offline.certificates = [{"id": 9, "domain_names": ["z"], "expires_on": None}]
    assert NPMService.flatten_certificates([offline]) == []
