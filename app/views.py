"""Routes de l'application."""

from __future__ import annotations

import os
from datetime import datetime
from urllib.parse import urlparse

from flask import (
    Blueprint,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    url_for,
)

from .auth import (
    change_password,
    client_ip,
    csrf_token,
    current_user,
    login_required,
    login_user,
    logout_user,
    rate_limiter,
    verify_login,
)
from .npm import NPMClient, NPMError

bp = Blueprint("views", __name__)


def _store():
    return current_app.extensions["store"]


def _service():
    return current_app.extensions["service"]


def _box():
    return current_app.extensions["box"]


def _asset_version() -> str:
    """Empreinte de cache du CSS : sa date de modification. Ajoutée à l'URL, elle
    force le navigateur à recharger la feuille de style après chaque mise à jour."""
    try:
        path = os.path.join(current_app.static_folder, "style.css")
        return str(int(os.path.getmtime(path)))
    except OSError:
        return current_app.config["VERSION"]


@bp.app_context_processor
def inject_globals() -> dict:
    return {
        "csrf_token": csrf_token,
        "current_user": current_user(),
        "version": current_app.config["VERSION"],
        "asset_version": _asset_version(),
    }


# --- Authentification --------------------------------------------------------


@bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user():
        return redirect(url_for("views.dashboard"))

    if request.method == "POST":
        ip = client_ip()
        wait = rate_limiter.blocked_for(ip)
        if wait:
            _store().log(ip, "login.blocked", detail=f"{wait}s restantes", ok=False)
            flash(
                f"Trop de tentatives. Réessayez dans {wait} secondes.", "error"
            )
            return render_template("login.html"), 429

        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if verify_login(username, password):
            rate_limiter.reset(ip)
            login_user(username)
            _store().log(username, "login.ok", detail=ip)
            target = request.args.get("next", "")
            # N'accepter qu'un chemin interne : sinon `next` devient une redirection
            # ouverte utilisable pour du hameçonnage.
            if target.startswith("/") and not target.startswith("//"):
                return redirect(target)
            return redirect(url_for("views.dashboard"))

        rate_limiter.record_failure(ip)
        _store().log(username or "(vide)", "login.fail", detail=ip, ok=False)
        flash("Identifiants incorrects.", "error")
        return render_template("login.html"), 401

    return render_template("login.html")


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    _store().log(current_user() or "?", "logout")
    logout_user()
    return redirect(url_for("views.login"))


# --- Tableau de bord ---------------------------------------------------------


@bp.route("/")
@login_required
def dashboard():
    views = _service().load_all()
    return render_template(
        "dashboard.html",
        instances=views,
        summary=_service().summarise(views),
        generated_at=datetime.now().strftime("%H:%M:%S"),
    )


@bp.route("/hosts")
@login_required
def hosts():
    views = _service().load_all()
    return render_template(
        "hosts.html",
        hosts=_service().flatten_hosts(views),
        instances=[v for v in views if v.online],
    )


# --- Instances ---------------------------------------------------------------


@bp.route("/instances")
@login_required
def instances():
    return render_template("instances.html", instances=_store().list_instances())


def _clean_base_url(raw: str) -> str:
    """Normalise et refuse tout ce qui n'est pas une URL http(s) exploitable."""
    raw = (raw or "").strip().rstrip("/")
    if not raw:
        raise ValueError("L'URL est obligatoire.")
    if not raw.startswith(("http://", "https://")):
        raw = f"http://{raw}"
    parsed = urlparse(raw)
    if not parsed.hostname:
        raise ValueError("URL invalide.")
    return raw


@bp.route("/instances/add", methods=["POST"])
@login_required
def add_instance():
    name = request.form.get("name", "").strip()
    identity = request.form.get("identity", "").strip()
    secret = request.form.get("secret", "")
    verify_tls = request.form.get("verify_tls") == "on"

    try:
        base_url = _clean_base_url(request.form.get("base_url", ""))
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect(url_for("views.instances"))

    if not (name and identity and secret):
        flash("Nom, e-mail et mot de passe sont obligatoires.", "error")
        return redirect(url_for("views.instances"))

    # On valide AVANT d'enregistrer : une instance stockée est une instance qui marche.
    client = NPMClient(base_url, identity, secret, verify_tls=verify_tls)
    try:
        client.check()
        client.verify_credentials()
    except NPMError as exc:
        _store().log(current_user() or "?", "instance.add", name, detail=str(exc), ok=False)
        flash(f"Connexion refusée : {exc}", "error")
        return redirect(url_for("views.instances"))

    try:
        _store().add_instance(
            name, base_url, identity, _box().encrypt(secret), verify_tls
        )
    except Exception:
        flash(f"Une instance nommée « {name} » existe déjà.", "error")
        return redirect(url_for("views.instances"))

    _store().log(current_user() or "?", "instance.add", name, detail=base_url)
    flash(f"Instance « {name} » ajoutée.", "ok")
    return redirect(url_for("views.instances"))


@bp.route("/instances/<int:instance_id>/toggle", methods=["POST"])
@login_required
def toggle_instance(instance_id: int):
    row = _store().get_instance(instance_id)
    if not row:
        flash("Instance introuvable.", "error")
        return redirect(url_for("views.instances"))
    new_state = not bool(row["enabled"])
    _store().update_instance(instance_id, enabled=new_state)
    _store().log(
        current_user() or "?",
        "instance.enable" if new_state else "instance.disable",
        row["name"],
    )
    return redirect(url_for("views.instances"))


@bp.route("/instances/<int:instance_id>/delete", methods=["POST"])
@login_required
def delete_instance(instance_id: int):
    row = _store().get_instance(instance_id)
    if not row:
        flash("Instance introuvable.", "error")
        return redirect(url_for("views.instances"))
    if request.form.get("confirm") != row["name"]:
        flash("Suppression annulée : le nom saisi ne correspond pas.", "error")
        return redirect(url_for("views.instances"))
    _store().delete_instance(instance_id)
    _store().log(current_user() or "?", "instance.delete", row["name"])
    flash(f"Instance « {row['name']} » supprimée.", "ok")
    return redirect(url_for("views.instances"))


# --- Proxy hosts -------------------------------------------------------------


def _with_client(instance_id: int):
    row = _store().get_instance(instance_id)
    if not row:
        return None, None
    return row, _service().client_for(row)


@bp.route("/hosts/new", methods=["POST"])
@login_required
def create_host():
    try:
        instance_id = int(request.form.get("instance_id", "0"))
    except ValueError:
        flash("Instance invalide.", "error")
        return redirect(url_for("views.hosts"))

    row, client = _with_client(instance_id)
    if not row:
        flash("Instance introuvable.", "error")
        return redirect(url_for("views.hosts"))

    domains = [d.strip() for d in request.form.get("domains", "").split(",") if d.strip()]
    forward_host = request.form.get("forward_host", "").strip()
    if not domains or not forward_host:
        flash("Domaine(s) et hôte de destination sont obligatoires.", "error")
        return redirect(url_for("views.hosts"))

    try:
        forward_port = int(request.form.get("forward_port", "80"))
        if not 1 <= forward_port <= 65535:
            raise ValueError
    except ValueError:
        flash("Port de destination invalide.", "error")
        return redirect(url_for("views.hosts"))

    payload = {
        "domain_names": domains,
        "forward_scheme": "https" if request.form.get("forward_scheme") == "https" else "http",
        "forward_host": forward_host,
        "forward_port": forward_port,
        "block_exploits": request.form.get("block_exploits") == "on",
        "caching_enabled": request.form.get("caching_enabled") == "on",
        "allow_websocket_upgrade": request.form.get("websockets") == "on",
        "access_list_id": 0,
        "certificate_id": 0,
        "ssl_forced": False,
        "http2_support": False,
        "hsts_enabled": False,
        "hsts_subdomains": False,
        "advanced_config": "",
        "locations": [],
        "meta": {},
    }

    label = ", ".join(domains)
    try:
        client.create_proxy_host(payload)
    except NPMError as exc:
        _store().log(current_user() or "?", "host.create", row["name"], label, str(exc), ok=False)
        flash(f"Création refusée : {exc}", "error")
        return redirect(url_for("views.hosts"))

    _store().log(current_user() or "?", "host.create", row["name"], label)
    flash(f"Host « {label} » créé sur {row['name']}.", "ok")
    return redirect(url_for("views.hosts"))


@bp.route("/hosts/<int:instance_id>/<int:host_id>/toggle", methods=["POST"])
@login_required
def toggle_host(instance_id: int, host_id: int):
    row, client = _with_client(instance_id)
    if not row:
        flash("Instance introuvable.", "error")
        return redirect(url_for("views.hosts"))
    enable = request.form.get("enable") == "1"
    try:
        client.set_proxy_host_enabled(host_id, enable)
    except NPMError as exc:
        _store().log(
            current_user() or "?", "host.toggle", row["name"], str(host_id), str(exc), ok=False
        )
        flash(f"Action refusée : {exc}", "error")
        return redirect(url_for("views.hosts"))

    _store().log(
        current_user() or "?",
        "host.enable" if enable else "host.disable",
        row["name"],
        str(host_id),
    )
    return redirect(url_for("views.hosts"))


@bp.route("/hosts/<int:instance_id>/<int:host_id>/delete", methods=["POST"])
@login_required
def delete_host(instance_id: int, host_id: int):
    row, client = _with_client(instance_id)
    if not row:
        flash("Instance introuvable.", "error")
        return redirect(url_for("views.hosts"))
    try:
        client.delete_proxy_host(host_id)
    except NPMError as exc:
        _store().log(
            current_user() or "?", "host.delete", row["name"], str(host_id), str(exc), ok=False
        )
        flash(f"Suppression refusée : {exc}", "error")
        return redirect(url_for("views.hosts"))

    _store().log(current_user() or "?", "host.delete", row["name"], str(host_id))
    flash("Host supprimé.", "ok")
    return redirect(url_for("views.hosts"))


@bp.route("/hosts/<int:instance_id>/<int:host_id>/ssl", methods=["POST"])
@login_required
def set_host_ssl(instance_id: int, host_id: int):
    row = _store().get_instance(instance_id)
    if not row:
        flash("Instance introuvable.", "error")
        return redirect(url_for("views.hosts"))
    try:
        certificate_id = int(request.form.get("certificate_id", "0"))
    except ValueError:
        certificate_id = 0
    try:
        _service().set_host_ssl(
            row,
            host_id,
            certificate_id,
            ssl_forced=request.form.get("ssl_forced") == "on",
            http2=request.form.get("http2") == "on",
            hsts=request.form.get("hsts") == "on",
            hsts_subdomains=request.form.get("hsts_subdomains") == "on",
        )
    except NPMError as exc:
        _store().log(
            current_user() or "?", "host.ssl", row["name"], str(host_id), str(exc), ok=False
        )
        flash(f"Modification SSL refusée : {exc}", "error")
        return redirect(url_for("views.hosts"))

    _store().log(current_user() or "?", "host.ssl", row["name"], str(host_id))
    flash("Configuration SSL mise à jour.", "ok")
    return redirect(url_for("views.hosts"))


# --- Certificats --------------------------------------------------------------


@bp.route("/certificates")
@login_required
def certificates():
    views = _service().load_all()
    return render_template(
        "certificates.html",
        certificates=_service().flatten_certificates(views),
        instances=_service().instances_online(views),
    )


@bp.route("/certificates/request", methods=["POST"])
@login_required
def request_certificate():
    try:
        instance_id = int(request.form.get("instance_id", "0"))
    except ValueError:
        flash("Instance invalide.", "error")
        return redirect(url_for("views.certificates"))

    row = _store().get_instance(instance_id)
    if not row:
        flash("Instance introuvable.", "error")
        return redirect(url_for("views.certificates"))

    domains = [d.strip() for d in request.form.get("domains", "").split(",") if d.strip()]
    email = request.form.get("email", "").strip()
    if not domains or not email:
        flash("Domaine(s) et e-mail sont obligatoires.", "error")
        return redirect(url_for("views.certificates"))
    if request.form.get("agree") != "on":
        flash("Vous devez accepter les conditions d'utilisation de Let's Encrypt.", "error")
        return redirect(url_for("views.certificates"))

    label = ", ".join(domains)
    try:
        _service().request_letsencrypt(row, domains, email)
    except NPMError as exc:
        _store().log(
            current_user() or "?", "cert.request", row["name"], label, str(exc), ok=False
        )
        flash(f"Émission refusée : {exc}", "error")
        return redirect(url_for("views.certificates"))

    _store().log(current_user() or "?", "cert.request", row["name"], label)
    flash(f"Certificat demandé pour {label} sur {row['name']}.", "ok")
    return redirect(url_for("views.certificates"))


@bp.route("/certificates/<int:instance_id>/<int:cert_id>/delete", methods=["POST"])
@login_required
def delete_certificate(instance_id: int, cert_id: int):
    row = _store().get_instance(instance_id)
    if not row:
        flash("Instance introuvable.", "error")
        return redirect(url_for("views.certificates"))
    try:
        _service().delete_certificate(row, cert_id)
    except NPMError as exc:
        _store().log(
            current_user() or "?", "cert.delete", row["name"], str(cert_id), str(exc), ok=False
        )
        flash(f"Suppression refusée : {exc}", "error")
        return redirect(url_for("views.certificates"))

    _store().log(current_user() or "?", "cert.delete", row["name"], str(cert_id))
    flash("Certificat supprimé.", "ok")
    return redirect(url_for("views.certificates"))


# --- Compte -------------------------------------------------------------------


@bp.route("/account")
@login_required
def account():
    return render_template("account.html")


@bp.route("/account/password", methods=["POST"])
@login_required
def change_password_route():
    current_pw = request.form.get("current_password", "")
    new_pw = request.form.get("new_password", "")
    confirm = request.form.get("confirm_password", "")

    if new_pw != confirm:
        flash("La confirmation ne correspond pas au nouveau mot de passe.", "error")
        return redirect(url_for("views.account"))

    try:
        change_password(current_pw, new_pw)
    except ValueError as exc:
        # Le motif est journalisé, jamais les mots de passe eux-mêmes.
        _store().log(current_user() or "?", "password.change", detail=str(exc), ok=False)
        flash(str(exc), "error")
        return redirect(url_for("views.account"))

    _store().log(current_user() or "?", "password.change")
    flash("Mot de passe modifié.", "ok")
    return redirect(url_for("views.account"))


# --- Audit et santé ----------------------------------------------------------


@bp.route("/audit")
@login_required
def audit():
    return render_template("audit.html", entries=_store().recent_audit(200))


@bp.route("/healthz")
def healthz():
    """Sonde de santé : ne révèle rien et n'exige pas d'authentification."""
    return {"status": "ok"}, 200
