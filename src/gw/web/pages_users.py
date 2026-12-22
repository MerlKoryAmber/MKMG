"""Configuration → User Management (Local Users, LDAP / Active Directory) and Certificates."""

from __future__ import annotations

import secrets
from datetime import UTC, datetime
from pathlib import Path

from fastapi import APIRouter, Request
from sqlalchemy import select

from gw import rootreq
from gw.db.models_console import ConsoleUser
from gw.i18n import tr
from gw.mail import ad
from gw.settings import SettingsService
from gw.web import auth, labels, setting_forms
from gw.web.core import actor, back, form, need, render, web
from gw.web.pages_config import AD_KEYS, field_view

router = APIRouter()
MAX_PEM = 64 * 1024


def _tabs(lang: str):
    return [
        ("local", tr("Local Users", lang), "/config/users"),
        ("ldap", tr("LDAP / Active Directory", lang), "/config/users?tab=ldap"),
    ]


def _users_page(request: Request, p, tab: str, error: str = "", status: int = 200, posted=None, errors=None):
    w = web(request)
    with w.factory() as session:
        users = list(session.scalars(select(ConsoleUser).order_by(ConsoleUser.name)))
        svc = SettingsService(session)
        fields = [
            field_view(svc, k, p.language, (posted or {}).get(k),
                   labels.setting_error((errors or {}).get(k), p.language)) for k in AD_KEYS
        ]
        state = ad.state(session)
        count = ad.count(session)
        min_password = svc.get("web.password_min_length")
    secret_set = Path(w.extra.get("ad_secret_file", "/etc/mkmg/ad.secret")).exists()
    return render(
        request,
        "users.html",
        p,
        tr("User Management", p.language),
        status=status,
        tabs=_tabs(p.language),
        tab="ldap" if tab == "ldap" else "local",
        users=users,
        roles=auth.ROLES,
        fields=fields,
        editable=p.can("users"),
        edit_config=p.can("edit_config"),
        state=state,
        count=count,
        min_password=min_password,
        secret_set=secret_set,
        error=error,
    )


@router.get("/config/users")
def users_page(request: Request, tab: str = ""):
    p = need(request, "view_config")
    return _users_page(request, p, tab)


@router.post("/config/users")
async def users_action(request: Request, tab: str = ""):
    p = need(request, "view_config")
    data = await form(request, p)
    action = data.get("action", "")
    w = web(request)
    if action in ("ad_save", "ad_secret", "ad_sync"):
        need(request, "edit_config")
        with w.factory() as session:
            if action == "ad_save":
                svc = SettingsService(session)
                posted = setting_forms.collect(data, AD_KEYS, svc.get)
                errors = svc.set_many(posted, actor(p))
                if errors:
                    return _users_page(
                        request,
                        p,
                        "ldap",
                        tr("Nothing was saved: correct the marked fields.", p.language),
                        400,
                        posted,
                        errors,
                    )
                return back("/config/users?tab=ldap&ok=saved")
        if action == "ad_secret":
            if not str(data.get("password", "")):
                return back("/config/users?tab=ldap")
            try:
                rootreq.submit(w.data_dir, "ad-secret", {"password": str(data["password"])}, actor(p))
            except rootreq.RequestError as exc:
                return _users_page(request, p, "ldap", labels.error(exc, p.language), 400)
        else:
            rootreq.submit(w.data_dir, "ad-sync", {}, actor(p))
        return back("/config/users?tab=ldap&ok=requested")
    need(request, "users")
    with w.factory() as session:
        try:
            if action == "add":
                auth.add_user(
                    session,
                    str(data.get("name", "")),
                    str(data.get("role", "")),
                    str(data.get("password", "")),
                    actor(p),
                    str(data.get("comment", "")),
                )
                return back("/config/users", "added")
            name = str(data.get("name", ""))
            if action == "delete":
                if name == p.name:
                    raise auth.AuthError("you cannot delete your own account")
                auth.delete_user(session, name, actor(p))
                return back("/config/users", "deleted")
            if action == "update":
                auth.update_user(
                    session,
                    name,
                    actor(p),
                    role=data.get("role") or None,
                    enabled=data.get("enabled") == "1",
                    comment=str(data.get("comment", "")),
                    password=str(data.get("password", "")) or None,
                )
                return back("/config/users", "saved")
        except auth.AuthError as exc:
            return _users_page(request, p, "local", labels.error(exc, p.language), 400)
    return back("/config/users")


# --- certificates ------------------------------------------------------------------------------------------
def cert_info(path: Path) -> dict[str, str] | None:
    from cryptography import x509

    try:
        cert = x509.load_pem_x509_certificate(path.read_bytes())
    except (OSError, ValueError):
        return None
    try:
        names = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        names = []
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "not_after": cert.not_valid_after_utc,
        "names": ", ".join(names),
        "self_signed": cert.issuer == cert.subject,
        "expired": cert.not_valid_after_utc < datetime.now(UTC),
    }


@router.get("/config/certificates")
def certificates_page(request: Request):
    p = need(request, "view_config")
    info = cert_info(Path(web(request).data_dir) / "tls" / "console.crt")
    return render(
        request,
        "certificates.html",
        p,
        tr("Certificates", p.language),
        info=info,
        editable=p.can("edit_config"),
    )


@router.post("/config/certificates")
async def certificates_upload(request: Request):
    p = need(request, "edit_config")
    data = await form(request, p)
    w = web(request)
    blobs = []
    for key in ("cert", "key"):
        up = data.get(key)
        blob = await up.read(MAX_PEM + 1) if hasattr(up, "read") else b""
        if not blob or len(blob) > MAX_PEM or b"-----BEGIN" not in blob:
            info = cert_info(Path(w.data_dir) / "tls" / "console.crt")
            return render(
                request,
                "certificates.html",
                p,
                tr("Certificates", p.language),
                status=400,
                info=info,
                editable=True,
                error=tr("Upload a PEM certificate and its unencrypted PEM key.", p.language),
            )
        blobs.append(blob)
    name = secrets.token_hex(8)
    up_dir = Path(w.data_dir) / "tls-upload"
    up_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    (up_dir / f"{name}.crt").write_bytes(blobs[0])
    key_path = up_dir / f"{name}.key"
    key_path.write_bytes(blobs[1])
    key_path.chmod(0o600)
    rootreq.submit(w.data_dir, "certificate", {"name": name}, actor(p))
    return back("/config/certificates", "requested")
