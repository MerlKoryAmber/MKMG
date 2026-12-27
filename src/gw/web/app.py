"""Web application.

* ``mkmg-web`` (127.0.0.1:8600, HTTP): ``/health`` for the CLI and install, quarantine link pages.
* ``mkmg-console`` (port 8006, HTTPS; ADR-0013): the console with the menu, the quarantine portal
  for mailbox owners, the same quarantine link pages.
"""

from __future__ import annotations

from importlib import resources

from fastapi import FastAPI, Request
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import Engine
from sqlalchemy.orm import sessionmaker
from starlette.exceptions import HTTPException

import gw
from gw.db import ping


def create_app(
    engine: Engine,
    vault=None,
    console: bool = False,
    data_dir: str = "/var/lib/mkmg",
    secure_cookies: bool = False,
    **extra,
) -> FastAPI:
    app = FastAPI(title="MK MG", version=gw.__version__, docs_url=None, redoc_url=None, openapi_url=None)
    factory = sessionmaker(bind=engine, expire_on_commit=False)

    @app.get("/health")
    def health() -> JSONResponse:
        db_ok = ping(engine)
        body = {
            "status": "ok" if db_ok else "degraded",
            "component": "console" if console else "web",
            "db": "ok" if db_ok else "error",
        }
        if not console:  # loopback only; the console's port is seen by others: no version for them
            body["version"] = gw.__version__
        return JSONResponse(body, status_code=200 if db_ok else 503)

    _headers(app)

    static = resources.files("gw.web") / "static"
    app.mount("/static", StaticFiles(directory=str(static)), name="static")

    @app.get("/favicon.ico")  # for what has no link to it: pictures, pages of the letters' links
    def favicon() -> FileResponse:
        return FileResponse(str(static / "favicon.ico"), headers={"Cache-Control": "public, max-age=86400"})

    if vault is not None:
        from gw.web.quarantine import router

        app.include_router(router(factory, vault))
    if console:
        _console(app, factory, vault, data_dir, secure_cookies, extra)
    return app


def _headers(app: FastAPI) -> None:
    """For the console and for the pages of the links alike."""

    @app.middleware("http")
    async def _add(request: Request, call_next):
        resp = await call_next(request)
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "same-origin")
        resp.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; "
            "form-action 'self'; frame-ancestors 'none'",
        )
        if request.url.path not in ("/health",) and not request.url.path.startswith("/static/"):
            resp.headers.setdefault("Cache-Control", "no-store")
        elif request.url.path.startswith("/static/") and resp.status_code in (200, 304):
            # kept fonts and styles: without it a page is first drawn in another font and then moves
            kept = ("max-age=31536000, immutable" if "v" in request.query_params
                    else "max-age=2592000" if request.url.path.endswith((".ttf", ".jpg", ".png", ".webp"))
                    else "no-cache")
            resp.headers.setdefault("Cache-Control", kept)
        return resp


def _console(app: FastAPI, factory, vault, data_dir: str, secure_cookies: bool, extra: dict) -> None:
    from gw.i18n import tr
    from gw.web import (
        api,
        pages_actions,
        pages_admin,
        pages_api,
        pages_backup,
        pages_config,
        pages_filter,
        pages_guide,
        pages_kam,
        pages_letters,
        pages_link,
        pages_model,
        pages_network,
        pages_objects,
        pages_portal,
        pages_quarantine,
        pages_second,
        pages_session,
        pages_stats,
        pages_syslog,
        pages_terminal,
        pages_transfer,
        pages_users,
    )
    from gw.web.core import (
        Forbidden,
        LoginRequired,
        StaleForm,
        Web,
        _lang_of,
        page_of,
        principal,
        render,
        web,
    )

    run = extra.pop("run", None)
    app.state.web = Web(
        factory=factory,
        vault=vault,
        data_dir=data_dir,
        secure_cookies=secure_cookies,
        extra=extra,
        **({"run": run} if run else {}),
    )

    app.add_exception_handler(api.ApiError, api.answer)

    @app.exception_handler(HTTPException)
    async def _http(request: Request, exc: HTTPException):
        if request.url.path.startswith(api.ROOT):
            return api.wrong_path(request, exc)
        page = exc.status_code == 404 and not request.url.path.startswith("/static/")
        if page and "text/html" in request.headers.get("accept", ""):
            p = principal(request)
            lang = p.language if p else _lang_of(request, web(request))
            return render(request, "message.html", p, tr("Page not found", lang), status=404,
                          text=tr("There is no such page. Check the address or choose a section in the menu.",
                                  lang))
        return await http_exception_handler(request, exc)

    @app.exception_handler(LoginRequired)
    def _login(request: Request, exc: LoginRequired):
        target = "/portal/login" if exc.portal else f"/login?next={page_of(request)}"
        return RedirectResponse(target, status_code=303)

    @app.exception_handler(StaleForm)
    def _stale(request: Request, _exc: StaleForm):
        p = principal(request)
        lang = p.language if p else _lang_of(request, web(request))
        return render(request, "message.html", p, tr("Page out of date", lang), status=403,
                      text=tr("This form is out of date or was opened in another sign-in. "
                              "Reload the page and try again.", lang))

    @app.exception_handler(Forbidden)
    def _forbidden(request: Request, _exc: Forbidden):
        p = principal(request)
        lang = p.language if p else "en"
        return render(
            request,
            "message.html",
            p,
            tr("Not allowed", lang),
            status=403,
            text=tr("Your role does not allow this page or action.", lang),
        )

    for module in (
        api,
        pages_api,
        pages_session,
        pages_second,
        pages_link,
        pages_portal,
        pages_filter,
        pages_actions,
        pages_objects,
        pages_network,
        pages_backup,
        pages_syslog,
        pages_config,
        pages_kam,
        pages_letters,
        pages_model,
        pages_users,
        pages_transfer,
        pages_admin,
        pages_terminal,
        pages_quarantine,
        pages_stats,
        pages_guide,
    ):
        app.include_router(module.router)
