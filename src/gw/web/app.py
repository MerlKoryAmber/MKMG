"""Web application: ``/health``; quarantine pages from the daily report (stage 4b). Console — stage 5."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from sqlalchemy import Engine

import gw
from gw.db import ping


def create_app(engine: Engine, vault=None) -> FastAPI:
    app = FastAPI(title="MK MG", version=gw.__version__, docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/health")
    def health() -> JSONResponse:
        db_ok = ping(engine)
        body = {
            "status": "ok" if db_ok else "degraded",
            "version": gw.__version__,
            "component": "web",
            "db": "ok" if db_ok else "error",
        }
        return JSONResponse(body, status_code=200 if db_ok else 503)

    if vault is not None:
        from sqlalchemy.orm import sessionmaker

        from gw.web.quarantine import router

        app.include_router(router(sessionmaker(bind=engine, expire_on_commit=False), vault))
    return app
