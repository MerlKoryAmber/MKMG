"""Web application. Stage 1a: only ``/health``; the console arrives at stage 5."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from sqlalchemy import Engine

import gw
from gw.db import ping


def create_app(engine: Engine) -> FastAPI:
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

    return app
