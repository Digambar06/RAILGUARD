"""RAILGUARD FastAPI application entry point."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app.api.routes import router as api_router
from app.core.config import BASE_DIR, get_settings
from app.db.session import Base, SessionLocal, engine
import app.models  # noqa: F401
from app.services.key_service import sync_signing_keys_metadata
from app.services.seed_service import seed_sample_data, seed_users

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger("railguard")

STATIC_DIR = BASE_DIR / "app" / "static"
TEMPLATES_DIR = BASE_DIR / "app" / "templates"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    # Ensure schema exists for local dev/tests; in production prefer `alembic upgrade head`
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        active_key = sync_signing_keys_metadata(db)
        users = seed_users(db)
        if settings.is_development and settings.railguard_seed_demo:
            seed_sample_data(db, users)
        logger.info(
            "RAILGUARD ready | env=%s | issuer=%s | active_key_id=%s | fp=%s",
            settings.railguard_env,
            settings.railguard_issuer,
            active_key.key_id,
            active_key.fingerprint,
        )
    finally:
        db.close()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="RAILGUARD API",
        description=(
            "Railway Secure Ticket Authentication and Anti-Counterfeit System "
            "(Student Innovation Prototype — NOT an official Indian Railways system)."
        ),
        version="1.0.0",
        docs_url="/api/docs",
        redoc_url="/api/redoc",
        openapi_url="/api/openapi.json",
        lifespan=lifespan,
    )

    if settings.allowed_origins_list:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.allowed_origins_list,
            allow_credentials=True,
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=["Content-Type", "X-CSRF-Token"],
        )

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(self), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "img-src 'self' data: blob:; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self' 'unsafe-inline'; "
            "connect-src 'self'; "
            "font-src 'self' data:; "
            "worker-src 'self'; "
            "manifest-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self';"
        )
        if settings.is_production:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    app.include_router(api_router)
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    async def index_page(request: Request):
        return templates.TemplateResponse(
            request=request,
            name="index.html",
            context={
                "app_name": settings.railguard_app_name,
                "environment": settings.railguard_env,
                "demo_enabled": settings.is_development and settings.railguard_seed_demo,
            },
        )

    @app.get("/sw.js", include_in_schema=False)
    async def service_worker():
        sw_path = STATIC_DIR / "sw.js"
        return FileResponse(
            path=str(sw_path),
            media_type="application/javascript",
            headers={"Service-Worker-Allowed": "/", "Cache-Control": "no-cache"},
        )

    @app.get("/manifest.webmanifest", include_in_schema=False)
    async def web_manifest():
        manifest_path = STATIC_DIR / "manifest.webmanifest"
        return FileResponse(
            path=str(manifest_path),
            media_type="application/manifest+json",
            headers={"Cache-Control": "no-cache"},
        )

    @app.exception_handler(404)
    async def custom_404(request: Request, _exc):
        if request.url.path.startswith("/api/"):
            return JSONResponse(status_code=404, content={"detail": "API endpoint not found."})
        return templates.TemplateResponse(
            request=request,
            name="index.html",
            context={
                "app_name": settings.railguard_app_name,
                "environment": settings.railguard_env,
                "demo_enabled": settings.is_development and settings.railguard_seed_demo,
            },
            status_code=200,
        )

    return app


app = create_app()
