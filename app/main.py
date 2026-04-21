from fastapi import FastAPI
from app.api.routers import auth, biometrics, health
from app.core.config import settings
from app.core.logging import configure_logging
from app.core.middleware import CorrelationIdMiddleware
from app.core.exceptions import register_exception_handlers

configure_logging()

app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
)

app.add_middleware(CorrelationIdMiddleware)
register_exception_handlers(app)

app.include_router(health.router, tags=["health"])
app.include_router(auth.router, prefix="/auth", tags=["auth"])
app.include_router(biometrics.router, prefix="/biometrics", tags=["biometrics"])