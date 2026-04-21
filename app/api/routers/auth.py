import uuid

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.application.use_cases.login_face_verify import FaceVerifyUseCase
from app.application.use_cases.login_password import LoginPasswordUseCase
from app.application.use_cases.refresh_session import RefreshSessionUseCase
from app.core.config import settings
from app.core.db import get_db
from app.core.exceptions import AppError
from app.infrastructure.cache.rate_limit import RateLimiter
from app.infrastructure.cache.redis_client import redis_client
from app.schemas.auth import (
    FaceLoginStartRequest,
    FaceVerifyRequest,
    LoginPasswordRequest,
    RefreshRequest,
    TokenResponse,
)

router = APIRouter()


@router.post("/login/password", response_model=TokenResponse)
def login_password(
    payload: LoginPasswordRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    correlation_id = request.state.correlation_id
    ip = request.client.host if request.client else "unknown"
    user_agent = request.headers.get("user-agent")

    if not RateLimiter.hit(
        f"rl:ip:{ip}",
        settings.RATE_LIMIT_PER_MINUTE_IP,
    ):
        raise AppError("RATE_LIMITED", "Too many requests", 429)

    if not RateLimiter.hit(
        f"rl:user:{payload.username_or_email}",
        settings.RATE_LIMIT_PER_MINUTE_USER,
    ):
        raise AppError("RATE_LIMITED", "Too many requests", 429)

    return LoginPasswordUseCase().execute(
        db=db,
        username_or_email=payload.username_or_email,
        password=payload.password,
        correlation_id=correlation_id,
        ip_address=ip,
        user_agent=user_agent,
    )


@router.post("/login/face/start")
def login_face_start(
    payload: FaceLoginStartRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    correlation_id = request.state.correlation_id
    session_id = str(uuid.uuid4())
    challenge_sequence = ["blink", "turn_left"]

    redis_client.setex(f"challenge:{session_id}", 120, "|".join(challenge_sequence))

    return {
        "session_id": session_id,
        "challenge_sequence": challenge_sequence,
        "expires_at": "2026-04-20T20:00:00Z",
        "correlation_id": correlation_id,
    }


@router.post("/login/face/verify", response_model=TokenResponse)
def login_face_verify(
    payload: FaceVerifyRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    correlation_id = request.state.correlation_id
    raw = redis_client.get(f"challenge:{payload.session_id}")

    if not raw:
        raise AppError("SESSION_EXPIRED", "Authentication failed", 401)

    challenge_sequence = raw.split("|")

    # produção: resolver user_id por lookup/session segura
    user_id = 1

    try:
        return FaceVerifyUseCase().execute(
            db=db,
            user_id=user_id,
            challenge_sequence=challenge_sequence,
            frames_base64=payload.frames_base64,
            correlation_id=correlation_id,
        )
    except ValueError as exc:
        detail = str(exc)

        if detail == "insufficient_frames":
            raise AppError("LOW_QUALITY", "Insufficient valid frames", 422)

        raise AppError("INVALID_CAPTURE", "Invalid facial capture payload", 422)


@router.post("/refresh", response_model=TokenResponse)
def refresh_token(
    payload: RefreshRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    correlation_id = request.state.correlation_id
    ip = request.client.host if request.client else "unknown"
    user_agent = request.headers.get("user-agent")

    return RefreshSessionUseCase().execute(
        db=db,
        refresh_token=payload.refresh_token,
        correlation_id=correlation_id,
        ip_address=ip,
        user_agent=user_agent,
    )