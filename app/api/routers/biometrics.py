import hashlib
import pickle
import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.biometrics.pipeline import pipeline
from app.core.config import settings
from app.core.crypto import TemplateCrypto
from app.core.db import get_db
from app.core.exceptions import AppError
from app.infrastructure.cache.redis_client import redis_client
from app.infrastructure.repositories.biometric_repository import BiometricRepository
from app.schemas.biometrics import (
    BiometricsMeResponse,
    EnrollCompleteRequest,
    EnrollStartRequest,
)

router = APIRouter()

crypto = TemplateCrypto(settings.TEMPLATE_ENCRYPTION_KEY)


@router.post("/enroll/start")
def enroll_start(
    payload: EnrollStartRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    correlation_id = request.state.correlation_id
    session_id = str(uuid.uuid4())
    challenge_sequence = ["blink", "turn_right", "move_closer"]

    redis_client.setex(f"challenge:{session_id}", 180, "|".join(challenge_sequence))

    return {
        "session_id": session_id,
        "challenge_sequence": challenge_sequence,
        "expires_at": "2026-04-20T20:05:00Z",
        "correlation_id": correlation_id,
    }


@router.post("/enroll/complete")
def enroll_complete(
    payload: EnrollCompleteRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    correlation_id = request.state.correlation_id
    raw = redis_client.get(f"challenge:{payload.session_id}")

    if not raw:
        raise AppError("SESSION_EXPIRED", "Enrollment session expired", 401)

    challenge_sequence = raw.split("|")

    # stub temporário: trocar por usuário autenticado via token depois
    user_id = 1

    repo = BiometricRepository(db)

    try:
        sample = pipeline.process(payload.frames_base64, challenge_sequence)
    except ValueError as exc:
        detail = str(exc)

        if detail == "insufficient_frames":
            raise AppError("LOW_QUALITY", "Insufficient valid frames", 422)

        raise AppError("INVALID_CAPTURE", "Invalid facial capture payload", 422)

    if not sample.exactly_one_face:
        raise AppError("MULTIPLE_FACES", "Exactly one valid face is required", 422)

    if sample.quality_score < settings.FACE_QUALITY_MIN_SCORE:
        raise AppError("LOW_QUALITY", "Capture quality is insufficient", 422)

    if sample.liveness_score < settings.LIVENESS_MIN_SCORE:
        raise AppError("LIVENESS_FAILED", "Liveness validation failed", 401)

    if sample.spoof_score > settings.SPOOF_MAX_SCORE:
        raise AppError("SPOOF_DETECTED", "Spoofing signal detected", 401)

    profile = repo.get_profile_by_user_id(user_id)

    if not profile:
        profile = repo.create_profile(
            user_id=user_id,
            status=__import__("app.models.biometric", fromlist=["ProfileStatus"]).ProfileStatus.active,
        )
    else:
        repo.supersede_active_templates(profile.id)
        profile.status = __import__("app.models.biometric", fromlist=["ProfileStatus"]).ProfileStatus.active
        profile.deleted_at = None

    next_version = repo.get_next_version(profile.id)

    embedding_bytes = pickle.dumps(sample.embedding)
    embedding_encrypted = crypto.encrypt(embedding_bytes)
    embedding_hash = hashlib.sha256(embedding_bytes).hexdigest()

    landmark_signature_encrypted = None
    if sample.geometry_signature:
        landmark_signature_encrypted = crypto.encrypt(sample.geometry_signature)

    repo.create_template(
        profile_id=profile.id,
        version=next_version,
        embedding_encrypted=embedding_encrypted,
        embedding_hash=embedding_hash,
        embedding_model=settings.EMBEDDING_MODEL_NAME,
        embedding_dim=len(sample.embedding),
        landmark_signature_encrypted=landmark_signature_encrypted,
        landmark_model=settings.LANDMARK_MODEL_NAME,
        quality_score=sample.quality_score,
        liveness_policy_version="v1",
        face_geometry_version="v1",
        capture_device_info={
            "correlation_id": correlation_id,
            "frames_received": len(payload.frames_base64),
        },
        created_by_user_id=user_id,
    )

    profile.current_template_version = next_version
    profile.last_enrolled_at = datetime.utcnow()
    repo.save_profile(profile)

    db.commit()

    redis_client.delete(f"challenge:{payload.session_id}")

    return {
        "status": "enrollment_completed",
        "current_template_version": next_version,
        "quality_score": sample.quality_score,
        "liveness_score": sample.liveness_score,
        "correlation_id": correlation_id,
    }


@router.get("/me", response_model=BiometricsMeResponse)
def biometrics_me(
    request: Request,
    db: Session = Depends(get_db),
):
    correlation_id = request.state.correlation_id

    # stub temporário: trocar por usuário autenticado via token depois
    user_id = 1

    repo = BiometricRepository(db)
    profile = repo.get_profile_by_user_id(user_id)

    if not profile:
        return {
            "has_biometric": False,
            "status": None,
            "current_template_version": None,
            "last_enrolled_at": None,
            "correlation_id": correlation_id,
        }

    return {
        "has_biometric": True,
        "status": profile.status.value,
        "current_template_version": profile.current_template_version,
        "last_enrolled_at": profile.last_enrolled_at.isoformat() if profile.last_enrolled_at else None,
        "correlation_id": correlation_id,
    }


@router.delete("/me")
def biometrics_delete(
    request: Request,
    db: Session = Depends(get_db),
):
    correlation_id = request.state.correlation_id

    # stub temporário: trocar por usuário autenticado via token depois
    user_id = 1

    repo = BiometricRepository(db)
    profile = repo.get_profile_by_user_id(user_id)

    if not profile:
        raise AppError("BIOMETRIC_NOT_FOUND", "Biometric profile not found", 404)

    revoked_templates = repo.revoke_templates_by_profile_id(profile.id)
    repo.revoke_profile(profile)
    db.commit()

    return {
        "status": "revoked",
        "revoked_templates": revoked_templates,
        "correlation_id": correlation_id,
    }