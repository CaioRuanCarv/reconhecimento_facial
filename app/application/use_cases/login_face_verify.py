import hashlib
import pickle
import uuid
from datetime import datetime, timedelta
from sqlalchemy.orm import Session
from app.core.config import settings
from app.core.crypto import TemplateCrypto
from app.core.exceptions import AppError
from app.biometrics.pipeline import pipeline
from app.biometrics.matcher import FaceMatcher
from app.security.jwt_service import JwtService
from app.models.biometric import BiometricTemplate, TemplateStatus
from app.models.security import RefreshToken, RefreshStatus
from app.models.auth import AuthAttempt, AttemptOutcome
from app.models.audit import AuditLog

crypto = TemplateCrypto(settings.TEMPLATE_ENCRYPTION_KEY)

class FaceVerifyUseCase:
    def execute(self, db: Session, user_id: int, challenge_sequence: list[str], frames_base64: list[str], correlation_id: str):
        sample = pipeline.process(frames_base64, challenge_sequence)

        if not sample.exactly_one_face:
            raise AppError("MULTIPLE_FACES", "Authentication failed", 401)

        if sample.quality_score < settings.FACE_QUALITY_MIN_SCORE:
            raise AppError("LOW_QUALITY", "Capture quality is insufficient", 422)

        if sample.liveness_score < settings.LIVENESS_MIN_SCORE:
            raise AppError("LIVENESS_FAILED", "Authentication failed", 401)

        if sample.spoof_score > settings.SPOOF_MAX_SCORE:
            raise AppError("SPOOF_DETECTED", "Authentication failed", 401)

        template = (
            db.query(BiometricTemplate)
            .join(BiometricTemplate.profile)
            .filter(
                BiometricTemplate.template_status == TemplateStatus.active,
                BiometricTemplate.profile.has(user_id=user_id),
            )
            .order_by(BiometricTemplate.version.desc())
            .first()
        )
        if not template:
            raise AppError("NO_BIOMETRIC", "Authentication failed", 401)

        stored_embedding = pickle.loads(crypto.decrypt(template.embedding_encrypted))
        similarity = FaceMatcher.cosine_similarity(sample.embedding, stored_embedding)

        if similarity < settings.FACE_SIMILARITY_THRESHOLD:
            db.add(AuthAttempt(
                attempt_id=str(uuid.uuid4()),
                user_id=user_id,
                attempt_type="face",
                outcome=AttemptOutcome.failure,
                similarity_score=similarity,
                quality_score=sample.quality_score,
                liveness_score=sample.liveness_score,
                spoof_score=sample.spoof_score,
                threshold_used=settings.FACE_SIMILARITY_THRESHOLD,
                ip_address="0.0.0.0",
                user_agent=None,
                correlation_id=correlation_id,
            ))
            db.commit()
            raise AppError("AUTH_INVALID_CREDENTIALS", "Authentication failed", 401)

        session_id = str(uuid.uuid4())
        family_id = str(uuid.uuid4())
        access_token = JwtService.create_access_token(user_id=user_id, session_id=session_id)
        refresh_token, refresh_jti = JwtService.create_refresh_token(user_id=user_id, family_id=family_id)

        db.add(RefreshToken(
            token_id=refresh_jti,
            user_id=user_id,
            session_id=None,
            family_id=family_id,
            token_hash=hashlib.sha256(refresh_token.encode()).hexdigest(),
            status=RefreshStatus.active,
            expires_at=datetime.utcnow() + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
        ))
        db.add(AuthAttempt(
            attempt_id=str(uuid.uuid4()),
            user_id=user_id,
            attempt_type="face",
            outcome=AttemptOutcome.success,
            similarity_score=similarity,
            quality_score=sample.quality_score,
            liveness_score=sample.liveness_score,
            spoof_score=sample.spoof_score,
            threshold_used=settings.FACE_SIMILARITY_THRESHOLD,
            ip_address="0.0.0.0",
            user_agent=None,
            correlation_id=correlation_id,
        ))
        db.add(AuditLog(
            event_id=str(uuid.uuid4()),
            actor_user_id=user_id,
            target_user_id=user_id,
            event_type="auth.face.success",
            event_category="authentication",
            severity="info",
            success=True,
            message="Face authentication succeeded",
            event_metadata={"similarity": similarity},
            correlation_id=correlation_id,
        ))
        db.commit()

        return {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "bearer",
            "expires_in": settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
            "session_id": session_id,
            "correlation_id": correlation_id,
        }