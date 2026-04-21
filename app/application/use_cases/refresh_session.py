import uuid
from datetime import datetime, timedelta

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.exceptions import AppError
from app.infrastructure.repositories.auth_repository import AuthRepository
from app.infrastructure.repositories.user_repository import UserRepository
from app.models.audit import AuditLog
from app.models.auth import AuthAttempt, AttemptOutcome
from app.models.security import RefreshStatus
from app.models.user import UserStatus
from app.security.jwt_service import JwtService


class RefreshSessionUseCase:
    def execute(
        self,
        *,
        db: Session,
        refresh_token: str,
        correlation_id: str,
        ip_address: str,
        user_agent: str | None,
    ) -> dict:
        auth_repo = AuthRepository(db)
        user_repo = UserRepository(db)

        try:
            payload = JwtService.decode_token(refresh_token)
        except Exception:
            db.add(
                AuditLog(
                    event_id=str(uuid.uuid4()),
                    actor_user_id=None,
                    target_user_id=None,
                    event_type="auth.refresh.invalid_token",
                    event_category="authentication",
                    severity="warn",
                    success=False,
                    message="Refresh token decode failed",
                    event_metadata={"reason": "decode_failed"},
                    ip_address=ip_address,
                    user_agent=user_agent,
                    correlation_id=correlation_id,
                )
            )
            db.commit()
            raise AppError("INVALID_REFRESH_TOKEN", "Invalid refresh token", 401)

        if payload.get("type") != "refresh":
            db.add(
                AuditLog(
                    event_id=str(uuid.uuid4()),
                    actor_user_id=None,
                    target_user_id=None,
                    event_type="auth.refresh.invalid_type",
                    event_category="authentication",
                    severity="warn",
                    success=False,
                    message="Refresh token has invalid type",
                    event_metadata={"token_type": payload.get("type")},
                    ip_address=ip_address,
                    user_agent=user_agent,
                    correlation_id=correlation_id,
                )
            )
            db.commit()
            raise AppError("INVALID_REFRESH_TOKEN", "Invalid refresh token", 401)

        token_jti = payload.get("jti")
        family_id = payload.get("fid")
        user_sub = payload.get("sub")

        if not token_jti or not family_id or not user_sub:
            db.add(
                AuditLog(
                    event_id=str(uuid.uuid4()),
                    actor_user_id=None,
                    target_user_id=None,
                    event_type="auth.refresh.invalid_payload",
                    event_category="authentication",
                    severity="warn",
                    success=False,
                    message="Refresh token payload is incomplete",
                    event_metadata={"payload_keys": list(payload.keys())},
                    ip_address=ip_address,
                    user_agent=user_agent,
                    correlation_id=correlation_id,
                )
            )
            db.commit()
            raise AppError("INVALID_REFRESH_TOKEN", "Invalid refresh token", 401)

        stored_token = auth_repo.get_refresh_token_by_hash(refresh_token)
        if not stored_token:
            db.add(
                AuditLog(
                    event_id=str(uuid.uuid4()),
                    actor_user_id=None,
                    target_user_id=None,
                    event_type="auth.refresh.unknown_token",
                    event_category="authentication",
                    severity="warn",
                    success=False,
                    message="Refresh token was not found in persistence",
                    event_metadata={"token_jti": token_jti, "family_id": family_id},
                    ip_address=ip_address,
                    user_agent=user_agent,
                    correlation_id=correlation_id,
                )
            )
            db.commit()
            raise AppError("INVALID_REFRESH_TOKEN", "Invalid refresh token", 401)

        if stored_token.token_id != token_jti or stored_token.family_id != family_id:
            db.add(
                AuditLog(
                    event_id=str(uuid.uuid4()),
                    actor_user_id=stored_token.user_id,
                    target_user_id=stored_token.user_id,
                    event_type="auth.refresh.token_mismatch",
                    event_category="authentication",
                    severity="warn",
                    success=False,
                    message="Refresh token payload does not match persisted token",
                    event_metadata={
                        "payload_jti": token_jti,
                        "stored_jti": stored_token.token_id,
                        "payload_family_id": family_id,
                        "stored_family_id": stored_token.family_id,
                    },
                    ip_address=ip_address,
                    user_agent=user_agent,
                    correlation_id=correlation_id,
                )
            )
            db.commit()
            raise AppError("INVALID_REFRESH_TOKEN", "Invalid refresh token", 401)

        now = datetime.utcnow()

        if stored_token.expires_at <= now:
            stored_token.status = RefreshStatus.expired
            db.add(stored_token)
            db.add(
                AuditLog(
                    event_id=str(uuid.uuid4()),
                    actor_user_id=stored_token.user_id,
                    target_user_id=stored_token.user_id,
                    event_type="auth.refresh.expired",
                    event_category="authentication",
                    severity="warn",
                    success=False,
                    message="Refresh token expired",
                    event_metadata={"token_jti": stored_token.token_id},
                    ip_address=ip_address,
                    user_agent=user_agent,
                    correlation_id=correlation_id,
                )
            )
            db.commit()
            raise AppError("INVALID_REFRESH_TOKEN", "Invalid refresh token", 401)

        if stored_token.status != RefreshStatus.active:
            auth_repo.mark_reused(stored_token)
            revoked_count = auth_repo.revoke_family(stored_token.family_id)

            db.add(
                AuthAttempt(
                    attempt_id=str(uuid.uuid4()),
                    user_lookup_key=None,
                    user_id=stored_token.user_id,
                    attempt_type="refresh",
                    outcome=AttemptOutcome.failure,
                    ip_address=ip_address,
                    user_agent=user_agent,
                    correlation_id=correlation_id,
                )
            )
            db.add(
                AuditLog(
                    event_id=str(uuid.uuid4()),
                    actor_user_id=stored_token.user_id,
                    target_user_id=stored_token.user_id,
                    event_type="auth.refresh.reuse_detected",
                    event_category="security",
                    severity="error",
                    success=False,
                    message="Refresh token reuse detected; family revoked",
                    event_metadata={
                        "token_jti": stored_token.token_id,
                        "family_id": stored_token.family_id,
                        "previous_status": stored_token.status.value,
                        "revoked_count": revoked_count,
                    },
                    ip_address=ip_address,
                    user_agent=user_agent,
                    correlation_id=correlation_id,
                )
            )
            db.commit()
            raise AppError("INVALID_REFRESH_TOKEN", "Invalid refresh token", 401)

        user = user_repo.get_by_id(int(user_sub))
        if not user or user.status != UserStatus.active or user.deleted_at is not None:
            auth_repo.revoke_family(stored_token.family_id)
            db.add(
                AuditLog(
                    event_id=str(uuid.uuid4()),
                    actor_user_id=stored_token.user_id,
                    target_user_id=stored_token.user_id,
                    event_type="auth.refresh.user_invalid",
                    event_category="authentication",
                    severity="warn",
                    success=False,
                    message="Refresh token denied because user is invalid or inactive",
                    event_metadata={"user_sub": user_sub},
                    ip_address=ip_address,
                    user_agent=user_agent,
                    correlation_id=correlation_id,
                )
            )
            db.commit()
            raise AppError("INVALID_REFRESH_TOKEN", "Invalid refresh token", 401)

        new_access_session_id = str(uuid.uuid4())
        new_access_token = JwtService.create_access_token(
            user_id=user.id,
            session_id=new_access_session_id,
        )
        new_refresh_token, new_refresh_jti = JwtService.create_refresh_token(
            user_id=user.id,
            family_id=stored_token.family_id,
        )

        rotated_token = auth_repo.rotate_token(
            current_token=stored_token,
            new_token_id=new_refresh_jti,
            new_refresh_token=new_refresh_token,
            expires_at=now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
        )

        db.add(
            AuthAttempt(
                attempt_id=str(uuid.uuid4()),
                user_lookup_key=user.email or user.username,
                user_id=user.id,
                attempt_type="refresh",
                outcome=AttemptOutcome.success,
                ip_address=ip_address,
                user_agent=user_agent,
                correlation_id=correlation_id,
            )
        )
        db.add(
            AuditLog(
                event_id=str(uuid.uuid4()),
                actor_user_id=user.id,
                target_user_id=user.id,
                event_type="auth.refresh.success",
                event_category="authentication",
                severity="info",
                success=True,
                message="Refresh token rotated successfully",
                event_metadata={
                    "old_token_jti": stored_token.token_id,
                    "new_token_jti": rotated_token.token_id,
                    "family_id": stored_token.family_id,
                    "new_session_id": new_access_session_id,
                },
                ip_address=ip_address,
                user_agent=user_agent,
                correlation_id=correlation_id,
            )
        )
        db.commit()

        return {
            "access_token": new_access_token,
            "refresh_token": new_refresh_token,
            "token_type": "bearer",
            "expires_in": settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
            "session_id": new_access_session_id,
            "correlation_id": correlation_id,
        }