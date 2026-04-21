import hashlib
import uuid
from datetime import datetime, timedelta

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.exceptions import AppError
from app.infrastructure.repositories.auth_repository import AuthRepository
from app.infrastructure.repositories.user_repository import UserRepository
from app.models.audit import AuditLog
from app.models.auth import AuthAttempt, AttemptOutcome
from app.models.user import UserStatus
from app.security.jwt_service import JwtService
from app.security.password_service import PasswordService


class LoginPasswordUseCase:
    def execute(
        self,
        *,
        db: Session,
        username_or_email: str,
        password: str,
        correlation_id: str,
        ip_address: str,
        user_agent: str | None,
    ) -> dict:
        user_repo = UserRepository(db)
        auth_repo = AuthRepository(db)

        user = user_repo.get_by_username_or_email(username_or_email)
        now = datetime.utcnow()

        # Resposta neutra para evitar enumeração
        if not user:
            db.add(
                AuthAttempt(
                    attempt_id=str(uuid.uuid4()),
                    user_lookup_key=username_or_email,
                    user_id=None,
                    attempt_type="password",
                    outcome=AttemptOutcome.failure,
                    ip_address=ip_address,
                    user_agent=user_agent,
                    correlation_id=correlation_id,
                )
            )
            db.add(
                AuditLog(
                    event_id=str(uuid.uuid4()),
                    actor_user_id=None,
                    target_user_id=None,
                    event_type="auth.password.failure",
                    event_category="authentication",
                    severity="warn",
                    success=False,
                    message="Password authentication failed",
                    event_metadata={
                        "reason": "invalid_credentials",
                        "lookup_key": username_or_email,
                    },
                    ip_address=ip_address,
                    user_agent=user_agent,
                    correlation_id=correlation_id,
                )
            )
            db.commit()
            raise AppError("AUTH_INVALID_CREDENTIALS", "Authentication failed", 401)

        if user.status != UserStatus.active:
            db.add(
                AuthAttempt(
                    attempt_id=str(uuid.uuid4()),
                    user_lookup_key=username_or_email,
                    user_id=user.id,
                    attempt_type="password",
                    outcome=AttemptOutcome.failure,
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
                    event_type="auth.password.denied",
                    event_category="authentication",
                    severity="warn",
                    success=False,
                    message="Password authentication denied due to user status",
                    event_metadata={"status": user.status.value},
                    ip_address=ip_address,
                    user_agent=user_agent,
                    correlation_id=correlation_id,
                )
            )
            db.commit()
            raise AppError("AUTH_INVALID_CREDENTIALS", "Authentication failed", 401)

        if user.locked_until and user.locked_until > now:
            db.add(
                AuthAttempt(
                    attempt_id=str(uuid.uuid4()),
                    user_lookup_key=username_or_email,
                    user_id=user.id,
                    attempt_type="password",
                    outcome=AttemptOutcome.locked,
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
                    event_type="auth.password.locked",
                    event_category="authentication",
                    severity="warn",
                    success=False,
                    message="Password authentication denied because account is locked",
                    event_metadata={"locked_until": user.locked_until.isoformat()},
                    ip_address=ip_address,
                    user_agent=user_agent,
                    correlation_id=correlation_id,
                )
            )
            db.commit()
            raise AppError("ACCOUNT_LOCKED", "Account temporarily locked", 423)

        password_ok = False
        if user.password_hash:
            password_ok = PasswordService.verify_password(password, user.password_hash)

        if not password_ok:
            user.failed_login_count += 1

            if user.failed_login_count >= settings.LOCKOUT_THRESHOLD:
                user.locked_until = now + timedelta(minutes=settings.LOCKOUT_MINUTES)

            user_repo.save(user)

            db.add(
                AuthAttempt(
                    attempt_id=str(uuid.uuid4()),
                    user_lookup_key=username_or_email,
                    user_id=user.id,
                    attempt_type="password",
                    outcome=AttemptOutcome.failure,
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
                    event_type="auth.password.failure",
                    event_category="authentication",
                    severity="warn",
                    success=False,
                    message="Password authentication failed",
                    event_metadata={
                        "reason": "invalid_credentials",
                        "failed_login_count": user.failed_login_count,
                        "locked_until": user.locked_until.isoformat() if user.locked_until else None,
                    },
                    ip_address=ip_address,
                    user_agent=user_agent,
                    correlation_id=correlation_id,
                )
            )
            db.commit()
            raise AppError("AUTH_INVALID_CREDENTIALS", "Authentication failed", 401)

        user.failed_login_count = 0
        user.locked_until = None
        user.last_login_at = now
        user_repo.save(user)

        session_id = str(uuid.uuid4())
        family_id = str(uuid.uuid4())

        access_token = JwtService.create_access_token(user_id=user.id, session_id=session_id)
        refresh_token, refresh_jti = JwtService.create_refresh_token(
            user_id=user.id,
            family_id=family_id,
        )

        auth_repo.create_refresh_token(
            token_id=refresh_jti,
            user_id=user.id,
            session_id=None,
            family_id=family_id,
            refresh_token=refresh_token,
            expires_at=now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
        )

        db.add(
            AuthAttempt(
                attempt_id=str(uuid.uuid4()),
                user_lookup_key=username_or_email,
                user_id=user.id,
                attempt_type="password",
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
                event_type="auth.password.success",
                event_category="authentication",
                severity="info",
                success=True,
                message="Password authentication succeeded",
                event_metadata={
                    "session_id": session_id,
                    "refresh_family_id": family_id,
                    "refresh_token_jti": refresh_jti,
                    "refresh_token_hash": hashlib.sha256(refresh_token.encode()).hexdigest(),
                },
                ip_address=ip_address,
                user_agent=user_agent,
                correlation_id=correlation_id,
            )
        )
        db.commit()

        return {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "bearer",
            "expires_in": settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
            "session_id": session_id,
            "correlation_id": correlation_id,
        }