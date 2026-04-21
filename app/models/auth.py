from datetime import datetime
from sqlalchemy import String, DateTime, Enum, ForeignKey, DECIMAL
from sqlalchemy.orm import Mapped, mapped_column
from app.core.db import Base
import enum

class AttemptOutcome(str, enum.Enum):
    success = "success"
    failure = "failure"
    locked = "locked"
    spoof = "spoof"
    liveness_failed = "liveness_failed"
    quality_failed = "quality_failed"
    multiple_faces = "multiple_faces"
    no_face = "no_face"
    no_biometric = "no_biometric"
    service_unavailable = "service_unavailable"

class AuthAttempt(Base):
    __tablename__ = "auth_attempts"

    id: Mapped[int] = mapped_column(primary_key=True)
    attempt_id: Mapped[str] = mapped_column(String(36), unique=True, index=True)
    user_lookup_key: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True, index=True)
    attempt_type: Mapped[str] = mapped_column(String(20), index=True)
    outcome: Mapped[AttemptOutcome] = mapped_column(Enum(AttemptOutcome), index=True)
    similarity_score: Mapped[float | None] = mapped_column(DECIMAL(6, 5), nullable=True)
    quality_score: Mapped[float | None] = mapped_column(DECIMAL(5, 2), nullable=True)
    liveness_score: Mapped[float | None] = mapped_column(DECIMAL(5, 2), nullable=True)
    threshold_used: Mapped[float | None] = mapped_column(DECIMAL(6, 5), nullable=True)
    spoof_score: Mapped[float | None] = mapped_column(DECIMAL(5, 2), nullable=True)
    ip_address: Mapped[str] = mapped_column(String(64))
    user_agent: Mapped[str | None] = mapped_column(String(255), nullable=True)
    correlation_id: Mapped[str] = mapped_column(String(36), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)