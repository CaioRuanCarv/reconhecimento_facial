from datetime import datetime
import enum

from sqlalchemy import String, DateTime, Enum, ForeignKey, LargeBinary, Integer, DECIMAL, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.db import Base


class ProfileStatus(str, enum.Enum):
    active = "active"
    revoked = "revoked"
    pending_enrollment = "pending_enrollment"
    disabled = "disabled"


class TemplateStatus(str, enum.Enum):
    active = "active"
    superseded = "superseded"
    revoked = "revoked"


class BiometricProfile(Base):
    __tablename__ = "biometric_profiles"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), unique=True, index=True)
    status: Mapped[ProfileStatus] = mapped_column(
        Enum(ProfileStatus),
        default=ProfileStatus.pending_enrollment,
        index=True,
    )
    current_template_version: Mapped[int] = mapped_column(Integer, default=0)
    last_enrolled_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        default=datetime.utcnow,
        onupdate=datetime.utcnow,
    )
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    user = relationship("User", back_populates="biometric_profile")
    templates = relationship(
        "BiometricTemplate",
        back_populates="profile",
        cascade="all, delete-orphan",
    )


class BiometricTemplate(Base):
    __tablename__ = "biometric_templates"

    id: Mapped[int] = mapped_column(primary_key=True)
    profile_id: Mapped[int] = mapped_column(ForeignKey("biometric_profiles.id"), index=True)
    version: Mapped[int] = mapped_column(Integer, index=True)
    template_status: Mapped[TemplateStatus] = mapped_column(
        Enum(TemplateStatus),
        default=TemplateStatus.active,
        index=True,
    )
    embedding_encrypted: Mapped[bytes] = mapped_column(LargeBinary)
    embedding_hash: Mapped[str] = mapped_column(String(64), unique=True)
    embedding_model: Mapped[str] = mapped_column(String(100))
    embedding_dim: Mapped[int] = mapped_column(Integer)
    landmark_signature_encrypted: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    landmark_model: Mapped[str | None] = mapped_column(String(100), nullable=True)
    quality_score: Mapped[float] = mapped_column(DECIMAL(5, 2))
    liveness_policy_version: Mapped[str] = mapped_column(String(30))
    face_geometry_version: Mapped[str] = mapped_column(String(30))
    capture_device_info: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_by_user_id: Mapped[int | None] = mapped_column(nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    profile = relationship("BiometricProfile", back_populates="templates")