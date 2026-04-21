from datetime import datetime
from sqlalchemy.orm import Session

from app.models.biometric import (
    BiometricProfile,
    BiometricTemplate,
    ProfileStatus,
    TemplateStatus,
)


class BiometricRepository:
    def __init__(self, db: Session):
        self.db = db

    def get_profile_by_user_id(self, user_id: int) -> BiometricProfile | None:
        return (
            self.db.query(BiometricProfile)
            .filter(
                BiometricProfile.user_id == user_id,
                BiometricProfile.deleted_at.is_(None),
            )
            .first()
        )

    def get_active_profile_by_user_id(self, user_id: int) -> BiometricProfile | None:
        return (
            self.db.query(BiometricProfile)
            .filter(
                BiometricProfile.user_id == user_id,
                BiometricProfile.deleted_at.is_(None),
                BiometricProfile.status == ProfileStatus.active,
            )
            .first()
        )

    def create_profile(
        self,
        *,
        user_id: int,
        status: ProfileStatus = ProfileStatus.pending_enrollment,
    ) -> BiometricProfile:
        entity = BiometricProfile(
            user_id=user_id,
            status=status,
        )
        self.db.add(entity)
        self.db.flush()
        return entity

    def save_profile(self, profile: BiometricProfile) -> BiometricProfile:
        self.db.add(profile)
        self.db.flush()
        return profile

    def revoke_profile(self, profile: BiometricProfile) -> BiometricProfile:
        profile.status = ProfileStatus.revoked
        profile.deleted_at = datetime.utcnow()
        self.db.add(profile)
        self.db.flush()
        return profile

    def get_templates_by_profile_id(self, profile_id: int) -> list[BiometricTemplate]:
        return (
            self.db.query(BiometricTemplate)
            .filter(BiometricTemplate.profile_id == profile_id)
            .order_by(BiometricTemplate.version.desc())
            .all()
        )

    def get_active_template_by_profile_id(self, profile_id: int) -> BiometricTemplate | None:
        return (
            self.db.query(BiometricTemplate)
            .filter(
                BiometricTemplate.profile_id == profile_id,
                BiometricTemplate.template_status == TemplateStatus.active,
            )
            .order_by(BiometricTemplate.version.desc())
            .first()
        )

    def get_current_template_for_user(self, user_id: int) -> BiometricTemplate | None:
        profile = self.get_profile_by_user_id(user_id)
        if not profile:
            return None
        return self.get_active_template_by_profile_id(profile.id)

    def create_template(
        self,
        *,
        profile_id: int,
        version: int,
        embedding_encrypted: bytes,
        embedding_hash: str,
        embedding_model: str,
        embedding_dim: int,
        landmark_signature_encrypted: bytes | None,
        landmark_model: str | None,
        quality_score: float,
        liveness_policy_version: str,
        face_geometry_version: str,
        capture_device_info: dict | None = None,
        created_by_user_id: int | None = None,
    ) -> BiometricTemplate:
        entity = BiometricTemplate(
            profile_id=profile_id,
            version=version,
            template_status=TemplateStatus.active,
            embedding_encrypted=embedding_encrypted,
            embedding_hash=embedding_hash,
            embedding_model=embedding_model,
            embedding_dim=embedding_dim,
            landmark_signature_encrypted=landmark_signature_encrypted,
            landmark_model=landmark_model,
            quality_score=quality_score,
            liveness_policy_version=liveness_policy_version,
            face_geometry_version=face_geometry_version,
            capture_device_info=capture_device_info,
            created_by_user_id=created_by_user_id,
        )
        self.db.add(entity)
        self.db.flush()
        return entity

    def supersede_active_templates(self, profile_id: int) -> int:
        templates = (
            self.db.query(BiometricTemplate)
            .filter(
                BiometricTemplate.profile_id == profile_id,
                BiometricTemplate.template_status == TemplateStatus.active,
            )
            .all()
        )

        count = 0
        for template in templates:
            template.template_status = TemplateStatus.superseded
            self.db.add(template)
            count += 1

        self.db.flush()
        return count

    def revoke_templates_by_profile_id(self, profile_id: int) -> int:
        templates = (
            self.db.query(BiometricTemplate)
            .filter(
                BiometricTemplate.profile_id == profile_id,
                BiometricTemplate.template_status.in_(
                    [TemplateStatus.active, TemplateStatus.superseded]
                ),
            )
            .all()
        )

        count = 0
        now = datetime.utcnow()

        for template in templates:
            template.template_status = TemplateStatus.revoked
            template.revoked_at = now
            self.db.add(template)
            count += 1

        self.db.flush()
        return count

    def get_next_version(self, profile_id: int) -> int:
        latest = (
            self.db.query(BiometricTemplate)
            .filter(BiometricTemplate.profile_id == profile_id)
            .order_by(BiometricTemplate.version.desc())
            .first()
        )
        if not latest:
            return 1
        return latest.version + 1