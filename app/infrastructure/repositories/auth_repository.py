import hashlib
from datetime import datetime
from sqlalchemy.orm import Session

from app.models.security import RefreshToken, RefreshStatus


class AuthRepository:
    def __init__(self, db: Session):
        self.db = db

    @staticmethod
    def hash_token(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def create_refresh_token(
        self,
        *,
        token_id: str,
        user_id: int,
        session_id: int | None,
        family_id: str,
        refresh_token: str,
        expires_at: datetime,
    ) -> RefreshToken:
        entity = RefreshToken(
            token_id=token_id,
            user_id=user_id,
            session_id=session_id,
            family_id=family_id,
            token_hash=self.hash_token(refresh_token),
            status=RefreshStatus.active,
            expires_at=expires_at,
        )
        self.db.add(entity)
        self.db.flush()
        return entity

    def get_refresh_token_by_hash(self, refresh_token: str) -> RefreshToken | None:
        token_hash = self.hash_token(refresh_token)
        return (
            self.db.query(RefreshToken)
            .filter(RefreshToken.token_hash == token_hash)
            .first()
        )

    def get_active_refresh_token_by_hash(self, refresh_token: str) -> RefreshToken | None:
        token_hash = self.hash_token(refresh_token)
        return (
            self.db.query(RefreshToken)
            .filter(
                RefreshToken.token_hash == token_hash,
                RefreshToken.status == RefreshStatus.active,
            )
            .first()
        )

    def get_by_token_id(self, token_id: str) -> RefreshToken | None:
        return (
            self.db.query(RefreshToken)
            .filter(RefreshToken.token_id == token_id)
            .first()
        )

    def list_family_tokens(self, family_id: str) -> list[RefreshToken]:
        return (
            self.db.query(RefreshToken)
            .filter(RefreshToken.family_id == family_id)
            .all()
        )

    def revoke_token(self, entity: RefreshToken) -> RefreshToken:
        entity.status = RefreshStatus.revoked
        self.db.add(entity)
        self.db.flush()
        return entity

    def rotate_token(
        self,
        *,
        current_token: RefreshToken,
        new_token_id: str,
        new_refresh_token: str,
        expires_at: datetime,
    ) -> RefreshToken:
        current_token.status = RefreshStatus.rotated
        current_token.rotated_at = datetime.utcnow()
        self.db.add(current_token)
        self.db.flush()

        new_entity = RefreshToken(
            token_id=new_token_id,
            user_id=current_token.user_id,
            session_id=current_token.session_id,
            family_id=current_token.family_id,
            token_hash=self.hash_token(new_refresh_token),
            status=RefreshStatus.active,
            expires_at=expires_at,
        )
        self.db.add(new_entity)
        self.db.flush()

        current_token.replaced_by_token_id = new_entity.id
        self.db.add(current_token)
        self.db.flush()

        return new_entity

    def revoke_family(self, family_id: str) -> int:
        tokens = self.list_family_tokens(family_id)
        count = 0

        for token in tokens:
            if token.status in (RefreshStatus.active, RefreshStatus.rotated):
                token.status = RefreshStatus.revoked
                self.db.add(token)
                count += 1

        self.db.flush()
        return count

    def mark_reused(self, entity: RefreshToken) -> RefreshToken:
        entity.status = RefreshStatus.reused
        self.db.add(entity)
        self.db.flush()
        return entity