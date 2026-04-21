from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.models.user import User


class UserRepository:
    def __init__(self, db: Session):
        self.db = db

    def get_by_id(self, user_id: int) -> User | None:
        return (
            self.db.query(User)
            .filter(User.id == user_id, User.deleted_at.is_(None))
            .first()
        )

    def get_by_public_id(self, public_id: str) -> User | None:
        return (
            self.db.query(User)
            .filter(User.public_id == public_id, User.deleted_at.is_(None))
            .first()
        )

    def get_by_username(self, username: str) -> User | None:
        return (
            self.db.query(User)
            .filter(User.username == username, User.deleted_at.is_(None))
            .first()
        )

    def get_by_email(self, email: str) -> User | None:
        return (
            self.db.query(User)
            .filter(User.email == email, User.deleted_at.is_(None))
            .first()
        )

    def get_by_username_or_email(self, username_or_email: str) -> User | None:
        return (
            self.db.query(User)
            .filter(
                or_(
                    User.username == username_or_email,
                    User.email == username_or_email,
                ),
                User.deleted_at.is_(None),
            )
            .first()
        )

    def create(self, **kwargs) -> User:
        user = User(**kwargs)
        self.db.add(user)
        self.db.flush()
        return user

    def save(self, user: User) -> User:
        self.db.add(user)
        self.db.flush()
        return user