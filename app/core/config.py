from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", case_sensitive=False)

    APP_NAME: str = "corp-face-auth"
    APP_VERSION: str = "0.1.0"
    ENVIRONMENT: str = "dev"
    DEBUG: bool = False

    API_PREFIX: str = "/"
    SECRET_KEY: str
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 14

    MYSQL_HOST: str = "mysql"
    MYSQL_PORT: int = 3306
    MYSQL_DB: str = "face_auth"
    MYSQL_USER: str = "face_auth"
    MYSQL_PASSWORD: str = "face_auth"

    REDIS_URL: str = "redis://redis:6379/0"

    RATE_LIMIT_PER_MINUTE_IP: int = 30
    RATE_LIMIT_PER_MINUTE_USER: int = 10
    LOCKOUT_THRESHOLD: int = 5
    LOCKOUT_MINUTES: int = 15

    FACE_SIMILARITY_THRESHOLD: float = 0.62
    FACE_REVIEW_THRESHOLD: float = 0.55
    FACE_QUALITY_MIN_SCORE: float = 65.0
    LIVENESS_MIN_SCORE: float = 75.0
    SPOOF_MAX_SCORE: float = 30.0

    EMBEDDING_MODEL_NAME: str = "insightface-buffalo_l"
    LANDMARK_MODEL_NAME: str = "mediapipe-face-landmarker"
    TEMPLATE_ENCRYPTION_KEY: str = Field(..., min_length=32)

    @property
    def sqlalchemy_url(self) -> str:
        return (
            f"mysql+pymysql://{self.MYSQL_USER}:{self.MYSQL_PASSWORD}"
            f"@{self.MYSQL_HOST}:{self.MYSQL_PORT}/{self.MYSQL_DB}"
        )

settings = Settings()