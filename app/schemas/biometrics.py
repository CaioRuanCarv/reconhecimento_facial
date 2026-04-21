from pydantic import BaseModel, Field

class EnrollStartRequest(BaseModel):
    user_id: int | None = None

class EnrollStartResponse(BaseModel):
    session_id: str
    challenge_sequence: list[str]
    expires_at: str
    correlation_id: str

class EnrollCompleteRequest(BaseModel):
    session_id: str
    frames_base64: list[str] = Field(min_length=8, max_length=50)
    client_nonce: str

class BiometricsMeResponse(BaseModel):
    has_biometric: bool
    status: str | None = None
    current_template_version: int | None = None
    last_enrolled_at: str | None = None
    correlation_id: str