from pydantic import BaseModel, Field
from typing import Literal

class LoginPasswordRequest(BaseModel):
    username_or_email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=8, max_length=255)

class FaceLoginStartRequest(BaseModel):
    username_or_email: str = Field(min_length=3, max_length=255)

class FaceVerifyRequest(BaseModel):
    session_id: str
    frames_base64: list[str] = Field(min_length=5, max_length=40)
    client_nonce: str

class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int
    session_id: str
    correlation_id: str

class RefreshRequest(BaseModel):
    refresh_token: str