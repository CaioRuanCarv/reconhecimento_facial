from pathlib import Path

content = r"""-- setup_manual_tables.sql
-- Executar dentro do banco face_auth
-- Exemplo:
-- docker compose exec mysql mysql -u root -proot face_auth < setup_manual_tables.sql

CREATE TABLE IF NOT EXISTS refresh_tokens (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  token_id VARCHAR(36) NOT NULL,
  user_id BIGINT NOT NULL,
  session_id BIGINT NULL,
  family_id VARCHAR(36) NOT NULL,
  token_hash VARCHAR(64) NOT NULL,
  status ENUM('active','rotated','revoked','expired','reused') NOT NULL DEFAULT 'active',
  issued_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  expires_at DATETIME NOT NULL,
  rotated_at DATETIME NULL,
  replaced_by_token_id BIGINT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,

  UNIQUE KEY ux_refresh_tokens_token_id (token_id),
  UNIQUE KEY ux_refresh_tokens_token_hash (token_hash),
  KEY ix_refresh_tokens_user_id (user_id),
  KEY ix_refresh_tokens_session_id (session_id),
  KEY ix_refresh_tokens_family_id (family_id),
  KEY ix_refresh_tokens_status (status),
  KEY ix_refresh_tokens_expires_at (expires_at),

  CONSTRAINT fk_refresh_tokens_user
    FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS auth_attempts (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  attempt_id VARCHAR(36) NOT NULL,
  user_lookup_key VARCHAR(255) NULL,
  user_id BIGINT NULL,
  attempt_type VARCHAR(20) NOT NULL,
  outcome ENUM(
    'success',
    'failure',
    'locked',
    'spoof',
    'liveness_failed',
    'quality_failed',
    'multiple_faces',
    'no_face',
    'no_biometric',
    'service_unavailable'
  ) NOT NULL,
  similarity_score DECIMAL(6,5) NULL,
  quality_score DECIMAL(5,2) NULL,
  liveness_score DECIMAL(5,2) NULL,
  threshold_used DECIMAL(6,5) NULL,
  spoof_score DECIMAL(5,2) NULL,
  ip_address VARCHAR(64) NOT NULL,
  user_agent VARCHAR(255) NULL,
  correlation_id VARCHAR(36) NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,

  UNIQUE KEY ux_auth_attempts_attempt_id (attempt_id),
  KEY ix_auth_attempts_user_lookup_key (user_lookup_key),
  KEY ix_auth_attempts_user_id (user_id),
  KEY ix_auth_attempts_attempt_type (attempt_type),
  KEY ix_auth_attempts_outcome (outcome),
  KEY ix_auth_attempts_correlation_id (correlation_id),
  KEY ix_auth_attempts_created_at (created_at),

  CONSTRAINT fk_auth_attempts_user
    FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  event_id VARCHAR(36) NOT NULL,
  actor_user_id BIGINT NULL,
  target_user_id BIGINT NULL,
  event_type VARCHAR(100) NOT NULL,
  event_category VARCHAR(50) NOT NULL,
  severity VARCHAR(20) NOT NULL,
  success BOOLEAN NOT NULL,
  message VARCHAR(500) NOT NULL,
  metadata JSON NULL,
  ip_address VARCHAR(64) NULL,
  user_agent VARCHAR(255) NULL,
  correlation_id VARCHAR(36) NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,

  UNIQUE KEY ux_audit_logs_event_id (event_id),
  KEY ix_audit_logs_actor_user_id (actor_user_id),
  KEY ix_audit_logs_target_user_id (target_user_id),
  KEY ix_audit_logs_event_type (event_type),
  KEY ix_audit_logs_event_category (event_category),
  KEY ix_audit_logs_correlation_id (correlation_id),
  KEY ix_audit_logs_created_at (created_at),

  CONSTRAINT fk_audit_logs_actor_user
    FOREIGN KEY (actor_user_id) REFERENCES users(id),
  CONSTRAINT fk_audit_logs_target_user
    FOREIGN KEY (target_user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS biometric_profiles (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  user_id BIGINT NOT NULL,
  status ENUM('active','revoked','pending_enrollment','disabled') NOT NULL DEFAULT 'pending_enrollment',
  current_template_version INT NOT NULL DEFAULT 0,
  last_enrolled_at DATETIME NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted_at DATETIME NULL,

  UNIQUE KEY ux_biometric_profiles_user_id (user_id),
  KEY ix_biometric_profiles_status (status),

  CONSTRAINT fk_biometric_profiles_user
    FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS biometric_templates (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  profile_id BIGINT NOT NULL,
  version INT NOT NULL,
  template_status ENUM('active','superseded','revoked') NOT NULL DEFAULT 'active',
  embedding_encrypted LONGBLOB NOT NULL,
  embedding_hash VARCHAR(64) NOT NULL,
  embedding_model VARCHAR(100) NOT NULL,
  embedding_dim INT NOT NULL,
  landmark_signature_encrypted LONGBLOB NULL,
  landmark_model VARCHAR(100) NULL,
  quality_score DECIMAL(5,2) NOT NULL,
  liveness_policy_version VARCHAR(30) NOT NULL,
  face_geometry_version VARCHAR(30) NOT NULL,
  capture_device_info JSON NULL,
  created_by_user_id BIGINT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  revoked_at DATETIME NULL,

  UNIQUE KEY ux_biometric_templates_embedding_hash (embedding_hash),
  UNIQUE KEY ux_biometric_templates_profile_version (profile_id, version),
  KEY ix_biometric_templates_profile_id (profile_id),
  KEY ix_biometric_templates_version (version),
  KEY ix_biometric_templates_template_status (template_status),
  KEY ix_biometric_templates_created_at (created_at),

  CONSTRAINT fk_biometric_templates_profile
    FOREIGN KEY (profile_id) REFERENCES biometric_profiles(id)
);
"""

path = Path("/mnt/data/setup_manual_tables.sql")
path.write_text(content, encoding="utf-8")
print(path)
