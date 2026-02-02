"""
Secret Vault — TOTP-Gated Encrypted Storage
============================================

Stores secrets with AES encryption and requires TOTP verification
for every access. No secret leaves the vault without human approval.
"""

import os
import json
import time
import hashlib
from pathlib import Path
from typing import Optional
from dataclasses import dataclass, field
from datetime import datetime

try:
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    import base64
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False

try:
    import pyotp
    HAS_PYOTP = True
except ImportError:
    HAS_PYOTP = False


class VaultNotInitialized(Exception):
    """Vault has not been set up yet."""
    pass


class AccessDenied(Exception):
    """Access to secret was denied."""
    pass


@dataclass
class AuditEntry:
    timestamp: str
    action: str
    secret_name: str
    success: bool
    caller: str
    details: str = ""


class AuditLog:
    """Audit log for all vault access attempts."""

    def __init__(self, log_path: Path):
        self.log_path = log_path
        self.entries: list[AuditEntry] = []
        self._load()

    def _load(self):
        if self.log_path.exists():
            try:
                data = json.loads(self.log_path.read_text())
                self.entries = [AuditEntry(**e) for e in data]
            except Exception:
                self.entries = []

    def _save(self):
        data = [
            {
                "timestamp": e.timestamp,
                "action": e.action,
                "secret_name": e.secret_name,
                "success": e.success,
                "caller": e.caller,
                "details": e.details
            }
            for e in self.entries[-1000:]  # Keep last 1000 entries
        ]
        self.log_path.write_text(json.dumps(data, indent=2))

    def log(self, action: str, secret_name: str, success: bool, caller: str, details: str = ""):
        entry = AuditEntry(
            timestamp=datetime.now().isoformat(),
            action=action,
            secret_name=secret_name,
            success=success,
            caller=caller,
            details=details
        )
        self.entries.append(entry)
        self._save()

    def get_recent(self, count: int = 20) -> list[AuditEntry]:
        return self.entries[-count:]

    def detect_anomalies(self) -> list[str]:
        """Detect suspicious patterns in access logs."""
        anomalies = []
        recent = self.entries[-100:]

        # Check for brute force
        failed_attempts = [e for e in recent if not e.success]
        if len(failed_attempts) > 10:
            anomalies.append(f"High failure rate: {len(failed_attempts)} failed attempts in last 100")

        # Check for bulk access
        last_minute = [e for e in recent if self._within_minutes(e.timestamp, 1)]
        if len(last_minute) > 10:
            anomalies.append(f"Bulk access: {len(last_minute)} accesses in last minute")

        return anomalies

    def _within_minutes(self, timestamp: str, minutes: int) -> bool:
        try:
            entry_time = datetime.fromisoformat(timestamp)
            return (datetime.now() - entry_time).seconds < minutes * 60
        except Exception:
            return False


class SecretVault:
    """
    TOTP-gated encrypted secret vault.

    Features:
    - AES-256 encryption via Fernet
    - TOTP verification for every access
    - Lockout after failed attempts
    - Full audit logging
    """

    def __init__(self, vault_dir: str = "~/.agentcage"):
        self.vault_dir = Path(vault_dir).expanduser()
        self.vault_dir.mkdir(parents=True, exist_ok=True)

        self.secrets_file = self.vault_dir / "secrets.enc"
        self.config_file = self.vault_dir / "config.json"
        self.audit_log = AuditLog(self.vault_dir / "audit.json")

        self._fernet: Optional[Fernet] = None
        self._totp_secret: Optional[str] = None
        self._failed_attempts = 0
        self._lockout_until: Optional[float] = None

        self._load_config()

    def _load_config(self):
        if self.config_file.exists():
            config = json.loads(self.config_file.read_text())
            self._totp_secret = config.get("totp_secret")

    def _save_config(self):
        config = {"totp_secret": self._totp_secret}
        self.config_file.write_text(json.dumps(config))

    def _derive_key(self, password: str, salt: bytes) -> bytes:
        """Derive encryption key from password."""
        if not HAS_CRYPTO:
            raise ImportError("cryptography package required: pip install cryptography")

        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=480000,
        )
        return base64.urlsafe_b64encode(kdf.derive(password.encode()))

    def setup(self, master_password: str) -> str:
        """
        First-time vault setup.

        Returns:
            TOTP secret for Google Authenticator
        """
        if not HAS_PYOTP:
            raise ImportError("pyotp package required: pip install pyotp")

        # Generate TOTP secret
        self._totp_secret = pyotp.random_base32()

        # Generate salt and derive key
        salt = os.urandom(16)
        key = self._derive_key(master_password, salt)
        self._fernet = Fernet(key)

        # Save salt with secrets file
        initial_data = {"_salt": base64.b64encode(salt).decode(), "secrets": {}}
        encrypted = self._fernet.encrypt(json.dumps(initial_data).encode())
        self.secrets_file.write_bytes(encrypted)

        self._save_config()

        self.audit_log.log("setup", "_vault", True, "user", "Vault initialized")

        return self._totp_secret

    def unlock(self, master_password: str) -> bool:
        """Unlock the vault with master password."""
        if not self.secrets_file.exists():
            raise VaultNotInitialized("Run setup() first")

        try:
            # Read encrypted data to get salt
            encrypted = self.secrets_file.read_bytes()

            # Try to decrypt with password
            # First, we need the salt - it's stored in the encrypted data
            # This is a chicken-egg problem, so we try common salts or store salt separately

            # For simplicity, store salt in a separate file
            salt_file = self.vault_dir / "salt"
            if salt_file.exists():
                salt = salt_file.read_bytes()
            else:
                # Migration: extract from old format or generate new
                salt = os.urandom(16)
                salt_file.write_bytes(salt)

            key = self._derive_key(master_password, salt)
            self._fernet = Fernet(key)

            # Verify by attempting decryption
            self._fernet.decrypt(encrypted)

            self.audit_log.log("unlock", "_vault", True, "user")
            return True

        except Exception as e:
            self._failed_attempts += 1
            self.audit_log.log("unlock", "_vault", False, "user", str(e))

            if self._failed_attempts >= 5:
                self._lockout_until = time.time() + 300  # 5 minute lockout
                raise AccessDenied("Too many failed attempts. Locked for 5 minutes.")

            raise AccessDenied(f"Invalid password. {5 - self._failed_attempts} attempts remaining.")

    def _check_lockout(self):
        if self._lockout_until and time.time() < self._lockout_until:
            remaining = int(self._lockout_until - time.time())
            raise AccessDenied(f"Vault locked. Try again in {remaining} seconds.")

    def _verify_totp(self, code: str) -> bool:
        """Verify TOTP code."""
        if not HAS_PYOTP or not self._totp_secret:
            return False

        totp = pyotp.TOTP(self._totp_secret)
        return totp.verify(code, valid_window=1)  # ±30 seconds

    def _load_secrets(self) -> dict:
        if not self._fernet:
            raise VaultNotInitialized("Vault not unlocked")

        encrypted = self.secrets_file.read_bytes()
        decrypted = self._fernet.decrypt(encrypted)
        data = json.loads(decrypted)
        return data.get("secrets", {})

    def _save_secrets(self, secrets: dict):
        if not self._fernet:
            raise VaultNotInitialized("Vault not unlocked")

        salt_file = self.vault_dir / "salt"
        salt = salt_file.read_bytes() if salt_file.exists() else os.urandom(16)

        data = {"_salt": base64.b64encode(salt).decode(), "secrets": secrets}
        encrypted = self._fernet.encrypt(json.dumps(data).encode())
        self.secrets_file.write_bytes(encrypted)

    def store(self, name: str, value: str, totp_code: str) -> bool:
        """
        Store a secret (requires TOTP).

        Args:
            name: Secret name (e.g., "OPENAI_API_KEY")
            value: Secret value
            totp_code: Google Authenticator code

        Returns:
            True if stored successfully
        """
        self._check_lockout()

        if not self._verify_totp(totp_code):
            self._failed_attempts += 1
            self.audit_log.log("store", name, False, "user", "Invalid TOTP")
            raise AccessDenied("Invalid TOTP code")

        self._failed_attempts = 0
        secrets = self._load_secrets()
        secrets[name] = value
        self._save_secrets(secrets)

        self.audit_log.log("store", name, True, "user")
        return True

    def get(self, name: str, totp_code: str) -> str:
        """
        Retrieve a secret (requires TOTP).

        Args:
            name: Secret name
            totp_code: Google Authenticator code

        Returns:
            Secret value

        Raises:
            AccessDenied: If TOTP is invalid or secret doesn't exist
        """
        self._check_lockout()

        if not self._verify_totp(totp_code):
            self._failed_attempts += 1
            self.audit_log.log("get", name, False, "user", "Invalid TOTP")
            raise AccessDenied("Invalid TOTP code")

        self._failed_attempts = 0
        secrets = self._load_secrets()

        if name not in secrets:
            self.audit_log.log("get", name, False, "user", "Not found")
            raise AccessDenied(f"Secret '{name}' not found")

        self.audit_log.log("get", name, True, "user")
        return secrets[name]

    def list_secrets(self) -> list[str]:
        """List all secret names (no TOTP required, just names)."""
        secrets = self._load_secrets()
        return list(secrets.keys())

    def delete(self, name: str, totp_code: str) -> bool:
        """Delete a secret (requires TOTP)."""
        self._check_lockout()

        if not self._verify_totp(totp_code):
            self.audit_log.log("delete", name, False, "user", "Invalid TOTP")
            raise AccessDenied("Invalid TOTP code")

        secrets = self._load_secrets()
        if name in secrets:
            del secrets[name]
            self._save_secrets(secrets)
            self.audit_log.log("delete", name, True, "user")
            return True

        return False

    def is_initialized(self) -> bool:
        return self.secrets_file.exists()

    def is_unlocked(self) -> bool:
        return self._fernet is not None

    def get_totp_uri(self, account_name: str = "AgentCage") -> str:
        """Get TOTP URI for QR code generation."""
        if not self._totp_secret:
            return ""
        totp = pyotp.TOTP(self._totp_secret)
        return totp.provisioning_uri(name=account_name, issuer_name="AgentCage")
