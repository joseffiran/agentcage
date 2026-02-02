"""
AgentCage — Main Unified Interface
===================================

Single entry point for all AgentCage security features.
"""

import os
from pathlib import Path
from typing import Optional, Callable
from contextlib import contextmanager

from .vault import SecretVault, AccessDenied, VaultNotInitialized
from .egress_filter import EgressFilter, EgressResult, SecurityViolation
from .prompt_shield import PromptShield, ShieldResult, PromptInjectionDetected
from .filesystem_jail import FilesystemJail, AccessCheck, Operation, AccessViolation


class AgentCage:
    """
    Unified security interface for AI agents.

    Combines all security layers:
    - Secret Vault (TOTP-gated)
    - Egress Filter (leak prevention)
    - Prompt Shield (injection detection)
    - Filesystem Jail (access control)

    Usage:
        cage = AgentCage(allowed_paths=["~/myproject/"])
        cage.unlock(master_password="your-password")

        # Shield incoming content
        safe_content = cage.shield_content(email_body, source="email")

        # Check outgoing content
        cage.check_egress(response, context="api_response")

        # Get secrets (requires TOTP)
        api_key = cage.get_secret("OPENAI_API_KEY", totp_code="123456")

        # Access files safely
        with cage.safe_open("~/myproject/data.txt", "r") as f:
            data = f.read()
    """

    def __init__(
        self,
        cage_dir: str = "~/.agentcage",
        allowed_paths: Optional[list[str]] = None,
        blocked_paths: Optional[list[str]] = None
    ):
        """
        Initialize AgentCage.

        Args:
            cage_dir: Directory for vault and logs
            allowed_paths: Filesystem paths the agent can access
            blocked_paths: Additional paths to block
        """
        self.cage_dir = Path(cage_dir).expanduser()
        self.cage_dir.mkdir(parents=True, exist_ok=True)

        # Initialize components
        self.vault = SecretVault(str(self.cage_dir))
        self.egress = EgressFilter()
        self.shield = PromptShield()
        self.jail = FilesystemJail(allowed_paths, blocked_paths)

        # Track known secrets for egress filtering
        self._known_secrets: set[str] = set()

    def setup(self, master_password: str) -> str:
        """
        First-time setup. Returns TOTP secret for Google Authenticator.
        """
        return self.vault.setup(master_password)

    def unlock(self, master_password: str) -> bool:
        """Unlock the vault with master password."""
        result = self.vault.unlock(master_password)
        # Load secrets for egress filtering
        if result:
            try:
                for name in self.vault.list_secrets():
                    # We can't actually get the values without TOTP
                    # but we track the names
                    pass
            except Exception:
                pass
        return result

    def get_secret(self, name: str, totp_code: str) -> str:
        """
        Get a secret (requires TOTP verification).
        """
        value = self.vault.get(name, totp_code)
        # Add to known secrets for egress filtering
        self._known_secrets.add(value)
        self.egress.add_known_secret(value)
        return value

    def store_secret(self, name: str, value: str, totp_code: str) -> bool:
        """Store a secret (requires TOTP verification)."""
        result = self.vault.store(name, value, totp_code)
        if result:
            self._known_secrets.add(value)
            self.egress.add_known_secret(value)
        return result

    def shield_content(self, content: str, source: str = "unknown") -> str:
        """
        Shield incoming content from prompt injection.

        Args:
            content: Raw content to shield
            source: Source of content (email, web, etc.)

        Returns:
            Sanitized content

        Raises:
            PromptInjectionDetected: On critical threats
        """
        return self.shield.shield(content, source)

    def analyze_content(self, content: str, source: str = "unknown") -> ShieldResult:
        """Analyze content without blocking (returns full result)."""
        return self.shield.analyze(content, source)

    def check_egress(self, content: str, context: str = "outbound") -> EgressResult:
        """
        Check outbound content for secrets.

        Args:
            content: Content about to be sent out
            context: Context (email, api, etc.)

        Returns:
            EgressResult with scan results
        """
        return self.egress.scan(content, context)

    def check_egress_or_raise(self, content: str, context: str = "outbound"):
        """Check egress and raise if blocked."""
        return self.egress.scan_or_raise(content, context)

    def can_access_file(self, path: str, operation: Operation = Operation.READ) -> bool:
        """Check if file access is allowed."""
        return self.jail.can_access(path, operation)

    def check_file_access(self, path: str, operation: Operation = Operation.READ) -> AccessCheck:
        """Get detailed file access check result."""
        return self.jail.check_access(path, operation)

    @contextmanager
    def safe_open(self, path: str, mode: str = "r"):
        """
        Safely open a file within the jail.

        Args:
            path: Path to open
            mode: File mode (r, w, a, etc.)

        Yields:
            File handle

        Raises:
            AccessViolation: If path is not allowed
        """
        operation = Operation.WRITE if "w" in mode or "a" in mode else Operation.READ
        self.jail.require_access(path, operation)

        resolved = Path(path).expanduser().resolve()
        with open(resolved, mode) as f:
            yield f

    def security_status(self) -> dict:
        """Get current security status."""
        return {
            "vault": {
                "initialized": self.vault.is_initialized(),
                "unlocked": self.vault.is_unlocked(),
                "secrets_count": len(self.vault.list_secrets()) if self.vault.is_unlocked() else 0
            },
            "jail": {
                "allowed_paths": self.jail.list_allowed(),
                "blocked_patterns": len(self.jail.blocked_paths)
            },
            "egress": {
                "known_secrets_tracked": len(self._known_secrets),
                "patterns_count": len(self.egress._patterns)
            },
            "shield": {
                "patterns_count": len(self.shield._patterns)
            },
            "audit": {
                "recent_entries": len(self.vault.audit_log.entries),
                "anomalies": self.vault.audit_log.detect_anomalies()
            }
        }

    def get_audit_log(self, count: int = 20) -> list[dict]:
        """Get recent audit log entries."""
        entries = self.vault.audit_log.get_recent(count)
        return [
            {
                "timestamp": e.timestamp,
                "action": e.action,
                "secret": e.secret_name,
                "success": e.success,
                "caller": e.caller,
                "details": e.details
            }
            for e in entries
        ]
