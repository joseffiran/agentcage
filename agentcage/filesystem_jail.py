"""
Filesystem Jail — Path Access Control
======================================

Controls what files and directories the AI agent can access.
Default-deny policy with allowlist and hardcoded blocks.
"""

import os
from pathlib import Path
from dataclasses import dataclass
from typing import Optional
from enum import Enum


class AccessViolation(Exception):
    """Attempted to access blocked path."""
    pass


class Operation(Enum):
    READ = "read"
    WRITE = "write"
    DELETE = "delete"
    EXECUTE = "execute"
    LIST = "list"


@dataclass
class AccessCheck:
    """Result of access check."""
    allowed: bool
    path: str
    operation: Operation
    reason: str = ""


# Hardcoded blocked paths (never allow)
BLOCKED_PATHS = [
    "/mnt/c/",           # Windows filesystem via WSL
    "/mnt/d/",
    "/mnt/e/",
    "/etc/shadow",       # Password hashes
    "/etc/passwd",       # User database
    "/etc/sudoers",      # Sudo config
    "/root/",            # Root home
    "/proc/",            # Process info
    "/sys/",             # System info
    "/dev/",             # Devices
    "~/.ssh/",           # SSH keys
    "~/.gnupg/",         # GPG keys
    "~/.aws/",           # AWS credentials
    "~/.config/gcloud/", # Google Cloud credentials
    "~/.azure/",         # Azure credentials
    "~/.kube/",          # Kubernetes config
    ".env",              # Environment files
    ".env.local",
    ".env.production",
    "id_rsa",            # SSH private keys
    "id_ed25519",
    "*.pem",             # Certificates
    "*.key",
]


class FilesystemJail:
    """
    Controls filesystem access for AI agents.

    Features:
    - Default-deny policy
    - Allowlist and blocklist
    - Operation-level control
    - Symlink protection
    """

    def __init__(
        self,
        allowed_paths: Optional[list[str]] = None,
        blocked_paths: Optional[list[str]] = None
    ):
        """
        Initialize filesystem jail.

        Args:
            allowed_paths: Paths the agent can access
            blocked_paths: Additional paths to block
        """
        self.allowed_paths = [
            Path(p).expanduser().resolve()
            for p in (allowed_paths or [])
        ]
        self.blocked_paths = BLOCKED_PATHS + (blocked_paths or [])

    def _normalize_path(self, path: str) -> Path:
        """Normalize and resolve path."""
        return Path(path).expanduser().resolve()

    def _is_blocked(self, path: Path) -> tuple[bool, str]:
        """Check if path matches any blocked pattern."""
        path_str = str(path)

        for blocked in self.blocked_paths:
            blocked_expanded = str(Path(blocked).expanduser()) if '~' in blocked else blocked

            # Check glob patterns
            if '*' in blocked:
                import fnmatch
                if fnmatch.fnmatch(path.name, blocked):
                    return True, f"Matches blocked pattern: {blocked}"

            # Check path prefixes
            if path_str.startswith(blocked_expanded):
                return True, f"Under blocked path: {blocked}"

            # Check if blocked path is in the path string
            if blocked in path_str:
                return True, f"Contains blocked pattern: {blocked}"

        return False, ""

    def _is_allowed(self, path: Path) -> bool:
        """Check if path is under an allowed path."""
        if not self.allowed_paths:
            return False

        for allowed in self.allowed_paths:
            try:
                path.relative_to(allowed)
                return True
            except ValueError:
                continue

        return False

    def _check_symlink(self, path: Path) -> tuple[bool, str]:
        """Check for symlink attacks."""
        try:
            if path.is_symlink():
                real_path = path.resolve()
                # Check if symlink target is allowed
                if not self._is_allowed(real_path):
                    return True, f"Symlink to disallowed path: {real_path}"

                # Check if symlink target is blocked
                blocked, reason = self._is_blocked(real_path)
                if blocked:
                    return True, f"Symlink to blocked path: {reason}"
        except Exception:
            pass

        return False, ""

    def check_access(self, path: str, operation: Operation = Operation.READ) -> AccessCheck:
        """
        Check if access to path is allowed.

        Args:
            path: Path to check
            operation: Type of operation

        Returns:
            AccessCheck with result and reason
        """
        try:
            normalized = self._normalize_path(path)
        except Exception as e:
            return AccessCheck(
                allowed=False,
                path=path,
                operation=operation,
                reason=f"Invalid path: {e}"
            )

        # Check blocked first
        blocked, reason = self._is_blocked(normalized)
        if blocked:
            return AccessCheck(
                allowed=False,
                path=str(normalized),
                operation=operation,
                reason=reason
            )

        # Check symlinks
        symlink_attack, reason = self._check_symlink(normalized)
        if symlink_attack:
            return AccessCheck(
                allowed=False,
                path=str(normalized),
                operation=operation,
                reason=reason
            )

        # Check allowed
        if self._is_allowed(normalized):
            return AccessCheck(
                allowed=True,
                path=str(normalized),
                operation=operation,
                reason="Path is in allowlist"
            )

        # Default deny
        return AccessCheck(
            allowed=False,
            path=str(normalized),
            operation=operation,
            reason="Path not in allowlist (default deny)"
        )

    def can_access(self, path: str, operation: Operation = Operation.READ) -> bool:
        """Quick check if path is accessible."""
        return self.check_access(path, operation).allowed

    def require_access(self, path: str, operation: Operation = Operation.READ):
        """Check access and raise if denied."""
        result = self.check_access(path, operation)
        if not result.allowed:
            raise AccessViolation(f"Access denied to {path}: {result.reason}")

    def add_allowed_path(self, path: str):
        """Add a path to the allowlist."""
        self.allowed_paths.append(self._normalize_path(path))

    def add_blocked_path(self, path: str):
        """Add a path to the blocklist."""
        self.blocked_paths.append(path)

    def list_allowed(self) -> list[str]:
        """List all allowed paths."""
        return [str(p) for p in self.allowed_paths]

    def list_blocked(self) -> list[str]:
        """List all blocked paths."""
        return self.blocked_paths.copy()
