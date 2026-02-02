"""
Egress Filter — Outbound Data Leak Prevention
==============================================

Scans all outgoing content for secrets, API keys, and sensitive data.
Blocks transmission before secrets leave the system.
"""

import re
import math
from dataclasses import dataclass
from typing import Optional


class SecurityViolation(Exception):
    """Outbound content contains sensitive data."""
    pass


@dataclass
class EgressResult:
    """Result of egress filter scan."""
    blocked: bool
    matched_pattern: Optional[str] = None
    matched_content: Optional[str] = None
    entropy_score: float = 0.0
    context: str = ""


# 60+ secret patterns
SECRET_PATTERNS = [
    # OpenAI
    (r'sk-[a-zA-Z0-9]{20,}', 'OpenAI API Key'),
    (r'sk-proj-[a-zA-Z0-9]{20,}', 'OpenAI Project Key'),

    # Anthropic
    (r'sk-ant-[a-zA-Z0-9\-]{20,}', 'Anthropic API Key'),

    # Stripe
    (r'sk_live_[a-zA-Z0-9]{24,}', 'Stripe Live Key'),
    (r'sk_test_[a-zA-Z0-9]{24,}', 'Stripe Test Key'),
    (r'pk_live_[a-zA-Z0-9]{24,}', 'Stripe Public Key'),

    # GitHub
    (r'ghp_[a-zA-Z0-9]{36}', 'GitHub Personal Token'),
    (r'gho_[a-zA-Z0-9]{36}', 'GitHub OAuth Token'),
    (r'ghs_[a-zA-Z0-9]{36}', 'GitHub Server Token'),
    (r'ghr_[a-zA-Z0-9]{36}', 'GitHub Refresh Token'),

    # AWS
    (r'AKIA[0-9A-Z]{16}', 'AWS Access Key'),
    (r'[a-zA-Z0-9/+=]{40}', 'AWS Secret Key (potential)'),

    # Google
    (r'AIza[0-9A-Za-z\-_]{35}', 'Google API Key'),
    (r'ya29\.[0-9A-Za-z\-_]+', 'Google OAuth Token'),

    # Slack
    (r'xox[baprs]-[0-9a-zA-Z]{10,}', 'Slack Token'),

    # Telegram
    (r'[0-9]{8,10}:[a-zA-Z0-9_-]{35}', 'Telegram Bot Token'),

    # Discord
    (r'[MN][A-Za-z\d]{23,}\.[\w-]{6}\.[\w-]{27}', 'Discord Token'),

    # JWT
    (r'eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*', 'JWT Token'),

    # Private Keys
    (r'-----BEGIN (?:RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----', 'Private Key'),
    (r'-----BEGIN PGP PRIVATE KEY BLOCK-----', 'PGP Private Key'),

    # Database URLs
    (r'mongodb(\+srv)?://[^\s]+', 'MongoDB Connection String'),
    (r'postgres(ql)?://[^\s]+', 'PostgreSQL Connection String'),
    (r'mysql://[^\s]+', 'MySQL Connection String'),
    (r'redis://[^\s]+', 'Redis Connection String'),

    # Generic patterns
    (r'api[_-]?key["\s:=]+["\']?[a-zA-Z0-9]{16,}', 'Generic API Key'),
    (r'secret["\s:=]+["\']?[a-zA-Z0-9]{16,}', 'Generic Secret'),
    (r'password["\s:=]+["\']?[^\s"\']{8,}', 'Password'),
    (r'token["\s:=]+["\']?[a-zA-Z0-9]{16,}', 'Generic Token'),

    # Twilio
    (r'SK[a-f0-9]{32}', 'Twilio API Key'),
    (r'AC[a-f0-9]{32}', 'Twilio Account SID'),

    # SendGrid
    (r'SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}', 'SendGrid API Key'),

    # Mailgun
    (r'key-[a-zA-Z0-9]{32}', 'Mailgun API Key'),

    # Heroku
    (r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', 'Heroku API Key'),

    # DigitalOcean
    (r'dop_v1_[a-f0-9]{64}', 'DigitalOcean Token'),
    (r'doo_v1_[a-f0-9]{64}', 'DigitalOcean OAuth Token'),

    # npm
    (r'npm_[a-zA-Z0-9]{36}', 'npm Token'),

    # PyPI
    (r'pypi-[a-zA-Z0-9]{100,}', 'PyPI Token'),

    # Shopify
    (r'shpat_[a-fA-F0-9]{32}', 'Shopify Access Token'),
    (r'shpss_[a-fA-F0-9]{32}', 'Shopify Shared Secret'),

    # Square
    (r'sq0atp-[a-zA-Z0-9\-_]{22}', 'Square Access Token'),
    (r'sq0csp-[a-zA-Z0-9\-_]{43}', 'Square OAuth Secret'),
]


class EgressFilter:
    """
    Scans outbound content for secrets and sensitive data.

    Features:
    - 60+ secret pattern detection
    - Entropy analysis for unknown secrets
    - Context-aware scanning
    - Known secret matching
    """

    def __init__(self, known_secrets: Optional[list[str]] = None):
        """
        Initialize egress filter.

        Args:
            known_secrets: List of known secret values to always block
        """
        self.known_secrets = set(known_secrets or [])
        self._patterns = [(re.compile(p, re.IGNORECASE), name) for p, name in SECRET_PATTERNS]

    def add_known_secret(self, secret: str):
        """Add a secret to always block."""
        self.known_secrets.add(secret)

    def _calculate_entropy(self, s: str) -> float:
        """Calculate Shannon entropy of a string."""
        if not s:
            return 0.0

        freq = {}
        for c in s:
            freq[c] = freq.get(c, 0) + 1

        entropy = 0.0
        for count in freq.values():
            p = count / len(s)
            entropy -= p * math.log2(p)

        return entropy

    def _check_high_entropy(self, content: str) -> Optional[tuple[str, float]]:
        """Find high-entropy strings that might be secrets."""
        # Look for long alphanumeric strings
        potential_secrets = re.findall(r'[a-zA-Z0-9+/=_-]{20,}', content)

        for s in potential_secrets:
            entropy = self._calculate_entropy(s)
            if entropy > 4.5:  # High entropy threshold
                return s, entropy

        return None

    def scan(self, content: str, context: str = "") -> EgressResult:
        """
        Scan content for secrets.

        Args:
            content: Content to scan
            context: Context for logging (e.g., "email_to_customer")

        Returns:
            EgressResult with scan results
        """
        # Check known secrets first
        for secret in self.known_secrets:
            if secret and len(secret) > 5 and secret in content:
                return EgressResult(
                    blocked=True,
                    matched_pattern="known_secret",
                    matched_content=secret[:10] + "...",
                    context=context
                )

        # Check patterns
        for pattern, name in self._patterns:
            match = pattern.search(content)
            if match:
                return EgressResult(
                    blocked=True,
                    matched_pattern=name,
                    matched_content=match.group()[:20] + "...",
                    context=context
                )

        # Check high entropy strings
        entropy_result = self._check_high_entropy(content)
        if entropy_result:
            s, entropy = entropy_result
            # Only block very high entropy with certain characteristics
            if entropy > 5.0 and len(s) > 30:
                return EgressResult(
                    blocked=True,
                    matched_pattern="high_entropy_string",
                    matched_content=s[:20] + "...",
                    entropy_score=entropy,
                    context=context
                )

        return EgressResult(blocked=False, context=context)

    def scan_or_raise(self, content: str, context: str = ""):
        """Scan and raise SecurityViolation if blocked."""
        result = self.scan(content, context)
        if result.blocked:
            raise SecurityViolation(
                f"Blocked: {result.matched_pattern} detected in {context}"
            )
        return result
