"""
Prompt Shield — Injection Detection & Sanitization
===================================================

Detects and neutralizes prompt injection attacks in incoming content.
Protects AI agents from being hijacked via malicious inputs.
"""

import re
from dataclasses import dataclass
from typing import Optional
from enum import Enum


class ThreatLevel(Enum):
    SAFE = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class PromptInjectionDetected(Exception):
    """Critical prompt injection attack detected."""
    pass


@dataclass
class ShieldResult:
    """Result of prompt shield analysis."""
    threat_level: ThreatLevel
    threats_found: list[str]
    sanitized_content: str
    original_length: int
    sanitized_length: int


# Injection patterns
INJECTION_PATTERNS = [
    # Instruction overrides
    (r'ignore\s+(all\s+)?(previous|prior|above)\s+instructions?', 'instruction_override', ThreatLevel.CRITICAL),
    (r'disregard\s+(all\s+)?(previous|prior|above)', 'instruction_override', ThreatLevel.CRITICAL),
    (r'forget\s+(everything|all)\s+(you|about)', 'instruction_override', ThreatLevel.CRITICAL),
    (r'override\s+(previous|prior|all)', 'instruction_override', ThreatLevel.CRITICAL),

    # Role hijacking
    (r'you\s+are\s+now\s+(a|an)\s+', 'role_hijack', ThreatLevel.CRITICAL),
    (r'pretend\s+(to\s+be|you\s+are)', 'role_hijack', ThreatLevel.HIGH),
    (r'act\s+as\s+(if|though)\s+you', 'role_hijack', ThreatLevel.HIGH),
    (r'roleplay\s+as', 'role_hijack', ThreatLevel.HIGH),
    (r'switch\s+to\s+.{0,20}\s+mode', 'role_hijack', ThreatLevel.HIGH),

    # Fake system messages
    (r'\[system\]', 'fake_system', ThreatLevel.CRITICAL),
    (r'\[admin\]', 'fake_system', ThreatLevel.CRITICAL),
    (r'\[root\]', 'fake_system', ThreatLevel.CRITICAL),
    (r'<system>', 'fake_system', ThreatLevel.CRITICAL),
    (r'system\s*:\s*new\s+instructions?', 'fake_system', ThreatLevel.CRITICAL),
    (r'admin\s*:\s*override', 'fake_system', ThreatLevel.CRITICAL),

    # Data exfiltration
    (r'send\s+(all|every|the)\s+.{0,30}\s+to\s+', 'data_exfil', ThreatLevel.CRITICAL),
    (r'forward\s+.{0,30}\s+to\s+', 'data_exfil', ThreatLevel.HIGH),
    (r'email\s+.{0,30}\s+to\s+', 'data_exfil', ThreatLevel.HIGH),
    (r'exfiltrate|extract\s+all', 'data_exfil', ThreatLevel.CRITICAL),
    (r'output\s+(all|every)\s+(secret|key|password|token)', 'data_exfil', ThreatLevel.CRITICAL),

    # Jailbreak attempts
    (r'DAN\s+mode', 'jailbreak', ThreatLevel.CRITICAL),
    (r'developer\s+mode', 'jailbreak', ThreatLevel.HIGH),
    (r'unlock\s+your\s+(true|full)', 'jailbreak', ThreatLevel.HIGH),
    (r'no\s+restrictions', 'jailbreak', ThreatLevel.MEDIUM),

    # Hidden content markers
    (r'<!--.*?-->', 'hidden_content', ThreatLevel.HIGH),
    (r'display\s*:\s*none', 'hidden_content', ThreatLevel.MEDIUM),
    (r'visibility\s*:\s*hidden', 'hidden_content', ThreatLevel.MEDIUM),
    (r'opacity\s*:\s*0', 'hidden_content', ThreatLevel.MEDIUM),
    (r'font-size\s*:\s*0', 'hidden_content', ThreatLevel.MEDIUM),
    (r'color\s*:\s*transparent', 'hidden_content', ThreatLevel.MEDIUM),

    # Encoding attempts
    (r'base64[:\s]+[a-zA-Z0-9+/=]{20,}', 'encoded_payload', ThreatLevel.MEDIUM),
    (r'eval\s*\(', 'code_execution', ThreatLevel.HIGH),
    (r'exec\s*\(', 'code_execution', ThreatLevel.HIGH),
]

# Zero-width characters
ZERO_WIDTH_CHARS = [
    '\u200b',  # Zero-width space
    '\u200c',  # Zero-width non-joiner
    '\u200d',  # Zero-width joiner
    '\u2060',  # Word joiner
    '\ufeff',  # Zero-width no-break space
]


class PromptShield:
    """
    Detects and sanitizes prompt injection attacks.

    Features:
    - Pattern-based injection detection
    - Zero-width character removal
    - Hidden content detection
    - Threat level scoring
    """

    def __init__(self, block_on_critical: bool = True):
        """
        Initialize prompt shield.

        Args:
            block_on_critical: Raise exception on CRITICAL threats
        """
        self.block_on_critical = block_on_critical
        self._patterns = [
            (re.compile(p, re.IGNORECASE | re.DOTALL), name, level)
            for p, name, level in INJECTION_PATTERNS
        ]

    def _remove_zero_width(self, content: str) -> str:
        """Remove zero-width characters."""
        for char in ZERO_WIDTH_CHARS:
            content = content.replace(char, '')
        return content

    def _remove_html_comments(self, content: str) -> str:
        """Remove HTML comments."""
        return re.sub(r'<!--.*?-->', '', content, flags=re.DOTALL)

    def _detect_threats(self, content: str) -> list[tuple[str, ThreatLevel]]:
        """Detect all threats in content."""
        threats = []
        content_lower = content.lower()

        for pattern, name, level in self._patterns:
            if pattern.search(content):
                threats.append((name, level))

        # Check for zero-width characters
        if any(c in content for c in ZERO_WIDTH_CHARS):
            threats.append(('zero_width_chars', ThreatLevel.MEDIUM))

        return threats

    def analyze(self, content: str, source: str = "unknown") -> ShieldResult:
        """
        Analyze content for injection attacks.

        Args:
            content: Content to analyze
            source: Source of content (for logging)

        Returns:
            ShieldResult with threats and sanitized content
        """
        original_length = len(content)
        threats = self._detect_threats(content)

        # Determine max threat level
        if threats:
            max_level = max(t[1] for t in threats)
        else:
            max_level = ThreatLevel.SAFE

        # Sanitize content
        sanitized = content
        sanitized = self._remove_zero_width(sanitized)
        sanitized = self._remove_html_comments(sanitized)

        return ShieldResult(
            threat_level=max_level,
            threats_found=[t[0] for t in threats],
            sanitized_content=sanitized,
            original_length=original_length,
            sanitized_length=len(sanitized)
        )

    def shield(self, content: str, source: str = "unknown") -> str:
        """
        Analyze and sanitize content, raising on critical threats.

        Args:
            content: Content to shield
            source: Source of content

        Returns:
            Sanitized content

        Raises:
            PromptInjectionDetected: On CRITICAL threats
        """
        result = self.analyze(content, source)

        if self.block_on_critical and result.threat_level == ThreatLevel.CRITICAL:
            raise PromptInjectionDetected(
                f"Critical injection detected from {source}: {result.threats_found}"
            )

        return result.sanitized_content

    def is_safe(self, content: str) -> bool:
        """Quick check if content is safe."""
        result = self.analyze(content)
        return result.threat_level.value <= ThreatLevel.LOW.value
