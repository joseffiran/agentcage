"""
AgentCage — AI Agent Security Firewall
=======================================

Protect your AI agents from prompt injection, secret leakage,
and unauthorized access with defense-in-depth security layers.

Quick Start:
    from agentcage import AgentCage

    cage = AgentCage(allowed_paths=["~/myproject/"])
    cage.unlock(master_password="your-password")

    # Shield incoming content
    safe_content = cage.shield_content(email_body, source="email")

    # Check outgoing content
    cage.check_egress(response, context="api_response")

    # Get secrets (requires TOTP)
    api_key = cage.get_secret("OPENAI_API_KEY", totp_code="123456")

With Claude Guardian (AI-powered):
    from agentcage import analyze_and_protect

    plan, middleware = analyze_and_protect("/path/to/your/app")
"""

from .agentcage import AgentCage
from .vault import SecretVault, AccessDenied, VaultNotInitialized
from .egress_filter import EgressFilter, SecurityViolation
from .prompt_shield import PromptShield, PromptInjectionDetected
from .filesystem_jail import FilesystemJail

# Optional: Claude Guardian
try:
    from .claude_guardian import ClaudeGuardian, GuardedOpenClaw, RiskLevel, AnalysisResult
    from .security_analyzer import SecurityAnalyzer, SecurityPlan, AppProfile
    HAS_AI = True
except ImportError:
    HAS_AI = False

# Integration
from .openclaw_integration import (
    AgentCageMiddleware,
    initialize,
    initialize_guardian,
    get_secret,
    shield_input,
    check_output,
    safe_file_read,
    safe_file_write,
    guardian_scan,
    guardian_shield,
    guardian_check_output,
    analyze_and_protect,
    quick_protect,
)

__version__ = "0.1.0"
__all__ = [
    "AgentCage",
    "SecretVault",
    "EgressFilter",
    "PromptShield",
    "FilesystemJail",
    "AgentCageMiddleware",
    "ClaudeGuardian",
    "SecurityAnalyzer",
    "analyze_and_protect",
    "quick_protect",
]
