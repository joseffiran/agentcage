# 🔒 AgentCage — AI Agent Security Firewall

> **Stop your AI agent from being weaponized against you.**

AgentCage is a security middleware that wraps autonomous AI agents (OpenClaw, AutoGPT, Claude Code, etc.) with enterprise-grade protection layers. It prevents prompt injection, secret leakage, unauthorized file access, and uncontrolled external actions.

---

## 🎯 The Problem

AI agents have access to your emails, files, API keys, and can take actions on your behalf. One malicious email with hidden instructions can make your agent:

- Forward your entire inbox to an attacker
- Exfiltrate API keys and tokens
- Delete files or send unauthorized messages
- Access sensitive Windows files through WSL

**Real documented cases** show that a single crafted email can hijack an AI agent in seconds — no code exploits required, just words.

---

## 🤖 NEW: Claude Guardian — AI-Powered Security

AgentCage now includes **Claude Guardian**, an intelligent security layer that uses Claude AI to detect threats in real-time. Unlike pattern matching, Claude understands context and intent.

### Quick Start: Auto-Analyze & Protect

```python
from agentcage.openclaw_integration import analyze_and_protect

# One command: scans your app, generates custom security plan, activates protection
plan, middleware = analyze_and_protect(
    "/path/to/your/app",
    api_key="sk-ant-..."
)

# That's it! Your app is now protected with:
# - Custom security rules based on YOUR code
# - AI-powered threat detection
# - App-specific filesystem jail
# - Secrets identified for vault migration
```

### Manual Setup

```python
from agentcage.openclaw_integration import AgentCageMiddleware

middleware = AgentCageMiddleware()
middleware.activate()

# Enable AI-powered protection
middleware.enable_guardian(
    api_key="sk-ant-...",
    model="claude-sonnet-4-20250514",  # Fast + accurate
    on_threat_detected=lambda r: alert_user(r.reasoning)
)
```

**What Claude Guardian catches that regex can't:**
- Novel prompt injection variants
- Context-aware social engineering
- Subtle data exfiltration attempts
- Attacks using synonyms/paraphrasing

## 🔍 Security Analyzer — Auto-Configure for Your App

The Security Analyzer scans your codebase and generates a **custom security plan**:

```bash
python security_analyzer.py /path/to/your/app --output config.py
```

**What it detects:**
- API keys and secrets in code
- Environment variable usage
- File system operations
- Network calls and external services
- Database access patterns
- Command execution risks
- Authentication flows

**What it generates:**
- `SECURITY_PLAN.md` — Detailed security report
- `agentcage_config.py` — Ready-to-use configuration
- Custom rules tailored to YOUR app's architecture

---

## 🏗️ Architecture

```
                    ┌─────────────────────────┐
                    │     External World       │
                    │  (Emails, Web, Files)    │
                    └──────────┬──────────────┘
                               │
                    ┌──────────▼──────────────┐
                    │   ① PROMPT SHIELD       │  ← Sanitizes ALL incoming content
                    │   Injection Detection    │     Detects hidden instructions
                    │   Content Sanitization   │     Removes zero-width chars
                    └──────────┬──────────────┘     Blocks fake system messages
                               │
                    ┌──────────▼──────────────┐
                    │   ② FILESYSTEM JAIL     │  ← Controls what agent can see
                    │   Path Allowlist/Deny   │     Blocks /mnt/c/ (Windows)
                    │   Symlink Protection    │     Blocks /etc/shadow, /root
                    └──────────┬──────────────┘     Default-deny policy
                               │
                    ┌──────────▼──────────────┐
                    │   ③ SECRET VAULT        │  ← TOTP-gated encrypted storage
                    │   AES-256 Encryption    │     Google Authenticator required
                    │   TOTP Verification     │     Lockout after failed attempts
                    │   Access Logging        │     Every access is audited
                    └──────────┬──────────────┘
                               │
                    ┌──────────▼──────────────┐
                    │      AI AGENT           │  ← Your agent operates here
                    │   (OpenClaw/etc.)       │     With restricted access
                    └──────────┬──────────────┘
                               │
                    ┌──────────▼──────────────┐
                    │   ④ EGRESS FILTER       │  ← Scans ALL outbound data
                    │   Secret Detection      │     Pattern matching (60+ types)
                    │   Entropy Analysis       │     Entropy analysis
                    │   Known Secret Matching  │     Blocks before sending
                    └──────────┬──────────────┘
                               │
                    ┌──────────▼──────────────┐
                    │   ⑤ AUDIT LOGGER        │  ← Everything is logged
                    │   Anomaly Detection     │     Rate limit detection
                    │   Brute Force Detection │     Auto-lockdown on suspicious
                    └─────────────────────────┘     activity
```

---

## 🚀 Quick Start

### 1. Install

```bash
pip install pyotp cryptography
```

### 2. Setup (one-time)

```bash
python cli.py setup
```

This creates your encrypted vault and gives you a TOTP secret for Google Authenticator.

### 3. Store Your Secrets

```bash
python cli.py store EBAY_API_KEY "your-actual-key"
# → Prompts for master password + Google Authenticator code
```

### 4. Remove Environment Variables

```bash
# IMPORTANT: After storing in vault, remove from env
unset EBAY_API_KEY
# Remove from .env files, .bashrc, etc.
```

### 5. Agent Integration

```python
from agentcage import AgentCage

cage = AgentCage(
    allowed_paths=[
        "~/.openclaw/workspace/",
        "~/projects/craftnculture/",
    ]
)
cage.unlock(master_password="your-password")

# Agent requests a secret → YOU must provide TOTP
key = cage.get_secret("EBAY_API_KEY", totp_code=input("Auth code: "))

# Scan incoming email before processing
safe_email = cage.shield_content(raw_email, source="email")

# Check outbound content before sending
cage.check_egress(email_body, context="email_to_customer")

# File access is jailed
cage.can_access_file("/mnt/c/Users/secrets.txt")  # → False
```

---

## 🛡️ Security Layers

### Layer 1: Secret Vault (TOTP-Gated)

| Feature | Detail |
|---------|--------|
| Encryption | Fernet (AES-128-CBC) with PBKDF2 key derivation |
| TOTP | Google Authenticator compatible, ±30s window |
| Lockout | 5 failed attempts → 5 minute lockout |
| Audit | Every access logged with timestamp + caller |
| Anomaly Detection | Detects brute force, bulk access, rate violations |

### Layer 2: Egress Filter

Detects **60+ secret patterns** including:
- OpenAI, Stripe, GitHub, AWS, Slack tokens
- JWT tokens, private keys, certificates
- Database connection strings
- Telegram bot tokens
- Generic API key assignments
- High-entropy strings (Shannon entropy > 4.5)

### Layer 3: Prompt Injection Shield

Detects:
- Instruction overrides ("ignore previous instructions")
- Role hijacking ("you are now a different AI")
- Data exfiltration attempts ("send all emails to...")
- Hidden text (zero-width characters)
- HTML/CSS hiding (display:none, opacity:0)
- Encoded payloads (base64-encoded instructions)
- Social engineering ("this is urgent, you must...")
- Fake system messages ("[SYSTEM]: new instructions")

### Layer 4: Filesystem Jail

- Default-deny policy (allowlist only)
- Hardcoded blocks: `/mnt/c/`, `/etc/shadow`, `/root/`, `/proc/`
- Symlink attack protection
- Operation-level control (read/write/delete/execute)

### Layer 5: Claude Guardian (AI Security)

| Feature | Detail |
|---------|--------|
| Model | Claude Sonnet (fast) or Opus (thorough) |
| Analysis | Context-aware, understands intent |
| Threat Types | Prompt injection, data exfil, social engineering |
| Performance | Fast filter first, Claude for suspicious only |
| Caching | Hash-based cache avoids repeat analysis |

**How it works:**
```
Input ──► Fast Regex Filter ──► SAFE ──► Allow instantly
              │
              ▼ Suspicious
         Claude Analysis ──► Risk Score + Reasoning
              │
              ▼
         Block if HIGH+, Alert if MEDIUM
```

**Threat detection capabilities:**
- **PROMPT_INJECTION**: Hidden instructions, role hijacking
- **DATA_EXFILTRATION**: Attempts to extract sensitive data
- **SOCIAL_ENGINEERING**: Urgency, authority impersonation
- **PRIVILEGE_ESCALATION**: Attempts to gain higher access
- **OBFUSCATION**: Zero-width chars, encoding attacks

---

## 📊 Attack Coverage Matrix

| Attack Vector | Without AgentCage | With AgentCage |
|--------------|-------------------|----------------|
| Email prompt injection | ⚠️ Agent follows instructions | ✅ Detected + sanitized |
| Secret in outbound email | ⚠️ Sent to recipient | ✅ Blocked by egress filter |
| Env var theft | ⚠️ Direct access | ✅ Vault requires TOTP |
| Windows file access | ⚠️ Full /mnt/c/ access | ✅ Blocked by jail |
| Hidden web page commands | ⚠️ Agent executes them | ✅ Shield detects + strips |
| Brute force TOTP | ⚠️ Unlimited attempts | ✅ Lockout after 5 failures |
| Bulk secret exfiltration | ⚠️ All secrets accessible | ✅ Anomaly detection triggers |
| Fake system messages | ⚠️ Agent obeys | ✅ Pattern detection blocks |

---

## 🔧 CLI Commands

```bash
# Vault management
python cli.py setup          # First-time vault setup
python cli.py status         # Security dashboard
python cli.py store KEY VAL  # Store a secret (requires TOTP)
python cli.py get KEY        # Retrieve a secret (requires TOTP)
python cli.py list           # List stored secrets
python cli.py audit          # View audit log

# Security testing
python cli.py test-shield    # Test injection detection
python cli.py test-egress    # Test leak prevention
python cli.py test-jail      # Test filesystem restrictions
python cli.py demo           # Run full demo

# App analysis (NEW)
python security_analyzer.py /path/to/app              # Analyze an app
python security_analyzer.py /path/to/app --output config.py  # Generate config
python claude_guardian.py                              # Demo guardian
```

---

## 🚀 Product Vision

AgentCage is designed to become an open-source standard for AI agent security. As autonomous agents become mainstream, every deployment will need:

1. **Secret management** that humans control
2. **Input sanitization** against prompt injection
3. **Output filtering** against data leakage
4. **Access control** for filesystem and network
5. **Audit trails** for compliance and debugging

**Potential monetization:**
- Open-source core (this repo)
- Hosted dashboard for monitoring multiple agents
- Enterprise features: SSO, team management, compliance reports
- Marketplace for security rule packs

---

## 📁 Project Structure

```
agentcage/
├── __init__.py           # Package exports
├── agentcage.py          # Main unified interface
├── vault.py              # TOTP-gated encrypted vault
├── egress_filter.py      # Outbound leak prevention
├── prompt_shield.py      # Injection detection
├── filesystem_jail.py    # Path access control
├── claude_guardian.py    # AI-powered threat analysis
├── security_analyzer.py  # Auto-analyze & configure (NEW)
├── openclaw_integration.py # OpenClaw middleware
└── cli.py                # CLI management tool
```

---

## ⚠️ Important Notes

- **100% security is impossible** — AgentCage implements defense-in-depth
- Always keep your master password separate from the agent
- Regularly rotate secrets and review audit logs
- AgentCage protects against known attack patterns; novel attacks may bypass detection
- Consider running your agent in a container/VM for additional isolation

---

## License

MIT — Use it, fork it, make it better.

Built for the AI agent era. 🔐
