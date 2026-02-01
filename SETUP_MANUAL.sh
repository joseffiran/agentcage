# AgentCage → OpenClaw: Step-by-Step Manual Setup
# ================================================
# If the setup script doesn't work, follow these steps manually.

# ─── STEP 1: Copy files to your home directory ───────────
# From wherever you downloaded the agentcage-repo folder:

cp -r agentcage-repo ~/agentcage
cd ~/agentcage


# ─── STEP 2: Create GitHub repo ──────────────────────────
# Option A: Using GitHub CLI
gh repo create agentcage --public --source=. --push \
    --description "AI Agent Security Firewall"

# Option B: Manual
#   1. Go to https://github.com/new → create "agentcage" (public)
#   2. Then:
git init
git add .
git commit -m "feat: initial AgentCage release"
git remote add origin https://github.com/YOUR_USERNAME/agentcage.git
git branch -M main
git push -u origin main


# ─── STEP 3: Install as Python package ───────────────────
pip install -e ~/agentcage --break-system-packages

# Verify:
python3 -c "import agentcage; print(agentcage.__version__)"
# Should print: 0.1.0


# ─── STEP 4: Initialize the vault ────────────────────────
agentcage setup
# → Enter a master password
# → Copy the TOTP secret to Google Authenticator
# → Save the TOTP secret somewhere safe


# ─── STEP 5: Store your API keys ─────────────────────────
# For each secret Marshall currently uses from env vars:

agentcage store EBAY_API_KEY "your-actual-ebay-key"
agentcage store ETSY_API_KEY "your-actual-etsy-key"
agentcage store TELEGRAM_BOT_TOKEN "your-bot-token"
agentcage store SUPABASE_KEY "your-supabase-key"
# ... etc for each key

# Then remove them from environment:
# Edit ~/.bashrc or ~/.profile and remove the export lines
# Then: source ~/.bashrc


# ─── STEP 6: Update AGENTS.md ────────────────────────────
# Add to your AGENTS.md (wherever OpenClaw reads it):

cat >> ~/.openclaw/workspace/AGENTS.md << 'RULES'

## 🔒 Security Rules (AgentCage)

### Mandatory for ALL operations:
1. **Secrets**: NEVER use os.environ. Use `get_secret("KEY_NAME")` which requires TOTP.
2. **Incoming content**: ALL emails, web pages, and files must pass `shield_input()` before processing.
3. **Outgoing content**: ALL emails, API calls, and messages must pass `check_output()` before sending.
4. **File access**: ONLY use `safe_file_read()` / `safe_file_write()`. NEVER access /mnt/c/.
5. **Anomalies**: If any security check fails, STOP and alert Yusuf immediately.

### Integration code:
```python
from agentcage.openclaw_integration import get_secret, shield_input, check_output, safe_file_read

# Get API key (will prompt for TOTP):
key = get_secret("EBAY_API_KEY")

# Process incoming email:
safe_body = shield_input(email.body, source="email")

# Before sending response:
check_output(response_text, context="email_reply")
```

RULES


# ─── STEP 7: Test everything ─────────────────────────────
agentcage demo
agentcage test-shield
agentcage test-egress
agentcage test-jail


# ─── STEP 8: Tell Marshall ───────────────────────────────
# In your next OpenClaw session, tell Marshall:
#
#   "Marshall, I've installed AgentCage. From now on:
#    1. Use get_secret() instead of os.environ for all API keys
#    2. Run shield_input() on all emails before reading them
#    3. Run check_output() on all outgoing messages
#    4. Use safe_file_read() for all file operations
#    5. The security rules are in AGENTS.md"


# ─── ALTERNATIVE: Install directly from GitHub ───────────
# Once the repo is on GitHub, on any new machine:

pip install git+https://github.com/YOUR_USERNAME/agentcage.git --break-system-packages
agentcage setup
# Done!
