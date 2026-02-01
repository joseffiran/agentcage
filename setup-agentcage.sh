#!/bin/bash
# ═══════════════════════════════════════════════════════════
#  AgentCage — Full Setup Script for OpenClaw
# ═══════════════════════════════════════════════════════════
#
#  What this does:
#  1. Creates a GitHub repo called 'agentcage'
#  2. Pushes all code
#  3. Installs as a Python package (pip install)
#  4. Initializes the encrypted vault
#  5. Gives you a TOTP secret for Google Authenticator
#  6. Updates AGENTS.md with security rules
#
#  Run from your WSL terminal:
#    chmod +x setup-agentcage.sh
#    ./setup-agentcage.sh
#
# ═══════════════════════════════════════════════════════════

set -e  # Exit on any error

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

echo -e "${CYAN}"
echo "╔══════════════════════════════════════════════════╗"
echo "║          AgentCage Setup for OpenClaw            ║"
echo "╚══════════════════════════════════════════════════╝"
echo -e "${NC}"

# ─── Step 1: Check prerequisites ─────────────────────────
echo -e "${YELLOW}[1/7] Checking prerequisites...${NC}"

if ! command -v git &> /dev/null; then
    echo -e "${RED}Error: git is not installed${NC}"
    exit 1
fi

if ! command -v python3 &> /dev/null; then
    echo -e "${RED}Error: python3 is not installed${NC}"
    exit 1
fi

if ! command -v gh &> /dev/null; then
    echo -e "${YELLOW}Warning: GitHub CLI (gh) not installed."
    echo -e "You'll need to create the repo manually on github.com${NC}"
    GH_CLI=false
else
    GH_CLI=true
fi

echo -e "${GREEN}✓ Prerequisites OK${NC}"

# ─── Step 2: Navigate to project directory ────────────────
echo -e "\n${YELLOW}[2/7] Setting up project directory...${NC}"

PROJECT_DIR="$HOME/agentcage"

if [ -d "$PROJECT_DIR" ]; then
    echo -e "${YELLOW}Directory $PROJECT_DIR already exists."
    echo -e "Backing up to ${PROJECT_DIR}.bak${NC}"
    mv "$PROJECT_DIR" "${PROJECT_DIR}.bak.$(date +%s)"
fi

# The repo files should already be copied here
# If running from the downloaded files:
if [ -d "./agentcage-repo" ]; then
    cp -r ./agentcage-repo "$PROJECT_DIR"
elif [ -d "./agentcage" ] && [ -f "./agentcage/pyproject.toml" ]; then
    cp -r ./agentcage "$PROJECT_DIR"
else
    echo -e "${RED}Error: Can't find agentcage source files."
    echo -e "Make sure this script is in the same directory as the agentcage folder.${NC}"
    exit 1
fi

cd "$PROJECT_DIR"
echo -e "${GREEN}✓ Project at $PROJECT_DIR${NC}"

# ─── Step 3: Initialize git repo ─────────────────────────
echo -e "\n${YELLOW}[3/7] Initializing git repository...${NC}"

cat > .gitignore << 'EOF'
# Python
__pycache__/
*.py[cod]
*.egg-info/
dist/
build/
*.egg

# AgentCage vault data (NEVER commit these)
.agentcage/
vault.enc
config.json
audit.log
egress.log
shield.log
filesystem.log

# IDE
.vscode/
.idea/

# Environment
.env
*.env
venv/
EOF

git init
git add .
git commit -m "feat: initial AgentCage - AI Agent Security Firewall

- TOTP-gated encrypted secret vault
- Egress filter (60+ secret patterns)
- Prompt injection shield
- Filesystem jail
- OpenClaw integration
- CLI management tool"

echo -e "${GREEN}✓ Git repo initialized${NC}"

# ─── Step 4: Create GitHub repo and push ──────────────────
echo -e "\n${YELLOW}[4/7] Creating GitHub repository...${NC}"

if [ "$GH_CLI" = true ]; then
    echo "Creating repo via GitHub CLI..."
    
    # Check if already authenticated
    if gh auth status &> /dev/null; then
        gh repo create agentcage --public --source=. --push \
            --description "AI Agent Security Firewall — TOTP-gated secrets, egress filtering, prompt injection shield"
        echo -e "${GREEN}✓ Pushed to GitHub${NC}"
    else
        echo -e "${YELLOW}Not authenticated with gh. Run: gh auth login${NC}"
        echo -e "${YELLOW}Then run: gh repo create agentcage --public --source=. --push${NC}"
    fi
else
    echo -e "${YELLOW}Manual steps needed:${NC}"
    echo "  1. Go to https://github.com/new"
    echo "  2. Create repo named 'agentcage' (public)"
    echo "  3. Then run:"
    echo "     git remote add origin https://github.com/YOUR_USERNAME/agentcage.git"
    echo "     git branch -M main"
    echo "     git push -u origin main"
fi

# ─── Step 5: Install Python package ──────────────────────
echo -e "\n${YELLOW}[5/7] Installing AgentCage as Python package...${NC}"

pip install -e "$PROJECT_DIR" --break-system-packages 2>/dev/null || \
pip install -e "$PROJECT_DIR" 2>/dev/null || \
pip3 install -e "$PROJECT_DIR" --break-system-packages 2>/dev/null || \
pip3 install -e "$PROJECT_DIR"

echo -e "${GREEN}✓ AgentCage installed${NC}"

# Verify installation
python3 -c "import agentcage; print(f'  Version: {agentcage.__version__}')"

# ─── Step 6: Initialize vault ────────────────────────────
echo -e "\n${YELLOW}[6/7] Initializing encrypted vault...${NC}"
echo -e "${CYAN}You'll need to:${NC}"
echo -e "  1. Choose a strong master password"
echo -e "  2. Add the TOTP secret to Google Authenticator"
echo ""

python3 -c "
from agentcage.cli import cmd_setup
cmd_setup()
"

# ─── Step 7: OpenClaw integration instructions ───────────
echo -e "\n${YELLOW}[7/7] OpenClaw Integration${NC}"
echo -e "${CYAN}═══════════════════════════════════════════════════${NC}"
echo ""
echo -e "Add these security rules to your ${GREEN}AGENTS.md${NC}:"
echo ""
echo "  ## Security (AgentCage)"
echo "  - All secret access requires TOTP via get_secret()"
echo "  - All incoming content must pass shield_input()"
echo "  - All outgoing content must pass check_output()"
echo "  - File access only through safe_file_read()"
echo "  - NEVER access /mnt/c/ or read env vars directly"
echo ""
echo -e "Add to Marshall's ${GREEN}startup script${NC}:"
echo ""
echo "  from agentcage.openclaw_integration import AgentCageMiddleware"
echo "  middleware = AgentCageMiddleware()"
echo "  middleware.activate()"
echo ""
echo -e "${CYAN}═══════════════════════════════════════════════════${NC}"

# ─── Done ─────────────────────────────────────────────────
echo ""
echo -e "${GREEN}╔══════════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║           AgentCage Setup Complete! 🔒           ║${NC}"
echo -e "${GREEN}╚══════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "Quick commands:"
echo -e "  ${CYAN}agentcage status${NC}       — Security dashboard"
echo -e "  ${CYAN}agentcage store KEY VAL${NC} — Store a secret (needs TOTP)"
echo -e "  ${CYAN}agentcage test-shield${NC}  — Test injection detection"
echo -e "  ${CYAN}agentcage test-egress${NC}  — Test leak prevention"
echo -e "  ${CYAN}agentcage demo${NC}         — Run full demo"
echo ""
echo -e "Next steps:"
echo -e "  1. Store your API keys:  ${CYAN}agentcage store EBAY_API_KEY \"your-key\"${NC}"
echo -e "  2. Delete env vars:      ${CYAN}unset EBAY_API_KEY${NC}"
echo -e "  3. Update AGENTS.md with security rules"
echo -e "  4. Tell Marshall to use get_secret() instead of os.environ[]"
