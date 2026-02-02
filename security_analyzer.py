"""
Security Analyzer — Auto-Generate Custom Security Plans
========================================================

Scans your application and generates tailored security measures
using Claude AI to understand your specific architecture.

Usage:
    from security_analyzer import SecurityAnalyzer

    analyzer = SecurityAnalyzer(api_key="...")

    # Scan your app
    report = analyzer.analyze_app("/path/to/your/app")

    # Get custom security plan
    plan = analyzer.generate_security_plan()

    # Auto-configure AgentCage
    config = analyzer.generate_agentcage_config()
"""

import os
import re
import json
import hashlib
from pathlib import Path
from dataclasses import dataclass, field
from typing import Optional, Callable
from enum import Enum

try:
    import anthropic
    HAS_ANTHROPIC = True
except ImportError:
    HAS_ANTHROPIC = False


# ─── Discovery Patterns ──────────────────────────────────

# Patterns to find in code
CODE_PATTERNS = {
    "api_keys": [
        r'["\']sk-[a-zA-Z0-9]{20,}["\']',  # OpenAI
        r'["\']sk_live_[a-zA-Z0-9]{20,}["\']',  # Stripe
        r'["\']ghp_[a-zA-Z0-9]{36}["\']',  # GitHub
        r'AKIA[0-9A-Z]{16}',  # AWS
        r'xox[baprs]-[0-9a-zA-Z]{10,}',  # Slack
    ],
    "env_access": [
        r'os\.environ\[',
        r'os\.environ\.get\(',
        r'os\.getenv\(',
        r'process\.env\.',
        r'dotenv',
    ],
    "file_operations": [
        r'open\s*\(',
        r'with\s+open',
        r'Path\([^)]+\)\.read',
        r'Path\([^)]+\)\.write',
        r'shutil\.',
        r'os\.remove',
        r'os\.unlink',
    ],
    "network_calls": [
        r'requests\.(get|post|put|delete|patch)',
        r'urllib\.request',
        r'aiohttp',
        r'httpx',
        r'fetch\s*\(',
        r'axios\.',
    ],
    "email_operations": [
        r'smtplib',
        r'sendmail',
        r'send_email',
        r'EmailMessage',
        r'MIMEText',
    ],
    "database_access": [
        r'sqlite3',
        r'psycopg',
        r'pymysql',
        r'pymongo',
        r'redis\.',
        r'SELECT\s+.*\s+FROM',
        r'INSERT\s+INTO',
        r'UPDATE\s+.*\s+SET',
    ],
    "command_execution": [
        r'subprocess\.',
        r'os\.system\(',
        r'os\.popen\(',
        r'eval\s*\(',
        r'exec\s*\(',
        r'shell=True',
    ],
    "authentication": [
        r'password',
        r'auth_token',
        r'bearer',
        r'jwt\.',
        r'oauth',
        r'session\[',
        r'login',
        r'authenticate',
    ],
    "user_input": [
        r'input\s*\(',
        r'request\.(form|args|json|data)',
        r'sys\.argv',
        r'argparse',
    ],
    "sensitive_paths": [
        r'/etc/',
        r'/root/',
        r'/mnt/c/',
        r'~/.ssh',
        r'\.env',
        r'credentials',
        r'secrets',
    ],
}

# File extensions to scan
SCANNABLE_EXTENSIONS = {
    '.py', '.js', '.ts', '.jsx', '.tsx', '.java', '.go', '.rb',
    '.php', '.cs', '.cpp', '.c', '.rs', '.swift', '.kt',
    '.sh', '.bash', '.zsh', '.ps1', '.bat', '.cmd',
    '.yaml', '.yml', '.json', '.toml', '.ini', '.cfg', '.conf',
    '.env', '.env.local', '.env.example',
}

# Files to skip
SKIP_PATTERNS = {
    'node_modules', '__pycache__', '.git', '.venv', 'venv',
    'env', '.env', 'dist', 'build', '.next', '.nuxt',
    'vendor', 'packages', '.idea', '.vscode',
}


@dataclass
class CodeFinding:
    """A security-relevant finding in code."""
    category: str
    pattern: str
    file_path: str
    line_number: int
    line_content: str
    risk_level: str = "MEDIUM"
    recommendation: str = ""


@dataclass
class AppProfile:
    """Profile of the analyzed application."""
    app_path: str
    app_name: str
    languages: dict[str, int] = field(default_factory=dict)
    frameworks: list[str] = field(default_factory=list)
    total_files: int = 0
    total_lines: int = 0
    findings: list[CodeFinding] = field(default_factory=list)
    entry_points: list[str] = field(default_factory=list)
    external_services: list[str] = field(default_factory=list)
    sensitive_files: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "app_path": self.app_path,
            "app_name": self.app_name,
            "languages": self.languages,
            "frameworks": self.frameworks,
            "total_files": self.total_files,
            "total_lines": self.total_lines,
            "findings_count": len(self.findings),
            "findings_by_category": self._findings_by_category(),
            "entry_points": self.entry_points,
            "external_services": self.external_services,
            "sensitive_files": self.sensitive_files,
        }

    def _findings_by_category(self) -> dict:
        counts = {}
        for f in self.findings:
            counts[f.category] = counts.get(f.category, 0) + 1
        return counts


@dataclass
class SecurityPlan:
    """Generated security plan for the app."""
    app_name: str
    risk_summary: str
    critical_risks: list[dict] = field(default_factory=list)
    recommended_rules: list[dict] = field(default_factory=list)
    allowed_paths: list[str] = field(default_factory=list)
    blocked_paths: list[str] = field(default_factory=list)
    egress_rules: list[dict] = field(default_factory=list)
    secrets_to_vault: list[str] = field(default_factory=list)
    monitoring_points: list[str] = field(default_factory=list)
    agentcage_config: dict = field(default_factory=dict)

    def to_markdown(self) -> str:
        """Generate readable security plan."""
        md = f"# 🔒 Security Plan: {self.app_name}\n\n"
        md += f"## Risk Summary\n{self.risk_summary}\n\n"

        if self.critical_risks:
            md += "## ⚠️ Critical Risks\n"
            for risk in self.critical_risks:
                md += f"- **{risk['title']}**: {risk['description']}\n"
                md += f"  - Mitigation: {risk['mitigation']}\n"
            md += "\n"

        if self.secrets_to_vault:
            md += "## 🔐 Secrets to Move to Vault\n"
            for secret in self.secrets_to_vault:
                md += f"- `{secret}`\n"
            md += "\n"

        if self.allowed_paths:
            md += "## 📁 Allowed Filesystem Paths\n"
            for path in self.allowed_paths:
                md += f"- `{path}`\n"
            md += "\n"

        if self.blocked_paths:
            md += "## 🚫 Blocked Paths\n"
            for path in self.blocked_paths:
                md += f"- `{path}`\n"
            md += "\n"

        if self.recommended_rules:
            md += "## 📋 Recommended Security Rules\n"
            for rule in self.recommended_rules:
                md += f"### {rule['name']}\n"
                md += f"{rule['description']}\n"
                if 'implementation' in rule:
                    md += f"```python\n{rule['implementation']}\n```\n"
                md += "\n"

        if self.monitoring_points:
            md += "## 👁️ Monitoring Points\n"
            for point in self.monitoring_points:
                md += f"- {point}\n"
            md += "\n"

        return md


ANALYZER_SYSTEM_PROMPT = """You are an expert application security architect. Your role is to analyze application code profiles and generate comprehensive, tailored security plans.

You have deep knowledge of:
- OWASP Top 10 (Web and LLM)
- MITRE ATT&CK Framework
- Secure coding practices for all major languages
- AI agent security (prompt injection, data exfiltration)
- Zero-trust architecture principles

When analyzing an app profile, consider:
1. **Attack Surface**: What entry points exist? What can be exploited?
2. **Data Flow**: Where does sensitive data go? Who can access it?
3. **Trust Boundaries**: What's internal vs external? What's trusted?
4. **Secrets Management**: Are credentials properly protected?
5. **AI-Specific Risks**: If it's an AI agent, what injection risks exist?

Generate practical, implementable security measures - not theoretical ideals."""


class SecurityAnalyzer:
    """
    Analyzes applications and generates custom security plans.

    Features:
    - Scans codebase for security-relevant patterns
    - Identifies languages, frameworks, and architecture
    - Uses Claude AI to generate tailored security plan
    - Outputs AgentCage configuration
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        model: str = "claude-sonnet-4-20250514"
    ):
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY")
        self.model = model
        self.profile: Optional[AppProfile] = None
        self.plan: Optional[SecurityPlan] = None

        if HAS_ANTHROPIC and self.api_key:
            self._client = anthropic.Anthropic(api_key=self.api_key)
        else:
            self._client = None

    def analyze_app(
        self,
        app_path: str,
        max_files: int = 500,
        max_file_size: int = 100000
    ) -> AppProfile:
        """
        Scan an application and build a security profile.

        Args:
            app_path: Path to the application root
            max_files: Maximum files to scan
            max_file_size: Skip files larger than this (bytes)

        Returns:
            AppProfile with findings and metadata
        """
        app_path = Path(app_path).resolve()

        self.profile = AppProfile(
            app_path=str(app_path),
            app_name=app_path.name
        )

        files_scanned = 0

        # Walk the directory tree
        for root, dirs, files in os.walk(app_path):
            # Skip unwanted directories
            dirs[:] = [d for d in dirs if d not in SKIP_PATTERNS]

            for filename in files:
                if files_scanned >= max_files:
                    break

                file_path = Path(root) / filename
                ext = file_path.suffix.lower()

                # Check if scannable
                if ext not in SCANNABLE_EXTENSIONS:
                    # Also check for dotfiles like .env
                    if not filename.startswith('.'):
                        continue

                # Skip large files
                try:
                    if file_path.stat().st_size > max_file_size:
                        continue
                except OSError:
                    continue

                self._scan_file(file_path)
                files_scanned += 1

                # Track language
                if ext in {'.py'}:
                    self.profile.languages['Python'] = self.profile.languages.get('Python', 0) + 1
                elif ext in {'.js', '.jsx'}:
                    self.profile.languages['JavaScript'] = self.profile.languages.get('JavaScript', 0) + 1
                elif ext in {'.ts', '.tsx'}:
                    self.profile.languages['TypeScript'] = self.profile.languages.get('TypeScript', 0) + 1
                elif ext in {'.go'}:
                    self.profile.languages['Go'] = self.profile.languages.get('Go', 0) + 1
                elif ext in {'.java'}:
                    self.profile.languages['Java'] = self.profile.languages.get('Java', 0) + 1
                elif ext in {'.rb'}:
                    self.profile.languages['Ruby'] = self.profile.languages.get('Ruby', 0) + 1

        self.profile.total_files = files_scanned

        # Detect frameworks
        self._detect_frameworks(app_path)

        # Find entry points
        self._find_entry_points(app_path)

        print(f"✅ Scanned {files_scanned} files, found {len(self.profile.findings)} security-relevant patterns")

        return self.profile

    def _scan_file(self, file_path: Path):
        """Scan a single file for security patterns."""
        try:
            content = file_path.read_text(encoding='utf-8', errors='ignore')
        except Exception:
            return

        lines = content.split('\n')
        self.profile.total_lines += len(lines)

        rel_path = str(file_path.relative_to(self.profile.app_path))

        # Check for sensitive files
        filename_lower = file_path.name.lower()
        if any(s in filename_lower for s in ['secret', 'credential', 'password', '.env', 'key']):
            self.profile.sensitive_files.append(rel_path)

        # Scan each category of patterns
        for category, patterns in CODE_PATTERNS.items():
            for pattern in patterns:
                try:
                    regex = re.compile(pattern, re.IGNORECASE)
                    for line_num, line in enumerate(lines, 1):
                        if regex.search(line):
                            # Determine risk level
                            risk = "HIGH" if category in ['api_keys', 'command_execution'] else "MEDIUM"

                            finding = CodeFinding(
                                category=category,
                                pattern=pattern,
                                file_path=rel_path,
                                line_number=line_num,
                                line_content=line.strip()[:100],
                                risk_level=risk
                            )
                            self.profile.findings.append(finding)
                except re.error:
                    continue

    def _detect_frameworks(self, app_path: Path):
        """Detect frameworks used in the app."""
        frameworks = []

        # Check for common framework indicators
        indicators = {
            'requirements.txt': ['flask', 'django', 'fastapi', 'langchain', 'openai', 'anthropic'],
            'package.json': ['react', 'vue', 'angular', 'next', 'express', 'nest'],
            'Cargo.toml': ['actix', 'rocket', 'axum'],
            'go.mod': ['gin', 'echo', 'fiber'],
            'Gemfile': ['rails', 'sinatra'],
        }

        for manifest, checks in indicators.items():
            manifest_path = app_path / manifest
            if manifest_path.exists():
                try:
                    content = manifest_path.read_text().lower()
                    for framework in checks:
                        if framework in content:
                            frameworks.append(framework.title())
                except Exception:
                    pass

        # Check for AI agent indicators
        ai_indicators = ['langchain', 'openai', 'anthropic', 'autogpt', 'openclaw', 'agentcage']
        for f in self.profile.sensitive_files + [str(p) for p in app_path.glob('**/*.py')]:
            if any(ind in f.lower() for ind in ai_indicators):
                if 'AI Agent' not in frameworks:
                    frameworks.append('AI Agent')
                break

        self.profile.frameworks = list(set(frameworks))

    def _find_entry_points(self, app_path: Path):
        """Find application entry points."""
        entry_points = []

        common_entries = [
            'main.py', 'app.py', 'server.py', 'index.py', 'run.py',
            'index.js', 'app.js', 'server.js', 'main.js',
            'main.go', 'cmd/main.go',
            'manage.py', 'wsgi.py', 'asgi.py',
        ]

        for entry in common_entries:
            if (app_path / entry).exists():
                entry_points.append(entry)

        self.profile.entry_points = entry_points

    def generate_security_plan(self) -> SecurityPlan:
        """
        Use Claude to generate a comprehensive security plan.

        Returns:
            SecurityPlan tailored to the analyzed app
        """
        if not self.profile:
            raise ValueError("Must call analyze_app() first")

        if not self._client:
            # Generate basic plan without AI
            return self._generate_basic_plan()

        # Build prompt with app profile
        profile_summary = json.dumps(self.profile.to_dict(), indent=2)

        # Sample of high-risk findings
        high_risk_findings = [
            f.to_dict() if hasattr(f, 'to_dict') else {
                "category": f.category,
                "file": f.file_path,
                "line": f.line_number,
                "content": f.line_content
            }
            for f in self.profile.findings[:50]
            if f.risk_level == "HIGH"
        ]

        prompt = f"""Analyze this application and generate a comprehensive security plan.

## Application Profile
```json
{profile_summary}
```

## High-Risk Findings (sample)
```json
{json.dumps(high_risk_findings, indent=2)}
```

Generate a security plan with:
1. **risk_summary**: 2-3 sentence overview of the security posture
2. **critical_risks**: List of {{title, description, mitigation}} for top risks
3. **secrets_to_vault**: Environment variables/API keys that should be in secure vault
4. **allowed_paths**: Filesystem paths the app legitimately needs access to
5. **blocked_paths**: Paths that should be blocked (sensitive system paths)
6. **recommended_rules**: Custom security rules for this specific app
7. **monitoring_points**: What to monitor for anomalies
8. **egress_rules**: What outbound connections are legitimate

Respond with JSON only, matching this structure:
{{
    "risk_summary": "...",
    "critical_risks": [...],
    "secrets_to_vault": [...],
    "allowed_paths": [...],
    "blocked_paths": [...],
    "recommended_rules": [...],
    "monitoring_points": [...],
    "egress_rules": [...]
}}"""

        try:
            response = self._client.messages.create(
                model=self.model,
                max_tokens=4000,
                system=ANALYZER_SYSTEM_PROMPT,
                messages=[{"role": "user", "content": prompt}]
            )

            response_text = response.content[0].text

            # Parse JSON from response
            json_match = re.search(r'\{[\s\S]*\}', response_text)
            if json_match:
                data = json.loads(json_match.group())
            else:
                return self._generate_basic_plan()

            self.plan = SecurityPlan(
                app_name=self.profile.app_name,
                risk_summary=data.get('risk_summary', ''),
                critical_risks=data.get('critical_risks', []),
                secrets_to_vault=data.get('secrets_to_vault', []),
                allowed_paths=data.get('allowed_paths', []),
                blocked_paths=data.get('blocked_paths', []),
                recommended_rules=data.get('recommended_rules', []),
                monitoring_points=data.get('monitoring_points', []),
                egress_rules=data.get('egress_rules', [])
            )

            # Generate AgentCage config
            self.plan.agentcage_config = self._generate_config()

            return self.plan

        except Exception as e:
            print(f"⚠️ Claude analysis failed: {e}")
            return self._generate_basic_plan()

    def _generate_basic_plan(self) -> SecurityPlan:
        """Generate a basic plan without AI (fallback)."""
        if not self.profile:
            raise ValueError("Must call analyze_app() first")

        # Extract secrets from findings
        secrets = []
        for f in self.profile.findings:
            if f.category == 'env_access':
                # Try to extract variable name
                match = re.search(r'["\']([A-Z_]+)["\']', f.line_content)
                if match:
                    secrets.append(match.group(1))

        secrets = list(set(secrets))

        self.plan = SecurityPlan(
            app_name=self.profile.app_name,
            risk_summary=f"Found {len(self.profile.findings)} security-relevant patterns across {self.profile.total_files} files.",
            critical_risks=[
                {
                    "title": f"{f.category} in {f.file_path}",
                    "description": f.line_content[:50],
                    "mitigation": "Review and secure this pattern"
                }
                for f in self.profile.findings[:5]
                if f.risk_level == "HIGH"
            ],
            secrets_to_vault=secrets[:20],
            allowed_paths=[
                f"~/{self.profile.app_name}/",
                f"{self.profile.app_path}/",
            ],
            blocked_paths=[
                "/mnt/c/",
                "/etc/shadow",
                "/root/",
                "~/.ssh/",
            ],
            monitoring_points=[
                "Secret access attempts",
                "File operations outside allowed paths",
                "Outbound network connections",
            ]
        )

        self.plan.agentcage_config = self._generate_config()
        return self.plan

    def _generate_config(self) -> dict:
        """Generate AgentCage configuration."""
        if not self.plan:
            return {}

        return {
            "cage_dir": "~/.agentcage",
            "allowed_paths": self.plan.allowed_paths,
            "blocked_paths": self.plan.blocked_paths,
            "guardian": {
                "enabled": True,
                "model": "claude-sonnet-4-20250514",
                "auto_block_threshold": "HIGH"
            },
            "vault": {
                "secrets": self.plan.secrets_to_vault
            },
            "monitoring": {
                "audit_log": True,
                "anomaly_detection": True,
                "alert_on": ["HIGH", "CRITICAL"]
            }
        }

    def generate_agentcage_config(self, output_path: Optional[str] = None) -> str:
        """
        Generate AgentCage configuration file.

        Args:
            output_path: Where to save the config (optional)

        Returns:
            Configuration as Python code
        """
        if not self.plan:
            self.generate_security_plan()

        config_code = f'''"""
AgentCage Configuration for {self.plan.app_name}
Auto-generated by Security Analyzer
"""

from agentcage.openclaw_integration import AgentCageMiddleware, initialize_guardian

# Initialize middleware with app-specific settings
middleware = AgentCageMiddleware(
    allowed_paths={json.dumps(self.plan.allowed_paths, indent=8)}
)

# Activate security
middleware.activate()

# Enable AI-powered protection
middleware.enable_guardian(
    model="claude-sonnet-4-20250514",
    auto_block_threshold="HIGH",
    on_threat_detected=lambda r: print(f"⚠️ THREAT: {{r.threat_type}} - {{r.reasoning}}")
)

# Secrets to migrate to vault:
# {chr(10).join(f"# - {s}" for s in self.plan.secrets_to_vault[:10])}

# Monitoring points:
# {chr(10).join(f"# - {m}" for m in self.plan.monitoring_points)}

print("🔒 AgentCage configured for {self.plan.app_name}")
'''

        if output_path:
            Path(output_path).write_text(config_code)
            print(f"✅ Config saved to {output_path}")

        return config_code

    def print_report(self):
        """Print a summary report."""
        if not self.profile:
            print("No analysis performed yet. Call analyze_app() first.")
            return

        print("\n" + "=" * 60)
        print(f"🔍 Security Analysis: {self.profile.app_name}")
        print("=" * 60)

        print(f"\n📊 Overview:")
        print(f"   Files scanned: {self.profile.total_files}")
        print(f"   Lines of code: {self.profile.total_lines:,}")
        print(f"   Languages: {', '.join(self.profile.languages.keys()) or 'Unknown'}")
        print(f"   Frameworks: {', '.join(self.profile.frameworks) or 'None detected'}")

        print(f"\n⚠️ Findings by Category:")
        for category, count in self.profile._findings_by_category().items():
            print(f"   {category}: {count}")

        if self.profile.sensitive_files:
            print(f"\n🔐 Sensitive Files Found:")
            for f in self.profile.sensitive_files[:10]:
                print(f"   - {f}")

        if self.plan:
            print(f"\n📋 Security Plan Generated:")
            print(f"   {self.plan.risk_summary}")
            print(f"   Critical risks: {len(self.plan.critical_risks)}")
            print(f"   Secrets to vault: {len(self.plan.secrets_to_vault)}")
            print(f"   Custom rules: {len(self.plan.recommended_rules)}")

        print("\n" + "=" * 60)


# ─── CLI ─────────────────────────────────────────────────

def main():
    """CLI for security analyzer."""
    import sys

    if len(sys.argv) < 2:
        print("Usage: python security_analyzer.py <app_path> [--output config.py]")
        sys.exit(1)

    app_path = sys.argv[1]
    output_path = None

    if "--output" in sys.argv:
        idx = sys.argv.index("--output")
        if idx + 1 < len(sys.argv):
            output_path = sys.argv[idx + 1]

    analyzer = SecurityAnalyzer()

    print(f"🔍 Analyzing {app_path}...")
    analyzer.analyze_app(app_path)

    print(f"🤖 Generating security plan...")
    analyzer.generate_security_plan()

    analyzer.print_report()

    if output_path:
        analyzer.generate_agentcage_config(output_path)

    # Also save the plan as markdown
    if analyzer.plan:
        plan_path = Path(app_path) / "SECURITY_PLAN.md"
        plan_path.write_text(analyzer.plan.to_markdown())
        print(f"\n📄 Security plan saved to {plan_path}")


if __name__ == "__main__":
    main()
