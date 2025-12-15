"""
Hardcoded secrets scanner.
"""

import re
import zipfile
from pathlib import Path
from typing import List
import tempfile
import os

try:
    from detect_secrets import SecretsCollection
    from detect_secrets.plugins import aws_keys, base, hex_high_entropy_strings, private_key
except ImportError:
    SecretsCollection = None

from .models import SecretFinding

# Common regex patterns
SECRET_PATTERNS = {
    "api_key": r"api[_-]?key['\"]?[:=]['\"]?[a-zA-Z0-9]{20,}['\"]?",
    "private_key": r"-----BEGIN [A-Z ]+ PRIVATE KEY-----",
    "aws_key": r"(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16})",
    "password": r"(?i)password['\"]?[:=]['\"]?[^'\"]{4,50}['\"]?",
    "jwt_secret": r"(?i)(jwt[_-]?secret|secret[_-]?key)['\"]?[:=]['\"]?(.*?)['\"]?",
}

def scan_secrets(apk_path: str) -> List[SecretFinding]:
    """Scan APK for hardcoded secrets."""
    findings = []

    with zipfile.ZipFile(apk_path, 'r') as zf:
        for name in zf.namelist():
            if any(skip in name.lower() for skip in ['meta-inf/', 'resources.arsc']):
                continue

            try:
                content = zf.read(name).decode('utf-8', errors='ignore')
            except:
                continue  # binary

            # Custom regex
            for secret_type, pattern in SECRET_PATTERNS.items():
                matches = re.finditer(pattern, content, re.MULTILINE)
                for match in matches:
                    masked = match.group(0)[:10] + "..." if len(match.group(0)) > 10 else match.group(0)
                    findings.append(
                        SecretFinding(
                            type=secret_type,
                            value=masked,
                            file_path=name,
                            confidence=0.8,
                        )
                    )

            # detect-secrets
            if SecretsCollection:
                with tempfile.NamedTemporaryFile(mode='w', suffix=Path(name).suffix, delete=False) as tmp:
                    tmp.write(content)
                    tmp_path = tmp.name

                sc = SecretsCollection()
                with open(tmp_path, 'r') as f:
                    sc.scan_file(f, name)
                for plugin_name, secrets in sc.secrets_list.items():
                    for line_num, secret in secrets.items():
                        findings.append(
                            SecretFinding(
                                type=plugin_name,
                                value=str(secret.matched_regex)[:20] + "...",
                                file_path=name,
                                line=line_num,
                                confidence=secret.secret.score,
                            )
                        )
                os.unlink(tmp_path)

    return findings
