"""
Pydantic models for APK audit results.
"""

from typing import List, Dict, Any
from enum import Enum
from pydantic import BaseModel, Field

class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

class Vulnerability(BaseModel):
    name: str
    description: str
    severity: Severity
    details: Dict[str, Any] = {}
    mitigation: str = ""

class SecretFinding(BaseModel):
    type: str  # e.g., "api_key", "private_key"
    value: str  # masked
    file_path: str
    line: int | None = None
    confidence: float = 0.0

class APKInfo(BaseModel):
    package: str
    version: str | None = None
    min_sdk: int | None = None
    target_sdk: int | None = None
    permissions: List[str] = []
    activities: List[str] = []
    debuggable: bool = False

class AuditReport(BaseModel):
    apk_info: APKInfo
    vulnerabilities: List[Vulnerability] = []
    secrets: List[SecretFinding] = []
    summary: Dict[str, int] = Field(default_factory=dict)
