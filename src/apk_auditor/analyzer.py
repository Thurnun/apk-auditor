"""
Vulnerability analyzer using androguard.
"""

from pathlib import Path
from typing import List
import zipfile
import xml.etree.ElementTree as ET

try:
    from androguard.core.apk import APK
    # from androguard.core.androconf import show_logging  # Removed in androguard v4
    from androguard.misc import AnalyzeAPK
except ImportError:
    APK = None
    AnalyzeAPK = None
    # show_logging = None

from .models import APKInfo, Vulnerability, Severity, AuditReport

DANGEROUS_PERMS = {
    "android.permission.READ_SMS",
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.WRITE_SMS",
    "android.permission.READ_CONTACTS",
    # add more
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
}

def analyze(apk_path: str) -> AuditReport:
    """Analyze APK for vulnerabilities."""
    vulns = []

    if APK is None:
        raise ImportError("androguard not installed. pip install -e .")

    # show_logging()  # Not available in androguard v4
    a, d, dx = AnalyzeAPK(apk_path)

    # Compute debuggable
    debuggable = False
    try:
        manifest = a.get_android_manifest_xml()
        if manifest is not None:
            app = manifest.find(".//application")
            if app is not None:
                debuggable = app.get("{http://schemas.android.com/apk/res/android}debuggable", "false").lower() == "true"
    except:
        pass

    min_sdk = int(a.get_min_sdk_version()) if a.get_min_sdk_version() else None
    target_sdk = int(a.get_target_sdk_version()) if a.get_target_sdk_version() else None

    # APKInfo
    apk_info = APKInfo(
        package=a.get_package(),
        version=a.get_androidversion_name(),
        min_sdk=min_sdk,
        target_sdk=target_sdk,
        permissions=a.get_permissions(),
        activities=a.get_activities(),
        debuggable=debuggable,
    )

    # Vulns
    if apk_info.debuggable:
        vulns.append(
            Vulnerability(
                name="Debuggable APK",
                description="APK has android:debuggable=true",
                severity=Severity.HIGH,
                mitigation="Set debuggable=false in production build.",
            )
        )

    # Dangerous permissions
    user_perms = set(apk_info.permissions)
    dangerous = user_perms & DANGEROUS_PERMS
    if dangerous:
        vulns.append(
            Vulnerability(
                name="Dangerous Permissions",
                description=f"Uses dangerous perms: {', '.join(dangerous)}",
                severity=Severity.MEDIUM,
                details={"perms": list(dangerous)},
                mitigation="Justify or remove unnecessary permissions.",
            )
        )

    # allowBackup
    try:
        manifest = a.get_android_manifest_xml()
        if manifest is not None:
            app = manifest.find(".//application")
            if app is not None:
                allow_backup = app.get("{http://schemas.android.com/apk/res/android}allowBackup", "true")
                if allow_backup != "false":
                    vulns.append(
                        Vulnerability(
                            name="Backup Allowed",
                            description="allowBackup=true (default), data can be backed up.",
                            severity=Severity.MEDIUM,
                            mitigation="Set allowBackup=false.",
                        )
                    )
    except:
        pass  # manifest parse fail

    # Exported components
    try:
        manifest = a.get_android_manifest_xml()
        if manifest is not None:
            activities_elem = manifest.findall(".//activity")
            exported_count = sum(
                1
                for act in activities_elem
                if act.get("{http://schemas.android.com/apk/res/android}exported") == "true"
            )
            if exported_count > 0:
                vulns.append(
                    Vulnerability(
                        name="Exported Activities",
                        description=f"{exported_count} exported activities.",
                        severity=Severity.LOW,
                        details={"count": exported_count},
                        mitigation="Set exported=false unless needed.",
                    )
                )
        else:
            pass
    except:
        pass

    # Old target SDK
    if apk_info.target_sdk and apk_info.target_sdk < 30:
        vulns.append(
            Vulnerability(
                name="Outdated Target SDK",
                description=f"Target SDK {apk_info.target_sdk} < 30",
                severity=Severity.MEDIUM,
                mitigation="Update to latest SDK.",
            )
        )

    # TODO: more checks - HTTP, WebView, cert pinning, etc.

    report = AuditReport(
        apk_info=apk_info,
        vulnerabilities=vulns,
        secrets=[],
        summary={
            "total_vulns": len(vulns),
            "high_critical": len([v for v in vulns if v.severity in (Severity.HIGH, Severity.CRITICAL)]),
        },
    )
    return report
