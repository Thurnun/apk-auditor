</content>

<write_to_file>
<path>tests/test_analyzer.py</path>
<content>"""
Basic tests (add sample APK to tests/data/).
"""

import pytest
from apk_auditor.analyzer import analyze
# from apk_auditor.secrets import scan_secrets

def test_analyze():
    # pytest.skip("Provide test APK")
    pytest.skip("Integration test: run with real APK")
    # report = analyze("tests/data/vuln.apk")
    # assert report.vulnerabilities

def test_secrets():
    pytest.skip("Provide test APK")
