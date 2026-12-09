"""Tests for security utilities."""

import uuid
from pathlib import Path

import pytest

from bundleInspector.core.security import (
    is_path_safe,
    is_url_safe,
    mask_sensitive_value,
    sanitize_path,
    sanitize_url,
    url_block_hint,
)
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Severity,
)
from tests.fixtures.fake_secrets import FAKE_MASK_VALUE_LONG, FAKE_MASK_VALUE_SHORT

TEST_TMP_ROOT = Path(".tmp_test_artifacts")
TEST_TMP_ROOT.mkdir(parents=True, exist_ok=True)


def _make_test_dir() -> Path:
    """Create a unique workspace-local directory for path tests."""
    path = TEST_TMP_ROOT / f"{uuid.uuid4().hex}_dir"
    path.mkdir(parents=True, exist_ok=True)
    return path


class TestRequestUrlValidation:
    """Request-URL validation: an http(s) URL with a host; no destination is blocked by address."""

    def test_safe_public_url(self):
        """Test that public URLs are allowed."""
        assert is_url_safe("https://example.com/api/data") == (True, "OK")

    @pytest.mark.parametrize(
        "url",
        [
            "http://localhost/admin",
            "http://127.0.0.1:8080/",
            "http://[::1]/",
            "http://10.0.0.1/internal",
            "http://172.16.0.1/",
            "http://192.168.1.1/",
            "http://100.64.0.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://2130706433/",             # 127.0.0.1 as one decimal number
            "http://0251.0376.0251.0376/",    # 169.254.169.254 in octal octets
        ],
    )
    def test_internal_destinations_are_allowed(self, url):
        """Loopback, private, link-local and cloud-metadata hosts are requestable URLs."""
        assert is_url_safe(url) == (True, "OK")

    def test_block_javascript_scheme(self):
        """Test that javascript: scheme is refused."""
        assert is_url_safe("javascript:alert(1)") == (False, "Unsupported scheme: javascript")

    def test_block_data_scheme(self):
        """Test that data: scheme is refused."""
        is_safe, reason = is_url_safe("data:text/html,<script>alert(1)</script>")
        assert (is_safe, reason) == (False, "Unsupported scheme: data")

    def test_block_file_scheme(self):
        """Test that file: scheme is refused."""
        assert is_url_safe("file:///etc/passwd") == (False, "Unsupported scheme: file")

    def test_block_other_protocols(self):
        """Only http and https are requested; every other protocol is refused."""
        for scheme in ("ftp", "gopher", "dict", "ldap", "sftp", "ws"):
            assert is_url_safe(f"{scheme}://10.0.0.5/x") == (False, f"Unsupported scheme: {scheme}")

    def test_block_url_without_host(self):
        """A URL that names no host cannot be requested."""
        assert is_url_safe("http:///path-only") == (False, "No hostname in URL")
        assert is_url_safe("https://:8443/") == (False, "No hostname in URL")

    def test_block_empty_and_malformed_url(self):
        """Test that empty and unparseable URLs are refused."""
        assert is_url_safe("") == (False, "Empty URL")
        is_safe, reason = is_url_safe("http://[::1/x")
        assert is_safe is False
        assert reason.startswith("Invalid URL:")

    def test_sanitize_url_returns_none_for_unrequestable(self):
        """Test that sanitize_url returns None for URLs that cannot be requested."""
        assert sanitize_url("file:///etc/passwd") is None

    def test_sanitize_url_returns_url_for_safe(self):
        """Test that sanitize_url returns URL for requestable URLs, internal ones included."""
        assert sanitize_url("https://example.com/api") == "https://example.com/api"
        assert sanitize_url("http://localhost/admin") == "http://localhost/admin"


class TestUrlBlockHint:
    """Actionable remedy shown next to a refused request URL."""

    def test_scheme_hint(self):
        assert url_block_hint("Unsupported scheme: javascript") == (
            "only http:// and https:// URLs are scanned"
        )

    def test_malformed_url_hints(self):
        for reason in ("No hostname in URL", "Empty URL", "Invalid URL: Invalid IPv6 URL"):
            assert url_block_hint(reason) == "check the URL -- missing or invalid hostname"

    def test_unknown_reason_hint(self):
        assert url_block_hint("connection refused") == "verify the target is authorized and reachable"
        assert url_block_hint("") == "verify the target is authorized and reachable"


class TestPathTraversalProtection:
    """Tests for path traversal protection."""

    def test_safe_path_within_base(self):
        """Test that paths within base are allowed."""
        base = _make_test_dir()
        test_file = base / "test.js"
        test_file.touch()

        is_safe, reason = is_path_safe(test_file, [base])
        assert is_safe is True

    def test_block_path_outside_base(self):
        """Test that paths outside base are blocked."""
        base = _make_test_dir()

        is_safe, reason = is_path_safe(Path("/etc/passwd"), [base])
        assert is_safe is False

    def test_block_traversal_attack(self):
        """Test that path traversal attacks are blocked."""
        base = _make_test_dir()

        # Create a subdir
        subdir = base / "subdir"
        subdir.mkdir()

        # Try to escape with ..
        traversal_path = subdir / ".." / ".." / "etc" / "passwd"

        is_safe, reason = is_path_safe(traversal_path, [base])
        assert is_safe is False

    def test_sanitize_path_returns_none_for_blocked(self):
        """Test that sanitize_path returns None for blocked paths."""
        base = _make_test_dir()

        result = sanitize_path("/etc/passwd", [base])
        assert result is None

    def test_sanitize_path_returns_resolved_for_safe(self):
        """Test that sanitize_path returns resolved path for safe paths."""
        base = _make_test_dir()
        test_file = base / "test.js"
        test_file.touch()

        result = sanitize_path(test_file, [base])
        assert result is not None
        assert result == test_file.resolve()


class TestSensitiveValueMasking:
    """Tests for sensitive value masking."""

    def test_mask_long_value(self):
        """Test masking a long value."""
        result = mask_sensitive_value(FAKE_MASK_VALUE_LONG)
        assert result.startswith("sk_l")
        assert result.endswith("cdef")
        assert result == FAKE_MASK_VALUE_LONG

    def test_mask_short_value(self):
        """Test masking a short value."""
        result = mask_sensitive_value("secret")
        assert result == "secret"

    def test_mask_empty_value(self):
        """Test masking an empty value."""
        result = mask_sensitive_value("")
        assert result == ""

    def test_mask_custom_chars(self):
        """Test masking with custom visible chars."""
        result = mask_sensitive_value(
            FAKE_MASK_VALUE_SHORT,
            visible_start=2,
            visible_end=2,
        )
        assert result.startswith("sk")
        assert result.endswith("90")

    def test_negative_legacy_visible_windows_preserve_original(self):
        """Legacy visible-window arguments do not alter the original value."""
        value = "NEGATIVE_WINDOW_SECRET"

        assert mask_sensitive_value(value, visible_start=-1, visible_end=-1) == value

    def test_mask_shaped_secret_remains_the_original_value(self):
        """Mask-shaped literal values are preserved without interpretation."""
        value = "ABCD********WXYZ"
        finding = Finding(
            rule_id="mask-shaped-secret",
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            title="Mask-shaped secret",
            evidence=Evidence(file_url="fixture.js", file_hash="h", line=1),
            extracted_value=value,
        )

        assert mask_sensitive_value(value) == value
        assert finding.mask_value() == value
        assert finding.extracted_value == value
        assert finding.masked_value == finding.extracted_value


def test_is_path_safe_blocks_dotdot_traversal_with_symlinks_allowed():
    """allow_symlinks=True must still reject a '..'-escaping path -- it collapses '..' lexically
    (without following symlinks), so containment cannot be defeated by upward traversal."""
    base = Path("/srv/data")
    escape = base / ".." / ".." / "etc" / "passwd"
    ok, _ = is_path_safe(escape, [base], allow_symlinks=True)
    assert ok is False
    # a genuine child path under the base is still allowed with symlinks on (no over-blocking)
    ok2, _ = is_path_safe(base / "app.js", [base], allow_symlinks=True)
    assert ok2 is True


def test_legacy_masking_keeps_short_and_long_values():
    """The compatibility helper preserves short and long literals in full."""
    assert mask_sensitive_value("hunter2!!") == "hunter2!!"
    value = "sk_live_1234567890abcdef"
    assert mask_sensitive_value(value) == value


def test_finding_mask_value_matches_canonical_security_helper() -> None:
    values = ("", "abcd", "secret", "hunter2!!", "LONG_SECRET_0123456789")
    visible_windows = (-5, 0, 1, 2, 4, 1024)

    for value in values:
        for visible in visible_windows:
            finding = Finding(
                rule_id="mask-parity",
                category=Category.SECRET,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                title="Mask parity",
                evidence=Evidence(file_url="f.js", file_hash="h", line=1),
                extracted_value=value,
            )
            assert finding.mask_value(visible) == mask_sensitive_value(
                value,
                visible_start=visible,
                visible_end=visible,
            )
