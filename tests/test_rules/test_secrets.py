"""Tests for secret detector.

All token/key strings in this module are intentionally fake sample values for
regression testing. They are not live credentials.
"""

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.secrets import SecretDetector
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Confidence, Severity
from tests.fixtures.fake_secrets import (
    FAKE_AWS_ACCESS_KEY,
    FAKE_GITHUB_PAT,
    FAKE_MAILGUN_API_KEY,
    FAKE_MAILGUN_PRIVATE_KEY,
    FAKE_STRIPE_LIVE,
)


class TestSecretDetector:
    """Tests for SecretDetector."""

    @pytest.fixture
    def detector(self):
        return SecretDetector()

    @pytest.fixture
    def context(self):
        return AnalysisContext(
            file_url="https://example.com/app.js",
            file_hash="abc123",
            source_content="",
        )

    def _analyze(self, source: str, detector: SecretDetector, context: AnalysisContext):
        """Helper to analyze source code."""
        result = parse_js(source)
        assert result.success

        ir = build_ir(result.ast, context.file_url, context.file_hash)
        context.source_content = source

        return list(detector.match(ir, context))

    def _engine_analyze(self, source: str, context: AnalysisContext):
        """Helper to run the full rule engine with context filtering."""
        result = parse_js(source)
        assert result.success

        ir = build_ir(result.ast, context.file_url, context.file_hash)
        context.source_content = source

        engine = RuleEngine()
        engine.register_defaults()
        return engine.analyze(ir, context)

    def test_detect_aws_key(self, detector, context):
        """Test detection of AWS access key.

        FAKE_AWS_ACCESS_KEY is AWS's published documentation example, which is demoted to LOW and
        tagged (SEC-01); a real-shaped synthetic key keeps CRITICAL severity.
        """
        real_shaped_key = "AKIA" "4HXQ7TZPLM2N8RWK"
        source = """
        const AWS_KEY = "__AWS_ACCESS_KEY__";
        const DOC_KEY = "__AWS_DOC_KEY__";
        """.replace("__AWS_ACCESS_KEY__", real_shaped_key).replace(
            "__AWS_DOC_KEY__", FAKE_AWS_ACCESS_KEY
        )
        findings = self._analyze(source, detector, context)

        aws_findings = {f.extracted_value: f for f in findings if "aws" in f.value_type.lower()}
        assert aws_findings[real_shaped_key].severity == Severity.CRITICAL
        assert aws_findings[FAKE_AWS_ACCESS_KEY].severity == Severity.LOW
        assert "documentation_example" in aws_findings[FAKE_AWS_ACCESS_KEY].tags

    def test_detect_jwt(self, detector, context):
        """Test detection of JWT token."""
        source = """
        const token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        """
        findings = self._analyze(source, detector, context)

        assert len(findings) >= 1
        jwt_finding = next((f for f in findings if "jwt" in f.value_type.lower()), None)
        assert jwt_finding is not None

    def test_detect_stripe_key(self, detector, context):
        """Test detection of Stripe secret key."""
        source = """
        const stripeKey = "__STRIPE_LIVE__";
        """.replace("__STRIPE_LIVE__", FAKE_STRIPE_LIVE)
        findings = self._analyze(source, detector, context)

        assert len(findings) >= 1
        stripe_finding = next((f for f in findings if "stripe" in f.value_type.lower()), None)
        assert stripe_finding is not None
        assert stripe_finding.severity == Severity.CRITICAL

    def test_exclude_placeholder(self, detector, context):
        """Test exclusion of placeholder values."""
        source = """
        const key = "your-api-key-here";
        const test = "test_key_placeholder";
        """
        findings = self._analyze(source, detector, context)

        # Should not detect placeholders
        assert all("placeholder" not in f.extracted_value.lower() for f in findings)

    def test_password_help_prose_is_not_a_secret_but_a_passphrase_is(self, detector, context):
        source = """
        const errors = { password: "Password must contain at least 8 characters" };
        const password = "Password must be correct horse battery staple";
        """

        findings = self._analyze(source, detector, context)

        assert not any(
            finding.extracted_value == "Password must contain at least 8 characters"
            for finding in findings
        )
        assert any(
            finding.value_type == "generic_secret"
            and finding.extracted_value == "Password must be correct horse battery staple"
            for finding in findings
        )

    def test_detect_database_url(self, detector, context):
        """Test detection of database connection string."""
        source = """
        const dbUrl = "mongodb://user:password@localhost:27017/mydb";
        """
        findings = self._analyze(source, detector, context)

        assert len(findings) >= 1
        db_finding = next(
            (
                f
                for f in findings
                if "mongodb" in f.value_type.lower() or "database" in f.value_type.lower()
            ),
            None,
        )
        assert db_finding is not None
        assert db_finding.severity == Severity.CRITICAL

    def test_detect_aws_secret_key_extracts_value_only(self, detector, context):
        """AWS secret extraction should not include assignment context or quotes."""
        source = """
        const config = "aws_secret_key = \\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\\"";
        """
        findings = self._analyze(source, detector, context)

        aws_secret = next((f for f in findings if f.value_type == "aws_secret_key"), None)
        assert aws_secret is not None
        assert aws_secret.extracted_value == "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

    def test_mailgun_api_key_requires_boundaries(self, detector, context):
        """Mailgun API keys should not match inside larger identifiers."""
        source = f'''
        const embedded = "prefix{FAKE_MAILGUN_API_KEY}suffix";
        const exact = "{FAKE_MAILGUN_API_KEY}";
        '''
        findings = self._analyze(source, detector, context)

        assert any(
            f.value_type == "mailgun_api_key" and f.extracted_value == FAKE_MAILGUN_API_KEY
            for f in findings
        )
        assert not any("prefixkey-" in f.extracted_value for f in findings)

    def test_mailgun_private_key_requires_terminal_boundary(self, detector, context):
        """Mailgun private key patterns should not match longer hex-dash identifiers."""
        source = f'''
        const embedded = "{FAKE_MAILGUN_PRIVATE_KEY}-z";
        const exact = "{FAKE_MAILGUN_PRIVATE_KEY}";
        '''
        findings = self._analyze(source, detector, context)

        assert any(
            f.value_type == "mailgun_private_key" and f.extracted_value == FAKE_MAILGUN_PRIVATE_KEY
            for f in findings
        )
        assert not any(
            f.value_type == "mailgun_private_key" and f.extracted_value.endswith("-z")
            for f in findings
        )

    def test_entropy_detection(self, detector, context):
        """Test high-entropy string detection."""
        source = """
        const secret = "aB3$kL9mN2pQ5rT8uW1xY4zA7cD0eF6gH";
        """
        findings = self._analyze(source, detector, context)

        # High entropy string should be flagged
        assert len(findings) >= 1

    def test_unrelated_argument_does_not_promote_entropy_confidence(
        self, detector, context
    ):
        secret = "aX9bY2cZmN4pQ7rT8sV1wU3xT5yS"
        findings = self._analyze(f'consume(auth, "{secret}");', detector, context)

        finding = next(
            result
            for result in findings
            if result.value_type == "potential_secret" and result.extracted_value == secret
        )
        assert finding.confidence == Confidence.LOW
        assert "entropy-no-context" in finding.tags
        assert finding.metadata["downgrade_reason"] == "no_secret_context"

    def test_entropy_context_does_not_rescan_the_full_source_line(
        self, detector, context, monkeypatch
    ):
        secret = "aX9bY2cZmN4pQ7rT8sV1wU3xT5yS"
        source = (
            'const authMode="public";'
            + "const ordinary=0;" * 80
            + f'const paletteLabel="{secret}";'
        )

        def fail_source_line(*_args, **_kwargs):
            raise AssertionError("generic entropy context performed a source-wide line scan")

        monkeypatch.setattr(detector, "_source_line", fail_source_line)
        findings = self._analyze(source, detector, context)
        finding = next(
            result
            for result in findings
            if result.value_type == "potential_secret" and result.extracted_value == secret
        )
        assert finding.confidence == Confidence.LOW
        assert finding.metadata["downgrade_reason"] == "no_secret_context"

    @pytest.mark.parametrize(
        "source",
        [
            "fetch('/inside-after-yield');",
            "const route = '/inside-after-yield';",
            "const credentialLabel = 'public'; fetch('/inside-after-yield');",
        ],
    )
    def test_root_absolute_single_segment_path_is_not_an_entropy_secret(
        self, source, detector, context
    ):
        findings = self._analyze(source, detector, context)

        assert not any(
            finding.value_type == "potential_secret"
            and finding.extracted_value == "/inside-after-yield"
            for finding in findings
        )

    @pytest.mark.parametrize(
        ("property_name", "expected_type"),
        [
            ("api_key", "potential_secret"),
            ("token", "generic_secret"),
            ("credential", "potential_secret"),
            ("password", "generic_secret"),
        ],
    )
    def test_slash_prefixed_entropy_secret_requires_exact_property_context(
        self, property_name, expected_type, detector, context
    ):
        secret = "/Ab3dEf5hIj7lMn9pQr2tUv4x"
        findings = self._analyze(
            f'const {property_name} = "{secret}";',
            detector,
            context,
        )

        assert any(
            finding.value_type == expected_type and finding.extracted_value == secret
            for finding in findings
        )

    def test_generic_assignment_retains_slash_prefixed_secret(self, detector, context):
        secret = "/opaque/value/Ab3dEf5hIj7lMn9pQr2tUv4x"
        findings = self._analyze(f'const password = "{secret}";', detector, context)

        assert any(
            finding.value_type == "generic_secret" and finding.extracted_value == secret
            for finding in findings
        )

    def test_path_context_preserves_multisegment_and_credential_url_semantics(self, detector):
        assert detector._is_excluded("/assets/build-Ab3dEf5hIj7l/chunk.js") is True
        assert (
            detector._is_excluded(
                "https://api.example.test/export?access_token=Ab3dEf5hIj7lMn9pQr2t"
            )
            is False
        )

    def test_slash_prefixed_named_provider_remains_detectable(self, detector, context):
        findings = self._analyze(f'const route = "/{FAKE_GITHUB_PAT}";', detector, context)

        assert any(
            finding.value_type == "github_pat" and finding.extracted_value == FAKE_GITHUB_PAT
            for finding in findings
        )

    @pytest.mark.parametrize("credential_word", ["secret", "key", "token", "pass"])
    def test_slash_prefixed_credential_vocabulary_remains_entropy_eligible(
        self, credential_word, detector, context
    ):
        secret = f"/{credential_word}-Ab3dEf5hIj7lMn9pQr2tUv4x"
        findings = self._analyze(f'const route = "{secret}";', detector, context)

        assert any(
            finding.value_type == "potential_secret" and finding.extracted_value == secret
            for finding in findings
        )

    @pytest.mark.parametrize("path_word", ["monkey", "passenger", "secretary", "tokenizer"])
    def test_slash_prefixed_path_credential_words_require_semantic_boundaries(
        self, path_word, detector, context
    ):
        path = f"/{path_word}-Ab3dEf5hIj7lMn9pQr2tUv4x"
        findings = self._analyze(f'const route = "{path}";', detector, context)

        assert not any(
            finding.value_type == "potential_secret" and finding.extracted_value == path
            for finding in findings
        )

    @pytest.mark.parametrize(
        "property_name",
        ["authorization", "bearer", "signingKey", "encryptionKey"],
    )
    def test_slash_prefixed_entropy_secret_accepts_exact_credential_properties(
        self, property_name, detector, context
    ):
        secret = "/Ab3dEf5hIj7lMn9pQr2tUv4x"
        findings = self._analyze(
            f'const {property_name} = "{secret}";',
            detector,
            context,
        )

        assert any(
            finding.value_type == "potential_secret" and finding.extracted_value == secret
            for finding in findings
        )

    @pytest.mark.parametrize(
        "property_name",
        ["publicKey", "pageToken", "tokenizer", "signatureAlgorithm"],
    )
    def test_slash_prefixed_entropy_path_rejects_public_and_ordinary_properties(
        self, property_name, detector, context
    ):
        path = "/Ab3dEf5hIj7lMn9pQr2tUv4x"
        findings = self._analyze(
            f'const {property_name} = "{path}";',
            detector,
            context,
        )

        assert not any(
            finding.value_type == "potential_secret" and finding.extracted_value == path
            for finding in findings
        )

    def test_context_filter_excludes_non_secret_version_hash(self, context):
        """Version/hash values should not survive the engine context filter."""
        source = """
        const version = "0123456789abcdef0123456789abcdef";
        const assetHash = "fedcba9876543210fedcba9876543210";
        """
        findings = self._engine_analyze(source, context)

        assert not any(f.category.value == "secret" for f in findings)

    def test_context_filter_keeps_real_secret(self, context):
        """Real secrets should still survive context filtering."""
        source = """
        const apiKey = "__STRIPE_LIVE__";
        """.replace("__STRIPE_LIVE__", FAKE_STRIPE_LIVE)
        findings = self._engine_analyze(source, context)

        assert any(f.rule_id == "secret-detector" for f in findings)

    def test_context_filter_excludes_comment_only_secret_like_value(self, context):
        """Secret-like strings that appear only in comments should be dropped."""
        source = """
        // authorization = "Bearer ABCDEFGHIJKLMNOPQRSTUVWX123456"
        """
        findings = self._engine_analyze(source, context)

        assert not any(f.category.value == "secret" for f in findings)

    def test_context_filter_demotes_example_variable_provider_secret(self, context):
        """DQ-C01: example/demo variable names must DEMOTE a known-provider credential (LOW +
        context-suppressed), never hard-drop it -- silently deleting a real, exposed credential is
        the worse failure (INV-02). Generic/entropy candidates keep their drop-on-FP behavior."""
        source = """
        const exampleToken = "__STRIPE_LIVE__";
        const demoSecret = "__GITHUB_PAT__";
        """.replace("__STRIPE_LIVE__", FAKE_STRIPE_LIVE).replace("__GITHUB_PAT__", FAKE_GITHUB_PAT)
        findings = self._engine_analyze(source, context)

        secrets = [f for f in findings if f.category.value == "secret"]
        assert secrets, "known-provider secret was hard-dropped (DQ-C01 regression)"
        assert all(
            f.confidence == Confidence.LOW and "context-suppressed" in f.tags for f in secrets
        )

    def test_context_filter_demotes_mock_object_key_provider_secret(self, context):
        """DQ-C01: mock/sample object keys must DEMOTE (not hard-drop) a known-provider credential."""
        source = """
        const fixtures = {
          mockApiKey: "__STRIPE_LIVE__",
          sampleToken: "__GITHUB_PAT__",
        };
        """.replace("__STRIPE_LIVE__", FAKE_STRIPE_LIVE).replace("__GITHUB_PAT__", FAKE_GITHUB_PAT)
        findings = self._engine_analyze(source, context)

        secrets = [f for f in findings if f.category.value == "secret"]
        assert secrets, "known-provider secret was hard-dropped (DQ-C01 regression)"
        assert all(
            f.confidence == Confidence.LOW and "context-suppressed" in f.tags for f in secrets
        )

    def test_context_filter_demotes_example_console_log_provider_secret(self, context):
        """DQ-C01: example/test logging context must DEMOTE (not hard-drop) a known-provider secret."""
        source = """
        console.log("example __STRIPE_LIVE__");
        console.info("test __GITHUB_PAT__");
        """.replace("__STRIPE_LIVE__", FAKE_STRIPE_LIVE).replace("__GITHUB_PAT__", FAKE_GITHUB_PAT)
        findings = self._engine_analyze(source, context)

        secrets = [f for f in findings if f.category.value == "secret"]
        assert secrets, "known-provider secret was hard-dropped (DQ-C01 regression)"
        assert all(
            f.confidence == Confidence.LOW and "context-suppressed" in f.tags for f in secrets
        )

    def test_context_filter_excludes_block_comment_secret_like_value(self, context):
        """Secret-like values inside block comments should not survive context filtering."""
        source = """
        /*
         * Example token for docs:
         * __STRIPE_LIVE__
         */
        """.replace("__STRIPE_LIVE__", FAKE_STRIPE_LIVE)
        findings = self._engine_analyze(source, context)

        assert not any(f.category.value == "secret" for f in findings)

    def test_context_filter_demotes_readme_docs_variable_provider_secret(self, context):
        """DQ-C01: readme/docs/snippet variable names must DEMOTE (not hard-drop) a provider secret."""
        source = """
        const readmeSnippet = "__STRIPE_LIVE__";
        const docsTokenGuide = "__GITHUB_PAT__";
        """.replace("__STRIPE_LIVE__", FAKE_STRIPE_LIVE).replace("__GITHUB_PAT__", FAKE_GITHUB_PAT)
        findings = self._engine_analyze(source, context)

        secrets = [f for f in findings if f.category.value == "secret"]
        assert secrets, "known-provider secret was hard-dropped (DQ-C01 regression)"
        assert all(
            f.confidence == Confidence.LOW and "context-suppressed" in f.tags for f in secrets
        )

    def test_context_filter_demotes_docs_object_key_provider_secret(self, context):
        """DQ-C01: docs/snippet object keys must DEMOTE (not hard-drop) a known-provider secret."""
        source = """
        const docsConfig = {
          snippetToken: "__STRIPE_LIVE__",
          tutorialSecret: "__GITHUB_PAT__",
        };
        """.replace("__STRIPE_LIVE__", FAKE_STRIPE_LIVE).replace("__GITHUB_PAT__", FAKE_GITHUB_PAT)
        findings = self._engine_analyze(source, context)

        secrets = [f for f in findings if f.category.value == "secret"]
        assert secrets, "known-provider secret was hard-dropped (DQ-C01 regression)"
        assert all(
            f.confidence == Confidence.LOW and "context-suppressed" in f.tags for f in secrets
        )

    def test_dqc01_provider_secret_kept_under_nonsecret_var_and_example(self, context):
        """DQ-C01 regression: the exact audit repro -- a KNOWN-provider secret assigned to a
        NON_SECRET_VAR_NAME (id/path/defaultToken) or on an `// example:` line -- must be KEPT,
        never hard-dropped. A generic-entropy candidate in the same context is still dropped.

        SEC-02: a self-identifying provider format is not re-typed by a data-type slot name
        (id/path/default), so those stay at full confidence; documentation context (the
        `// example:` line) still demotes to LOW + context-suppressed."""
        pat = FAKE_GITHUB_PAT
        for src in (
            'const id = "AKIAABCDEFGHIJKLMNOP";',
            f'const defaultToken = "{pat}";',
            f'const path = "{pat}";',
        ):
            secrets = [
                f for f in self._engine_analyze(src, context) if f.category.value == "secret"
            ]
            assert secrets, f"provider secret hard-dropped (DQ-C01 regression): {src}"
            assert all(
                f.confidence == Confidence.HIGH and "context-suppressed" not in f.tags
                for f in secrets
            )
        example_line = f'const t = "{pat}"; // example: production fallback'
        secrets = [
            f for f in self._engine_analyze(example_line, context) if f.category.value == "secret"
        ]
        assert secrets, f"provider secret hard-dropped (DQ-C01 regression): {example_line}"
        assert all(
            f.confidence == Confidence.LOW and "context-suppressed" in f.tags for f in secrets
        )
        # negative: a generic-entropy candidate in a comment is still dropped (unchanged behavior)
        generic = '// x = "ABCDEFGHIJKLMNOPQRSTUVWX123456"'
        assert not any(f.category.value == "secret" for f in self._engine_analyze(generic, context))

    def test_detect_session_token_with_moderate_severity_and_confidence(self, detector, context):
        """Session-like assignments should be detected without escalating to high severity."""
        source = """
        const session_token = "abcdefghijklmnopqrstuvwxyz123456";
        """
        findings = self._analyze(source, detector, context)

        session_finding = next((f for f in findings if f.value_type == "session_token"), None)
        assert session_finding is not None
        assert session_finding.severity == Severity.MEDIUM
        assert session_finding.confidence == Confidence.MEDIUM
        assert session_finding.extracted_value == "abcdefghijklmnopqrstuvwxyz123456"

    def test_detect_auth_header_preserves_matched_text_metadata(self, detector, context):
        """Captured auth values should retain the original matched text for reporting."""
        source = """
        const authorization = "Bearer abcdefghijklmnopqrstuvwxyz123456";
        """
        findings = self._analyze(source, detector, context)

        auth_finding = next((f for f in findings if f.value_type == "auth_header"), None)
        assert auth_finding is not None
        assert auth_finding.severity == Severity.MEDIUM
        assert auth_finding.confidence == Confidence.MEDIUM
        assert (
            auth_finding.metadata["matched_text"]
            == 'authorization = "Bearer abcdefghijklmnopqrstuvwxyz123456"'
        )
        assert auth_finding.metadata["match_uses_capture_group"] is True

    @pytest.mark.parametrize(
        ("source", "value_type", "secret"),
        [
            pytest.param(
                'const api_key = "Ab3dEf5hIj7lMn9pQr2tUv4x";',
                "api_key",
                "Ab3dEf5hIj7lMn9pQr2tUv4x",
                id="api-key",
            ),
            pytest.param(
                'const secret_key = "Bc4eFg6iJk8mNo2qRs3uVw5y";',
                "secret_key",
                "Bc4eFg6iJk8mNo2qRs3uVw5y",
                id="secret-key",
            ),
            pytest.param(
                'const session_token = "Cd5fGh7jKl9nOp3rSt4vWx6z";',
                "session_token",
                "Cd5fGh7jKl9nOp3rSt4vWx6z",
                id="session-token",
            ),
            pytest.param(
                'const access_token = "De6gHi8kLm2oPq4sTu5wXy7a";',
                "access_token",
                "De6gHi8kLm2oPq4sTu5wXy7a",
                id="access-token",
            ),
            pytest.param(
                'const auth_token = "Ef7hIj9lMn3pQr5tUv6xYz8b";',
                "auth_token",
                "Ef7hIj9lMn3pQr5tUv6xYz8b",
                id="auth-token",
            ),
            pytest.param(
                'const password = "Fg8iJk2mNo4qRs6uVw7yZa9c";',
                "generic_secret",
                "Fg8iJk2mNo4qRs6uVw7yZa9c",
                id="generic-secret",
            ),
            pytest.param(
                'const authorization = "Bearer Gh9jKl3nOp5rSt7vWx8zAb2d";',
                "auth_header",
                "Gh9jKl3nOp5rSt7vWx8zAb2d",
                id="auth-header",
            ),
        ],
    )
    def test_generic_assignment_patterns_emit_exact_source_proof_metadata(
        self,
        source: str,
        value_type: str,
        secret: str,
        detector: SecretDetector,
        context: AnalysisContext,
    ) -> None:
        findings = self._analyze(source, detector, context)
        finding = next(
            result
            for result in findings
            if result.value_type == value_type and result.extracted_value == secret
        )

        assert finding.metadata["source_assignment_match"] is True
        assert finding.metadata["resolved_match_start"] == 0
        assert finding.metadata["resolved_match_end"] == len(secret)

    def test_detect_session_jwt_downgrades_to_session_context(self, detector, context):
        """JWTs stored in explicit session context should not be escalated as generic high-risk auth tokens."""
        source = """
        const sessionToken = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        """
        findings = self._analyze(source, detector, context)

        session_finding = next((f for f in findings if f.extracted_value.startswith("eyJ")), None)
        assert session_finding is not None
        assert session_finding.value_type == "session_token"
        assert session_finding.severity == Severity.MEDIUM
        assert session_finding.confidence == Confidence.MEDIUM
        assert session_finding.metadata["matched_pattern_type"] == "jwt_token"
        assert session_finding.metadata["contextual_type_override"] == "session_token"
