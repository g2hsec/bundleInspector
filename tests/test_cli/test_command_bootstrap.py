"""The command supervisor must not construct analysis dependencies before its cap."""

import subprocess
import sys


def _fresh(source):
    result = subprocess.run(
        [sys.executable, "-c", source], capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout


def test_command_bootstrap_does_not_import_analysis_or_crypto_dependencies():
    _fresh("""
import sys
import bundleInspector.entrypoint
import bundleInspector.core.command_envelope
import bundleInspector.core.command_envelope_linux
import bundleInspector.core.command_status
blocked = ('pydantic', 'playwright', 'httpx', 'cryptography',
           'bundleInspector.cli', 'bundleInspector.config',
           'bundleInspector.storage.models', 'bundleInspector.storage.finding_store')
loaded = [name for name in sys.modules
          if any(name == prefix or name.startswith(prefix + '.') for prefix in blocked)]
assert not loaded, loaded
""")


def test_bounded_wrapper_launches_without_loading_analysis_dependencies():
    _fresh("""
import sys
from click.testing import CliRunner
from bundleInspector import entrypoint
from bundleInspector.core import command_envelope
blocked = ('pydantic', 'playwright', 'httpx', 'cryptography',
           'bundleInspector.cli', 'bundleInspector.config',
           'bundleInspector.storage.models', 'bundleInspector.storage.finding_store')
called = []
def run(argv, limit, **options):
    loaded = [name for name in sys.modules
              if any(name == prefix or name.startswith(prefix + '.') for prefix in blocked)]
    assert not loaded, loaded
    assert argv[2] == 'bundleInspector.bounded_child'
    assert callable(options['on_preflight'])
    called.append(argv)
    return command_envelope.CommandOutcome('start_failed', None, None, None, True,
                                           code='command_start_failed')
command_envelope.run_command = run
arguments = ['--memory-limit-mib', '128', '--job-id', 'bootstrap-test',
             '--status', 'unused-status.json']
if sys.platform == 'linux':
    arguments += ['--cgroup-parent', '/sys/fs/cgroup/delegated']
result = CliRunner().invoke(entrypoint.bounded_command, arguments + ['--', 'analyze', 'unused.js'])
assert result.exit_code == 1, result.output
assert called, result.exception
assert result.output.strip() == 'command_start_failed', result.output
""")


def test_public_reexports_preserve_identity_and_discoverability():
    _fresh("""
import importlib
import bundleInspector as package
import bundleInspector.storage as storage
config = importlib.import_module('bundleInspector.config')
models = importlib.import_module('bundleInspector.storage.models')
orchestrator = importlib.import_module('bundleInspector.core.orchestrator')
for name in package.__all__:
    owner = orchestrator if name == 'BundleInspector' else (
        config if name in ('Config', 'AuthConfig', 'ScopeConfig') else models)
    assert getattr(package, name) is getattr(owner, name)
    assert name in dir(package)
for name in storage.__all__:
    owner = importlib.import_module('bundleInspector.storage.artifact_store') if name == 'ArtifactStore' else (
        importlib.import_module('bundleInspector.storage.finding_store') if name == 'FindingStore' else models)
    assert getattr(storage, name) is getattr(owner, name)
    assert name in dir(storage)
assert not hasattr(package, 'unknown_public_export')
assert not hasattr(storage, 'unknown_public_export')
""")


def test_bounded_help_prints_on_a_legacy_console_encoding():
    """`bounded` is dispatched before the CLI group: it sets up the console itself (cp949 on Korean
    Windows cannot encode its help text)."""
    import os

    result = subprocess.run(
        [sys.executable, "-c", "from bundleInspector.entrypoint import main; main(['bounded', '--help'])"],
        capture_output=True, timeout=60, env={**os.environ, "PYTHONIOENCODING": "cp949"},
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", "replace")
    assert "1\u201365536".encode() in result.stdout
