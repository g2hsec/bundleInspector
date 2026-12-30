"""The light character tables answer exactly what esprima's own do, without their cost."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from typing import Any

from bundleInspector.parser import esprima_characters
from bundleInspector.parser.esprima_characters import Character, CharacterClass


def _own_tables() -> Any:
    """esprima's own module, loaded beside the one this package put in its place."""
    package = importlib.util.find_spec("esprima")
    assert package is not None and package.submodule_search_locations
    path = f"{list(package.submodule_search_locations)[0]}/character.py"
    spec = importlib.util.spec_from_file_location("esprima._own_character", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_every_code_point_and_table_is_the_same() -> None:
    own = _own_tables()
    questions = [name for name in vars(own.Character) if name.startswith("is")]
    assert sorted(questions) == sorted(name for name in vars(Character) if name.startswith("is"))
    characters = [*map(chr, range(sys.maxunicode + 1)), "", "ab", None]
    for name in questions:
        # Fresh tables: this process keeps no entry for every code point.
        ours: Any = getattr(Character, name)
        if name in ("isIdentifierStart", "isIdentifierPart"):
            table = ours.__self__
            ours = CharacterClass(table._categories, table._more).__getitem__
        theirs = getattr(own.Character, name)
        assert [ch for ch in characters if ours(ch) is not theirs(ch)] == [], name
    for name in ("HEX_CONV", "OCTAL_CONV", "DECIMAL_CONV"):
        assert getattr(esprima_characters, name) == getattr(own, name)
    assert Character.fromCodePoint(0x1F600) == "\U0001f600"


def _fresh_process(code: str) -> Any:
    run = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60, check=True)
    return json.loads(run.stdout)


def test_importing_the_parser_does_not_build_the_large_tables() -> None:
    facts = _fresh_process(
        "import json, sys, bundleInspector.parser.js_parser as p\n"
        "import esprima, esprima.character as c, esprima.scanner as s\n"
        "print(json.dumps([p.ESPRIMA_AVAILABLE, hasattr(c, 'UNICODE_LETTER'), s.Character.__module__,"
        " esprima.parseScript('var \\u00e9\\uac00 = 1').body[0].declarations[0].id.name]))"
    )
    assert facts == [True, False, "bundleInspector.parser.esprima_characters", "\u00e9\uac00"]


def test_a_program_that_already_imported_esprima_keeps_its_module() -> None:
    facts = _fresh_process(
        "import json, esprima, esprima.character as before\n"
        "import bundleInspector.parser.js_parser as p, esprima.character as after\n"
        "print(json.dumps([before is after, hasattr(after, 'UNICODE_LETTER'), p.parse_js('let a').success]))"
    )
    assert facts == [True, True, True]


def test_an_esprima_that_needs_more_names_gets_its_own_module() -> None:
    # The module on its own: importing it from the package has imported esprima already.
    facts = _fresh_process(
        "import json, runpy\n"
        f"light = runpy.run_path({esprima_characters.__file__!r})\n"
        "import_esprima = light['import_esprima']\n"
        "class Other(light['ModuleType']):\n"
        "    def __getattribute__(self, name):\n"
        "        if name == 'OCTAL_CONV': raise AttributeError(name)\n"
        "        return super().__getattribute__(name)\n"
        "import_esprima.__globals__['ModuleType'] = Other\n"
        "esprima = import_esprima()\n"
        "import esprima.character as c\n"
        "print(json.dumps([hasattr(c, 'UNICODE_LETTER'), esprima.parseScript('a').body[0].type]))"
    )
    assert facts == [True, "ExpressionStatement"]
