"""esprima's character tables without their cost.

``esprima.character`` sorts all 1,114,112 code points into sets when it is imported: a third of a
second and 100 MB in every process, workers included, to answer whether a character may start or
continue an identifier. The module here answers the same from ``unicodedata`` when a character is
first asked for and remembers it, so a source costs the characters it contains.
"""

from __future__ import annotations

import importlib
import sys
import unicodedata
from types import ModuleType
from typing import Final

_NAME: Final = "esprima.character"

_LETTERS: Final = frozenset(("Lu", "Ll", "Lt", "Lm", "Lo", "Nl"))
# Characters esprima names besides the categories: Unicode's Other_ID_Start and Other_ID_Continue,
# and the letters of Unicode 8 and 9 for interpreters whose tables are older.
_MORE_START: Final = frozenset(
    "$_\\\u1885\u1886\u2118\u212e\u309b\u309c\u08b3\u0af9\u13f8\u9fcd\uab60\U00010cc0\U000108e0\U0002b820"
    "\u1c80\U000104db\U0001e922\U0001ee00\U0001ee06\U0001ee0a"
)
_MORE_PART: Final = _MORE_START | frozenset(
    "\u200c\u200d\xb7\u0387\u1369\u136a\u136b\u136c\u136d\u136e\u136f\u1370\u1371\u19da"
    "\u08e3\ua69e\U00011730\u08d4\u1dfb\ua8c5\U00011450\U0001ee03\U0001ee0b"
)


class CharacterClass(dict[object, bool]):
    """``table[character]``: whether the character is in the class, worked out once."""

    def __init__(self, categories: frozenset[str], more: frozenset[str]) -> None:
        super().__init__()
        self._categories = categories
        self._more = more

    def __missing__(self, character: object) -> bool:
        found = self[character] = type(character) is str and len(character) == 1 and (
            character in self._more or unicodedata.category(character) in self._categories
        )
        return found


_START: Final = CharacterClass(_LETTERS, _MORE_START)
_PART: Final = CharacterClass(_LETTERS | {"Mn", "Mc", "Nd", "Pc"}, _MORE_PART)
_WHITE_SPACE: Final = frozenset(
    "\t\x0b\x0c \xa0\u1680\u180e\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u202f\u205f"
    "\u3000\ufeff"
)
_LINE_TERMINATOR: Final = frozenset("\n\r\u2028\u2029")
DECIMAL_CONV: Final = {digit: value for value, digit in enumerate("0123456789")}
OCTAL_CONV: Final = {digit: value for value, digit in enumerate("01234567")}
HEX_CONV: Final = {digit: int(digit, 16) for digit in "0123456789abcdefABCDEF"}


class Character:
    """The questions esprima's scanner asks about a character (its own names)."""

    fromCodePoint = staticmethod(chr)  # noqa: N815
    isIdentifierStart = staticmethod(_START.__getitem__)  # noqa: N815
    isIdentifierPart = staticmethod(_PART.__getitem__)  # noqa: N815
    isWhiteSpace = staticmethod(_WHITE_SPACE.__contains__)  # noqa: N815
    isLineTerminator = staticmethod(_LINE_TERMINATOR.__contains__)  # noqa: N815
    isDecimalDigit = staticmethod(DECIMAL_CONV.__contains__)  # noqa: N815
    isHexDigit = staticmethod(HEX_CONV.__contains__)  # noqa: N815
    isOctalDigit = staticmethod(OCTAL_CONV.__contains__)  # noqa: N815


def import_esprima() -> ModuleType:
    """Import esprima with the tables above; as it is when another version needs more of them.

    Nothing changes for a process that imported esprima before.
    """
    if "esprima" not in sys.modules and _NAME not in sys.modules:
        module = ModuleType(_NAME, __doc__)
        module.__dict__.update(
            Character=Character, DECIMAL_CONV=DECIMAL_CONV, OCTAL_CONV=OCTAL_CONV, HEX_CONV=HEX_CONV,
        )
        sys.modules[_NAME] = module
        try:
            return importlib.import_module("esprima")
        except ImportError:
            for name in [name for name in sys.modules if name == "esprima" or name.startswith("esprima.")]:
                del sys.modules[name]
    return importlib.import_module("esprima")


__all__ = ["Character", "CharacterClass", "import_esprima"]
