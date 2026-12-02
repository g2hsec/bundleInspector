"""Decoding of fetched documents with the encoding a browser would use (WHATWG Encoding Standard).

A server-declared ``charset`` label is resolved the way a browser resolves it - ASCII whitespace
trimmed, ASCII case folded, looked up among the standard's labels - and never as a Python codec
name: a label the standard does not define is ignored (the default applies), and a label it does
define decodes with that encoding's decoder even where Python's codec of the same name differs
(``iso-8859-1``/``ascii`` are windows-1252, ``shift_jis`` is windows-31J, ``euc-kr`` is
windows-949, ``gb2312``/``gbk`` decode as gb18030, ``big5`` includes HKSCS, ``utf-16`` is UTF-16LE,
``iso-2022-kr`` and the other "replacement" labels decode to a single U+FFFD). A byte order mark
overrides the label, as in the standard's decode algorithm. Decoding never raises: undecodable
bytes become U+FFFD (the standard's replacement error mode).

Deliberate differences, all limited to bytes the standard maps to C1 controls or to rarely used
index entries: Python's single-byte codecs leave a few positions undefined (e.g. 0x81 in
windows-1252) and decode them as U+FFFD instead of the standard's U+0081.
"""

from __future__ import annotations

from typing import Final

# WHATWG encoding name -> (Python codec, labels). "replacement" and "x-user-defined" have their
# own decoders below.
_ENCODINGS: Final[dict[str, tuple[str, tuple[str, ...]]]] = {
    "UTF-8": (
        "utf-8",
        ("unicode-1-1-utf-8", "unicode11utf8", "unicode20utf8", "utf-8", "utf8", "x-unicode20utf8"),
    ),
    "IBM866": ("cp866", ("866", "cp866", "csibm866", "ibm866")),
    "ISO-8859-2": (
        "iso8859_2",
        ("csisolatin2", "iso-8859-2", "iso-ir-101", "iso8859-2", "iso88592", "iso_8859-2",
         "iso_8859-2:1987", "l2", "latin2"),
    ),
    "ISO-8859-3": (
        "iso8859_3",
        ("csisolatin3", "iso-8859-3", "iso-ir-109", "iso8859-3", "iso88593", "iso_8859-3",
         "iso_8859-3:1988", "l3", "latin3"),
    ),
    "ISO-8859-4": (
        "iso8859_4",
        ("csisolatin4", "iso-8859-4", "iso-ir-110", "iso8859-4", "iso88594", "iso_8859-4",
         "iso_8859-4:1988", "l4", "latin4"),
    ),
    "ISO-8859-5": (
        "iso8859_5",
        ("csisolatincyrillic", "cyrillic", "iso-8859-5", "iso-ir-144", "iso8859-5", "iso88595",
         "iso_8859-5", "iso_8859-5:1988"),
    ),
    "ISO-8859-6": (
        "iso8859_6",
        ("arabic", "asmo-708", "csiso88596e", "csiso88596i", "csisolatinarabic", "ecma-114",
         "iso-8859-6", "iso-8859-6-e", "iso-8859-6-i", "iso-ir-127", "iso8859-6", "iso88596",
         "iso_8859-6", "iso_8859-6:1987"),
    ),
    "ISO-8859-7": (
        "iso8859_7",
        ("csisolatingreek", "ecma-118", "elot_928", "greek", "greek8", "iso-8859-7", "iso-ir-126",
         "iso8859-7", "iso88597", "iso_8859-7", "iso_8859-7:1987", "sun_eu_greek"),
    ),
    "ISO-8859-8": (
        "iso8859_8",
        ("csiso88598e", "csisolatinhebrew", "hebrew", "iso-8859-8", "iso-8859-8-e", "iso-ir-138",
         "iso8859-8", "iso88598", "iso_8859-8", "iso_8859-8:1988", "visual"),
    ),
    "ISO-8859-8-I": ("iso8859_8", ("csiso88598i", "iso-8859-8-i", "logical")),
    "ISO-8859-10": (
        "iso8859_10",
        ("csisolatin6", "iso-8859-10", "iso-ir-157", "iso8859-10", "iso885910", "l6", "latin6"),
    ),
    "ISO-8859-13": ("iso8859_13", ("iso-8859-13", "iso8859-13", "iso885913")),
    "ISO-8859-14": ("iso8859_14", ("iso-8859-14", "iso8859-14", "iso885914")),
    "ISO-8859-15": (
        "iso8859_15",
        ("csisolatin9", "iso-8859-15", "iso8859-15", "iso885915", "iso_8859-15", "l9"),
    ),
    "ISO-8859-16": ("iso8859_16", ("iso-8859-16",)),
    "KOI8-R": ("koi8_r", ("cskoi8r", "koi", "koi8", "koi8-r", "koi8_r")),
    "KOI8-U": ("koi8_u", ("koi8-ru", "koi8-u")),
    "macintosh": ("mac_roman", ("csmacintosh", "mac", "macintosh", "x-mac-roman")),
    "windows-874": (
        "cp874",
        ("dos-874", "iso-8859-11", "iso8859-11", "iso885911", "tis-620", "windows-874"),
    ),
    "windows-1250": ("cp1250", ("cp1250", "windows-1250", "x-cp1250")),
    "windows-1251": ("cp1251", ("cp1251", "windows-1251", "x-cp1251")),
    "windows-1252": (
        "cp1252",
        ("ansi_x3.4-1968", "ascii", "cp1252", "cp819", "csisolatin1", "ibm819", "iso-8859-1",
         "iso-ir-100", "iso8859-1", "iso88591", "iso_8859-1", "iso_8859-1:1987", "l1", "latin1",
         "us-ascii", "windows-1252", "x-cp1252"),
    ),
    "windows-1253": ("cp1253", ("cp1253", "windows-1253", "x-cp1253")),
    "windows-1254": (
        "cp1254",
        ("cp1254", "csisolatin5", "iso-8859-9", "iso-ir-148", "iso8859-9", "iso88599",
         "iso_8859-9", "iso_8859-9:1989", "l5", "latin5", "windows-1254", "x-cp1254"),
    ),
    "windows-1255": ("cp1255", ("cp1255", "windows-1255", "x-cp1255")),
    "windows-1256": ("cp1256", ("cp1256", "windows-1256", "x-cp1256")),
    "windows-1257": ("cp1257", ("cp1257", "windows-1257", "x-cp1257")),
    "windows-1258": ("cp1258", ("cp1258", "windows-1258", "x-cp1258")),
    "x-mac-cyrillic": ("mac_cyrillic", ("x-mac-cyrillic", "x-mac-ukrainian")),
    "GBK": (
        "gb18030",
        ("chinese", "csgb2312", "csiso58gb231280", "gb2312", "gb_2312", "gb_2312-80", "gbk",
         "iso-ir-58", "x-gbk"),
    ),
    "gb18030": ("gb18030", ("gb18030",)),
    "Big5": ("big5hkscs", ("big5", "big5-hkscs", "cn-big5", "csbig5", "x-x-big5")),
    "EUC-JP": ("euc_jp", ("cseucpkdfmtjapanese", "euc-jp", "x-euc-jp")),
    "ISO-2022-JP": ("iso2022_jp", ("csiso2022jp", "iso-2022-jp")),
    "Shift_JIS": (
        "cp932",
        ("csshiftjis", "ms932", "ms_kanji", "shift-jis", "shift_jis", "sjis", "windows-31j",
         "x-sjis"),
    ),
    "EUC-KR": (
        "cp949",
        ("cseuckr", "csksc56011987", "euc-kr", "iso-ir-149", "korean", "ks_c_5601-1987",
         "ks_c_5601-1989", "ksc5601", "ksc_5601", "windows-949"),
    ),
    "replacement": (
        "replacement",
        ("csiso2022kr", "hz-gb-2312", "iso-2022-cn", "iso-2022-cn-ext", "iso-2022-kr",
         "replacement"),
    ),
    "UTF-16BE": ("utf-16-be", ("unicodefffe", "utf-16be")),
    "UTF-16LE": (
        "utf-16-le",
        ("csunicode", "iso-10646-ucs-2", "ucs-2", "unicode", "unicodefeff", "utf-16", "utf-16le"),
    ),
    "x-user-defined": ("x-user-defined", ("x-user-defined",)),
}
_LABELS: Final[dict[str, str]] = {
    label: codec for codec, labels in _ENCODINGS.values() for label in labels
}
_ASCII_WHITESPACE: Final = "\t\n\f\r "
# x-user-defined: bytes 0x80-0xFF decode to U+F780-U+F7FF (applied to their latin-1 code points).
_X_USER_DEFINED: Final = {byte: 0xF780 + byte - 0x80 for byte in range(0x80, 0x100)}


def web_encoding_codec(label: object) -> str | None:
    """The decoder (Python codec, ``replacement`` or ``x-user-defined``) a label names, or None."""
    if not isinstance(label, str):
        return None
    return _LABELS.get(label.strip(_ASCII_WHITESPACE).lower())


def decode_web_document(raw: bytes, label: object) -> str:
    """Decode a fetched document's bytes as a browser would for the declared charset ``label``.

    A byte order mark wins over the label; an unknown or absent label falls back to UTF-8 (the
    default every caller used before). Never raises.
    """
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", "replace")
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", "replace")
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16-le", "replace")
    codec = web_encoding_codec(label) or "utf-8"
    if codec == "replacement":
        return "\ufffd" if raw else ""
    if codec == "x-user-defined":
        return raw.decode("latin-1").translate(_X_USER_DEFINED)
    return raw.decode(codec, "replace")


# ---------------------------------------------------------------------------------------------
# FIX-RX3: encoding names, HTML encoding sniffing and classic-script decoding
# ---------------------------------------------------------------------------------------------

_NAMES: Final[dict[str, str]] = {
    label: name for name, (_codec, labels) in _ENCODINGS.items() for label in labels
}
_CODECS_BY_NAME: Final[dict[str, str]] = {
    name: codec for name, (codec, _labels) in _ENCODINGS.items()
}
_HTTP_WHITESPACE: Final = "\t\n\r "
# Bytes the HTML prescan treats as attribute separators ("0x09, 0x0A, 0x0C, 0x0D, 0x20").
_PRESCAN_SPACES: Final = b"\t\n\f\r "
# Bytes of the document the prescan reads (the HTML standard's recommended prescan length).
PRESCAN_BYTES: Final = 1024


def web_encoding_name(label: object) -> str | None:
    """The WHATWG encoding name a label resolves to ("get an encoding"), or None for no encoding."""
    if not isinstance(label, str):
        return None
    return _NAMES.get(label.strip(_ASCII_WHITESPACE).lower())


def is_web_encoding_name(name: object) -> bool:
    """Whether ``name`` is the name (not merely a label) of a WHATWG encoding."""
    return isinstance(name, str) and name in _CODECS_BY_NAME


def decode_with_web_encoding(raw: bytes, name: str) -> str:
    """Decode ``raw`` with the WHATWG encoding ``name``, without BOM sniffing; never raises.

    An unknown name decodes as UTF-8. Undecodable bytes become U+FFFD (replacement error mode).
    """
    codec = _CODECS_BY_NAME.get(name, "utf-8")
    if codec == "replacement":
        return "\ufffd" if raw else ""
    if codec == "x-user-defined":
        return raw.decode("latin-1").translate(_X_USER_DEFINED)
    return raw.decode(codec, "replace")


def charset_parameter(content_type: object) -> str | None:
    """The raw ``charset`` parameter of a ``Content-Type`` value, or None.

    The parameters of a parsable MIME type (``type/subtype``) as the WHATWG MIME type parser reads
    them: names are ASCII case-insensitive, the first ``charset`` parameter wins, a quoted value is
    unquoted (backslash escapes are taken literally). A value without a ``/`` essence has none.
    """
    if not isinstance(content_type, str):
        return None
    essence, _separator, parameters = content_type.partition(";")
    media_type, slash, subtype = essence.strip(_HTTP_WHITESPACE).partition("/")
    if not (slash and media_type and subtype.strip(_HTTP_WHITESPACE)):
        return None
    for parameter in parameters.split(";"):
        name, equals, value = parameter.partition("=")
        if not equals or name.strip(_HTTP_WHITESPACE).lower() != "charset":
            continue
        value = value.strip(_HTTP_WHITESPACE)
        if value.startswith('"'):
            closing = value.find('"', 1)
            value = value[1:closing] if closing >= 0 else value[1:]
        return value or None
    return None


def script_encoding(
    content_type: object,
    *,
    element_encoding: object = None,
    module: bool = False,
) -> str | None:
    """The WHATWG encoding a browser decodes a script body with when the body has no BOM.

    A module script is UTF-8 decoded: its transport charset is ignored. A classic script takes the
    ``charset`` of its response's ``Content-Type`` ("legacy extract an encoding"), else
    ``element_encoding`` - the referring element's ``charset`` attribute or its document's encoding,
    as the collector resolved it. Returns None for UTF-8 (the default every caller decodes with) and
    when nothing is known.
    """
    if module:
        return None
    name = web_encoding_name(charset_parameter(content_type))
    if name is None and is_web_encoding_name(element_encoding):
        name = str(element_encoding)
    return None if name in (None, "UTF-8") else name


def decode_html_document(raw: bytes, transport_label: object) -> tuple[str, str]:
    """Decode an HTML document as the HTML encoding sniffing algorithm does: ``(text, encoding)``.

    A byte order mark, then the transport ``charset`` (a WHATWG label), then the prescan of the
    first ``PRESCAN_BYTES`` bytes (``prescan_html_encoding``), then UTF-8 - the implementation-
    defined default, the one every caller used before. Never raises.
    """
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", "replace"), "UTF-8"
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", "replace"), "UTF-16BE"
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16-le", "replace"), "UTF-16LE"
    name = web_encoding_name(transport_label) or prescan_html_encoding(raw) or "UTF-8"
    return decode_with_web_encoding(raw, name), name


def prescan_html_encoding(raw: bytes) -> str | None:
    """The HTML standard's "prescan a byte stream to determine its encoding" over the first bytes.

    ``<meta charset=...>`` and ``<meta http-equiv="content-type" content="...charset=...">`` (with
    the standard's attribute tokenization, comment and tag skipping); a UTF-16 encoding declared by
    a meta element means UTF-8 and x-user-defined means windows-1252. A UTF-16 XML declaration
    byte pattern at the start gives UTF-16LE/BE; an XML declaration's encoding is the fallback when
    no meta element declares one. None when nothing declares an encoding within the prescan.
    """
    data = bytes(raw[:PRESCAN_BYTES])
    if data.startswith(b"<\x00?\x00x\x00"):
        return "UTF-16LE"
    if data.startswith(b"\x00<\x00?\x00x"):
        return "UTF-16BE"
    fallback = _xml_declaration_encoding(data)
    size = len(data)
    position = 0
    while position < size:
        if data.startswith(b"<!--", position):
            # The first '>' preceded by two '-' after the '<' ("<!-->" closes itself).
            end = data.find(b"-->", position + 2)
            if end < 0:
                break
            position = end + 2
        elif (
            data[position : position + 5].lower() == b"<meta"
            and position + 5 < size
            and data[position + 5] in b"\t\n\f\r /"
        ):
            position += 5
            found, position = _meta_encoding(data, position)
            if found is not None:
                return found
            if position >= size:
                break
        elif data[position] == 0x3C and position + 1 < size and (
            _is_ascii_letter(data[position + 1])
            or (
                data[position + 1] == 0x2F
                and position + 2 < size
                and _is_ascii_letter(data[position + 2])
            )
        ):
            while position < size and data[position] not in b"\t\n\f\r >":
                position += 1
            while position < size:
                name, _value, position = _prescan_attribute(data, position)
                if name is None:
                    break
            if position >= size:
                break
        elif data.startswith((b"<!", b"</", b"<?"), position):
            end = data.find(b">", position + 1)
            if end < 0:
                break
            position = end
        position += 1
    return fallback


def _is_ascii_letter(byte: int) -> bool:
    return 0x41 <= byte <= 0x5A or 0x61 <= byte <= 0x7A


def _ascii_lower(byte: int) -> int:
    return byte + 0x20 if 0x41 <= byte <= 0x5A else byte


def _meta_encoding(data: bytes, position: int) -> tuple[str | None, int]:
    """Process one ``<meta`` element's attributes; return its encoding (if it declares one)."""
    seen: set[bytes] = set()
    got_pragma = False
    need_pragma: bool | None = None
    # None is the standard's "null"; "" stands for "failure" (a charset attribute naming no
    # encoding), which - unlike null - a later content attribute does not replace.
    charset: str | None = None
    while True:
        name, value, position = _prescan_attribute(data, position)
        if name is None:
            break
        if name in seen:
            continue
        seen.add(name)
        if name == b"http-equiv":
            if value == b"content-type":
                got_pragma = True
        elif name == b"content":
            extracted = _meta_content_charset(value.decode("latin-1"))
            if extracted is not None and charset is None:
                charset = extracted
                need_pragma = True
        elif name == b"charset":
            charset = web_encoding_name(value.decode("latin-1")) or ""
            need_pragma = False
    if need_pragma is None or (need_pragma and not got_pragma) or not charset:
        return None, position
    if charset in ("UTF-16BE", "UTF-16LE"):
        charset = "UTF-8"
    elif charset == "x-user-defined":
        charset = "windows-1252"
    return charset, position


def _prescan_attribute(data: bytes, position: int) -> tuple[bytes | None, bytes, int]:
    """The prescan's "get an attribute": ``(name, value, position)``; name None when there is none.

    ``position`` is where the algorithm left the pointer: at the ``>`` when there is no attribute,
    at the end of the prescanned bytes when they end inside an attribute.
    """
    size = len(data)
    while position < size and data[position] in b"\t\n\f\r /":
        position += 1
    if position >= size or data[position] == 0x3E:
        return None, b"", position
    name = bytearray()
    value = bytearray()
    while True:
        if position >= size:
            return None, b"", size
        byte = data[position]
        if byte == 0x3D and name:
            position += 1
            break
        if byte in _PRESCAN_SPACES:
            while position < size and data[position] in _PRESCAN_SPACES:
                position += 1
            if position >= size:
                return None, b"", size
            if data[position] != 0x3D:
                return bytes(name), b"", position
            position += 1
            break
        if byte in (0x2F, 0x3E):
            return bytes(name), b"", position
        name.append(_ascii_lower(byte))
        position += 1
    while position < size and data[position] in _PRESCAN_SPACES:
        position += 1
    if position >= size:
        return None, b"", size
    byte = data[position]
    if byte in (0x22, 0x27):
        quote = byte
        while True:
            position += 1
            if position >= size:
                return None, b"", size
            if data[position] == quote:
                return bytes(name), bytes(value), position + 1
            value.append(_ascii_lower(data[position]))
    if byte == 0x3E:
        return bytes(name), b"", position
    value.append(_ascii_lower(byte))
    position += 1
    while True:
        if position >= size:
            return None, b"", size
        byte = data[position]
        if byte in _PRESCAN_SPACES or byte == 0x3E:
            return bytes(name), bytes(value), position
        value.append(_ascii_lower(byte))
        position += 1


def _meta_content_charset(content: str) -> str | None:
    """The HTML standard's "extract a character encoding from a meta element" (``content``)."""
    position = 0
    lowered = content.lower()
    while True:
        found = lowered.find("charset", position)
        if found < 0:
            return None
        position = found + 7
        while position < len(content) and content[position] in _ASCII_WHITESPACE:
            position += 1
        if position >= len(content) or content[position] != "=":
            continue
        position += 1
        while position < len(content) and content[position] in _ASCII_WHITESPACE:
            position += 1
        if position >= len(content):
            return None
        quote = content[position]
        if quote in "\"'":
            closing = content.find(quote, position + 1)
            if closing < 0:
                return None
            return web_encoding_name(content[position + 1 : closing])
        end = position
        while end < len(content) and content[end] not in _ASCII_WHITESPACE + ";":
            end += 1
        return web_encoding_name(content[position:end])


def _xml_declaration_encoding(data: bytes) -> str | None:
    """The HTML standard's "get an XML encoding": the encoding an ``<?xml ...?>`` declaration names."""
    if not data.startswith(b"<?xml"):
        return None
    end = data.find(b">")
    if end < 0:
        return None
    position = data.find(b"encoding", 0, end)
    if position < 0:
        return None
    position += 8
    while position < end and data[position] <= 0x20:
        position += 1
    if position >= end or data[position] != 0x3D:
        return None
    position += 1
    while position < end and data[position] <= 0x20:
        position += 1
    if position >= end or data[position] not in (0x22, 0x27):
        return None
    quote = data[position]
    closing = data.find(bytes([quote]), position + 1)
    if closing < 0:
        return None
    candidate = data[position + 1 : closing]
    if any(byte <= 0x20 for byte in candidate):
        return None
    name = web_encoding_name(candidate.decode("latin-1"))
    if name in ("UTF-16BE", "UTF-16LE"):
        return "UTF-8"
    return name
