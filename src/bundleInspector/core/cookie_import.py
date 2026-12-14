"""
Browser cookie import utilities.

Supports importing cookies from:
- Netscape/curl cookie files
- JSON cookie array (browser extension export)
- EditThisCookie JSON format
- Chrome/Firefox cookie header string
"""

from __future__ import annotations

import json
import logging
import sqlite3
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)


def _dpapi_unprotect(data: bytes) -> bytes | None:
    """Windows DPAPI CryptUnprotectData via ctypes (no pywin32 dependency).

    Returns the decrypted bytes, or None on any failure / non-Windows.
    """
    if sys.platform != "win32":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class _Blob(ctypes.Structure):
            _fields_ = [
                ("cbData", wintypes.DWORD),
                ("pbData", ctypes.POINTER(ctypes.c_char)),
            ]

        buf = ctypes.create_string_buffer(bytes(data), len(data))
        blob_in = _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        blob_out = _Blob()
        ok = ctypes.windll.crypt32.CryptUnprotectData(
            ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)
        )
        if not ok:
            return None
        try:
            return ctypes.string_at(blob_out.pbData, blob_out.cbData)
        finally:
            ctypes.windll.kernel32.LocalFree(blob_out.pbData)
    except Exception as e:
        logger.debug(f"DPAPI unprotect failed: {e}")
        return None


def _chromium_local_state_path(db_path: Path) -> Path | None:
    """Locate the browser's `Local State` file (holds the encrypted master key) by
    walking up from the cookie DB path (handles both `Default/Cookies` and the newer
    `Default/Network/Cookies` layouts)."""
    for parent in list(db_path.parents)[:5]:
        candidate = parent / "Local State"
        if candidate.exists():
            return candidate
    return None


def _chromium_master_key(db_path: Path) -> bytes | None:
    """Recover the AES-256 master key used to encrypt Chromium cookie values on Windows:
    base64-decode `os_crypt.encrypted_key` from Local State, strip the `DPAPI` prefix, and
    DPAPI-unprotect the remainder. Returns None if unavailable."""
    local_state = _chromium_local_state_path(db_path)
    if not local_state:
        return None
    try:
        import base64

        data = json.loads(local_state.read_text(encoding="utf-8-sig"))
        key_b64 = (data.get("os_crypt") or {}).get("encrypted_key")
        if not key_b64:
            return None
        blob = base64.b64decode(key_b64)
        if blob[:5] != b"DPAPI":
            return None
        return _dpapi_unprotect(blob[5:])
    except Exception as e:
        logger.debug(f"chromium master key unavailable: {e}")
        return None


def _decrypt_chromium_value(encrypted: bytes, key: bytes | None) -> str | None:
    """Decrypt a single Chromium `encrypted_value` blob.

    - `v10`/`v11`: AES-256-GCM (3-byte tag + 12-byte nonce + ciphertext + 16-byte GCM tag),
      using the DPAPI-recovered master key. Requires the optional `cryptography` package.
    - `v20`: app-bound encryption (Chrome 127+) -- not supported; returns None.
    - otherwise: a legacy whole-blob DPAPI ciphertext.
    Returns None (never raises) so a single undecryptable cookie can't break the import.
    """
    if not encrypted:
        return None
    try:
        prefix = bytes(encrypted[:3])
        if prefix in (b"v10", b"v11"):
            if key is None:
                return None
            try:
                from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            except ImportError:
                return None
            nonce = encrypted[3:15]
            payload = encrypted[15:]
            plaintext = AESGCM(key).decrypt(nonce, payload, None)
            return plaintext.decode("utf-8", errors="replace")
        if prefix == b"v20":
            return None  # app-bound encryption (Chrome 127+) -- needs the app-bound key
        dec = _dpapi_unprotect(bytes(encrypted))
        return dec.decode("utf-8", errors="replace") if dec else None
    except Exception as e:
        logger.debug(f"cookie value decrypt failed: {e}")
        return None


def _present_columns(cursor: sqlite3.Cursor, table: str, wanted: tuple[str, ...]) -> list[str]:
    """Of ``wanted``, the columns this cookie table actually has.

    Cookie-database schemas differ across browser versions, so naming an absent column in the
    SELECT fails the whole import rather than losing one attribute. Probing keeps a cookie jar
    readable on an older or variant profile and simply omits what it cannot describe.
    """
    try:
        cursor.execute(f"PRAGMA table_info({table})")
        available = {str(row[1]) for row in cursor.fetchall()}
    except sqlite3.Error:
        return []
    return [name for name in wanted if name in available]


def _copy_db_with_sidecars(db_path: Path, tmp_dir: Path) -> Path:
    """Copy an SQLite DB plus its ``-wal`` / ``-shm`` sidecars into ``tmp_dir`` and
    return the copied main-DB path.

    Copying (instead of opening the live file) avoids Windows file-lock errors when the
    browser is running, and copying the sidecars ensures recent WAL-resident rows are
    visible -- on Windows the browser is usually open and the newest cookies live only
    in the ``-wal`` file, so copying the main DB alone would silently miss them.
    """
    import shutil

    dst = tmp_dir / db_path.name
    shutil.copy2(db_path, dst)
    for suffix in ("-wal", "-shm"):
        side = db_path.with_name(db_path.name + suffix)
        if side.exists():
            try:
                shutil.copy2(side, tmp_dir / side.name)
            except OSError:
                pass
    return dst


@dataclass(frozen=True, slots=True)
class ImportedCookie:
    """One cookie with the host information the jar recorded for it.

    The flat ``dict[str, str]`` the legacy helpers return cannot say which site a cookie belongs
    to, so a multi-target run has no way to send each site only its own session. Importing
    records keeps that attribution available; ``flatten_cookies`` reproduces the legacy shape.
    """

    name: str
    value: str
    domain: str = ""
    path: str = "/"
    secure: bool = False
    host_only: bool = False

    def applies_to_host(self, host: str) -> bool:
        """RFC 6265 domain matching, used to attribute a cookie to a target host.

        A host-only cookie matches its host exactly; a domain cookie also matches subdomains.
        A record with no recorded domain (a bare ``Cookie:`` header has none) matches nothing
        here, so the caller decides explicitly where an unattributed cookie goes.
        """
        target = (host or "").strip().lower().rstrip(".")
        owner = (self.domain or "").strip().lower().lstrip(".").rstrip(".")
        if not target or not owner:
            return False
        if target == owner:
            return True
        return not self.host_only and target.endswith(f".{owner}")


def flatten_cookies(records: Iterable[ImportedCookie]) -> dict[str, str]:
    """Collapse records to the legacy ``name -> value`` mapping, last occurrence winning."""
    return {record.name: record.value for record in records}


def cookies_for_host(records: Iterable[ImportedCookie], host: str) -> dict[str, str]:
    """The cookies a jar holds for one host, as a ``name -> value`` mapping.

    Ordered so that a more specific (host-only) record wins over a domain-wide one of the same
    name, which is what a browser would send.
    """
    matched = [record for record in records if record.applies_to_host(host)]
    matched.sort(key=lambda record: (record.host_only, len(record.domain)))
    return flatten_cookies(matched)


def import_cookies(source: str, domain: str = "") -> dict[str, str]:
    """
    Import cookies from various sources.

    Auto-detects the format based on content/path.

    Args:
        source: File path, browser name, or cookie string
        domain: Optional domain filter

    Returns:
        Dict of cookie name → value
    """
    return flatten_cookies(import_cookie_records(source, domain))


def import_cookie_records(source: str, domain: str = "") -> tuple[ImportedCookie, ...]:
    """Import cookies while keeping the host each one is scoped to.

    Same sources and auto-detection as :func:`import_cookies`; the records carry the attribution
    a multi-target run needs to send each site only its own jar. A bare cookie-header string has
    no host of its own, so ``domain`` is taken as the host it is being attributed to.
    """
    # Check if it's a file path
    path = Path(source)
    if path.exists() and path.is_file():
        return import_cookie_records_from_file(path, domain)

    # Check if it's a browser name
    if source.lower() in ("chrome", "firefox", "edge", "chromium"):
        return import_cookie_records_from_browser(source.lower(), domain)

    # Treat as cookie header string: "name1=val1; name2=val2"
    return parse_cookie_header_records(source, domain)


def import_cookies_from_file(
    path: Path,
    domain: str = "",
) -> dict[str, str]:
    """Import cookies from a file (auto-detect format)."""
    return flatten_cookies(import_cookie_records_from_file(path, domain))


def import_cookie_records_from_file(
    path: Path,
    domain: str = "",
) -> tuple[ImportedCookie, ...]:
    """Import cookies from a file, keeping the host each one is scoped to."""
    # utf-8-sig strips a UTF-8 BOM; a BOM survives .strip() (U+FEFF is not whitespace) and
    # would defeat the JSON '['/'{' format sniff below, silently dropping every cookie.
    content = path.read_text(encoding="utf-8-sig", errors="replace")
    stripped = content.strip()

    # JSON array format
    if stripped.startswith("["):
        return parse_json_cookie_records(stripped, domain)

    # JSON object format - could be a single cookie or a wrapper
    if stripped.startswith("{"):
        try:
            data = json.loads(stripped)
            # Check if it's a wrapper with a cookies array inside
            if isinstance(data, dict):
                for key in ("cookies", "cookie", "data"):
                    if key in data and isinstance(data[key], list):
                        return parse_json_cookie_records(json.dumps(data[key]), domain)
            # Otherwise treat as single cookie object
            return parse_json_cookie_records(f"[{stripped}]", domain)
        except json.JSONDecodeError:
            return parse_json_cookie_records(f"[{stripped}]", domain)

    # Netscape cookie file format
    has_netscape_header = "# Netscape HTTP Cookie File" in content
    has_tab_fields = any(
        len(row.split("\t")) == 7
        for line in content.splitlines()
        if (row := _strip_httponly_marker(line.strip())) and not row.startswith("#")
    )
    if has_netscape_header or has_tab_fields:
        return parse_netscape_cookie_records(content, domain)

    # Header string format: name=value; name2=value2 (or single cookie without semicolon)
    if "=" in content:
        return parse_cookie_header_records(content, domain)

    logger.warning(f"Could not detect cookie file format: {path}")
    return ()


def parse_json_cookies(
    content: str,
    domain: str = "",
) -> dict[str, str]:
    """
    Parse cookies from JSON array format.

    Supports:
    - EditThisCookie export: [{"name": "x", "value": "y", "domain": ".example.com"}]
    - Simple format: [{"name": "x", "value": "y"}]
    - Cookie-Editor format: [{"name": "x", "value": "y", "domain": ".example.com"}]
    """
    return flatten_cookies(parse_json_cookie_records(content, domain))


def parse_json_cookie_records(
    content: str,
    domain: str = "",
) -> tuple[ImportedCookie, ...]:
    """Parse JSON cookie exports, keeping each cookie's recorded host."""
    try:
        data = json.loads(content)
    except json.JSONDecodeError as e:
        logger.warning(f"Invalid JSON cookie data: {e}")
        return ()

    records: list[ImportedCookie] = []

    for item in data:
        if not isinstance(item, dict):
            continue

        name = item.get("name", "")
        value = item.get("value", "")

        if not name:
            continue

        cookie_domain = item.get("domain", "")
        if not isinstance(cookie_domain, str):
            cookie_domain = ""

        # Filter by domain if specified
        if domain and cookie_domain and not _domain_matches(cookie_domain, domain):
            continue

        # `hostOnly` is what the browser extensions export; a leading dot is the older
        # serialization of "this domain and its subdomains".
        host_only = item.get("hostOnly")
        if not isinstance(host_only, bool):
            host_only = bool(cookie_domain) and not cookie_domain.startswith(".")
        path = item.get("path")
        records.append(ImportedCookie(
            name=name,
            value=value if isinstance(value, str) else "",
            domain=cookie_domain,
            path=path if isinstance(path, str) and path else "/",
            secure=bool(item.get("secure")),
            host_only=host_only,
        ))

    return tuple(records)


def _strip_httponly_marker(line: str) -> str:
    """curl/wget serialize HttpOnly cookies with a literal `#HttpOnly_` prefix on the domain field.
    Strip it so these real 7-field cookie lines are not mistaken for `#` comments and dropped --
    HttpOnly is exactly the flag on the session/auth cookies an authenticated scan needs."""
    return line[len("#HttpOnly_"):] if line.startswith("#HttpOnly_") else line


def parse_netscape_cookies(
    content: str,
    domain: str = "",
) -> dict[str, str]:
    """
    Parse Netscape/curl cookie file format.

    Format: domain\tinclude_subdomains\tpath\tsecure\texpiry\tname\tvalue
    Lines starting with # are comments.
    """
    return flatten_cookies(parse_netscape_cookie_records(content, domain))


def parse_netscape_cookie_records(
    content: str,
    domain: str = "",
) -> tuple[ImportedCookie, ...]:
    """Parse a Netscape/curl cookie file, keeping each cookie's host and flags.

    Field 2 of the format is the jar's own subdomain marker: ``TRUE`` means the cookie is sent to
    subdomains as well, ``FALSE`` means that exact host only.
    """
    records: list[ImportedCookie] = []

    for raw in content.split("\n"):
        line = _strip_httponly_marker(raw.strip())

        # Skip comments and empty lines
        if not line or line.startswith("#"):
            continue

        parts = line.split("\t")
        if len(parts) < 7:
            continue

        cookie_domain = parts[0]
        name = parts[5]
        value = parts[6]

        if not name:
            continue

        # Filter by domain
        if domain and not _domain_matches(cookie_domain, domain):
            continue

        include_subdomains = parts[1].strip().upper() == "TRUE"
        records.append(ImportedCookie(
            name=name,
            value=value,
            domain=cookie_domain,
            path=parts[2] or "/",
            secure=parts[3].strip().upper() == "TRUE",
            host_only=not include_subdomains and not cookie_domain.startswith("."),
        ))

    return tuple(records)


def parse_cookie_header(header: str) -> dict[str, str]:
    """
    Parse cookie header string.

    Format: "name1=value1; name2=value2"
    """
    return flatten_cookies(parse_cookie_header_records(header))


def parse_cookie_header_records(header: str, domain: str = "") -> tuple[ImportedCookie, ...]:
    """Parse a ``Cookie:`` header string.

    A header carries no host information, so ``domain`` is the host the caller attributes these
    cookies to. Left empty, the records match no host and the caller must place them explicitly:
    a bare header is exactly the case where only the operator knows which site it belongs to.
    """
    records: list[ImportedCookie] = []

    # Clean up multiline
    header = header.strip().replace("\n", "").replace("\r", "")

    # Remove "Cookie: " prefix if present
    if header.lower().startswith("cookie:"):
        header = header[7:].strip()

    for pair in header.split(";"):
        pair = pair.strip()
        if "=" not in pair:
            continue

        name, value = pair.split("=", 1)
        name = name.strip()
        value = value.strip()

        if name:
            records.append(ImportedCookie(
                name=name, value=value, domain=domain, host_only=bool(domain),
            ))

    return tuple(records)


def import_cookies_from_browser(
    browser: str,
    domain: str = "",
) -> dict[str, str]:
    """
    Import cookies from a browser's cookie database.

    Reads the SQLite cookie database directly.
    Note: Browser must be closed, and encrypted values
    require platform-specific decryption.

    Args:
        browser: 'chrome', 'firefox', 'edge', or 'chromium'
        domain: Domain filter

    Returns:
        Dict of cookie name → value
    """
    return flatten_cookies(import_cookie_records_from_browser(browser, domain))


def import_cookie_records_from_browser(
    browser: str,
    domain: str = "",
) -> tuple[ImportedCookie, ...]:
    """Import browser cookies while keeping the host each one is scoped to."""
    db_path = _find_cookie_db(browser)
    if not db_path:
        logger.warning(
            f"Could not find {browser} cookie database. "
            f"Export cookies using a browser extension instead."
        )
        return ()

    if browser == "firefox":
        return _read_firefox_cookie_records(db_path, domain)
    return _read_chromium_cookie_records(db_path, domain)


def _find_cookie_db(browser: str) -> Path | None:
    """Find browser cookie database path."""
    import platform
    system = platform.system()

    if system == "Windows":
        local = Path.home() / "AppData" / "Local"
        roaming = Path.home() / "AppData" / "Roaming"

        paths = {
            "chrome": local / "Google" / "Chrome" / "User Data" / "Default" / "Cookies",
            "edge": local / "Microsoft" / "Edge" / "User Data" / "Default" / "Cookies",
            "chromium": local / "Chromium" / "User Data" / "Default" / "Cookies",
            "firefox": None,  # Firefox uses profiles
        }

        if browser == "firefox":
            profiles_dir = roaming / "Mozilla" / "Firefox" / "Profiles"
            if profiles_dir.exists():
                for profile in profiles_dir.iterdir():
                    cookies_db = profile / "cookies.sqlite"
                    if cookies_db.exists():
                        return cookies_db

        path = paths.get(browser)
        if path and path.exists():
            return path

    elif system == "Darwin":  # macOS
        paths = {
            "chrome": Path.home() / "Library" / "Application Support" / "Google" / "Chrome" / "Default" / "Cookies",
            "edge": Path.home() / "Library" / "Application Support" / "Microsoft Edge" / "Default" / "Cookies",
            "chromium": Path.home() / "Library" / "Application Support" / "Chromium" / "Default" / "Cookies",
            "firefox": None,
        }

        if browser == "firefox":
            profiles_dir = Path.home() / "Library" / "Application Support" / "Firefox" / "Profiles"
            if profiles_dir.exists():
                for profile in profiles_dir.iterdir():
                    cookies_db = profile / "cookies.sqlite"
                    if cookies_db.exists():
                        return cookies_db

        path = paths.get(browser)
        if path and path.exists():
            return path

    elif system == "Linux":
        paths = {
            "chrome": Path.home() / ".config" / "google-chrome" / "Default" / "Cookies",
            "chromium": Path.home() / ".config" / "chromium" / "Default" / "Cookies",
            "edge": Path.home() / ".config" / "microsoft-edge" / "Default" / "Cookies",
            "firefox": None,
        }

        if browser == "firefox":
            profiles_dir = Path.home() / ".mozilla" / "firefox"
            if profiles_dir.exists():
                for profile in profiles_dir.iterdir():
                    cookies_db = profile / "cookies.sqlite"
                    if cookies_db.exists():
                        return cookies_db

        path = paths.get(browser)
        if path and path.exists():
            return path

    return None


def _read_firefox_cookies(
    db_path: Path,
    domain: str = "",
) -> dict[str, str]:
    """Read cookies from Firefox SQLite database."""
    return flatten_cookies(_read_firefox_cookie_records(db_path, domain))


def _read_firefox_cookie_records(
    db_path: Path,
    domain: str = "",
) -> tuple[ImportedCookie, ...]:
    """Read Firefox cookies with the host each one is scoped to."""
    records: list[ImportedCookie] = []

    import shutil
    import tempfile

    tmp_dir = Path(tempfile.mkdtemp(prefix="bi_ff_cookies_"))
    conn = None
    try:
        # Copy the DB (+ WAL sidecars) first: Firefox is often running and Windows
        # file locking would otherwise raise "database is locked" and yield nothing.
        db_copy = _copy_db_with_sidecars(db_path, tmp_dir)
        conn = sqlite3.connect(str(db_copy))
        cursor = conn.cursor()

        # `host` keeps the jar's own scope marker: a leading dot means the cookie is sent to
        # subdomains too, no dot means that exact host. Without it a multi-target run cannot tell
        # which site a cookie belongs to.
        selected = _present_columns(
            cursor, "moz_cookies", ("name", "value", "host", "path", "isSecure"),
        )
        columns = ", ".join(selected)
        if domain and "host" in selected:
            cursor.execute(
                f"SELECT {columns} FROM moz_cookies WHERE host LIKE ?",
                (f"%{domain}%",)
            )
        else:
            cursor.execute(f"SELECT {columns} FROM moz_cookies")

        for row in cursor.fetchall():
            fields = dict(zip(selected, row, strict=True))
            name = fields.get("name")
            if not name:
                continue
            host = fields.get("host") or ""
            records.append(ImportedCookie(
                name=name, value=fields.get("value") or "", domain=host,
                path=fields.get("path") or "/", secure=bool(fields.get("isSecure")),
                host_only=bool(host) and not host.startswith("."),
            ))

    except sqlite3.Error as e:
        logger.warning(
            f"Could not read Firefox cookies: {e}. "
            f"Make sure Firefox is closed."
        )
    except OSError as e:
        logger.warning(f"Could not access Firefox cookie database: {e}")
    finally:
        if conn:
            conn.close()
        shutil.rmtree(tmp_dir, ignore_errors=True)

    return tuple(records)


def _read_chromium_cookies(
    db_path: Path,
    domain: str = "",
) -> dict[str, str]:
    """
    Read cookies from Chromium-based browser SQLite database.

    Note: Chromium encrypts cookie values. This function reads
    unencrypted values only (value column). For encrypted values,
    use a browser extension to export cookies as JSON.
    """
    return flatten_cookies(_read_chromium_cookie_records(db_path, domain))


def _read_chromium_cookie_records(
    db_path: Path,
    domain: str = "",
) -> tuple[ImportedCookie, ...]:
    """Read Chromium cookies with the host each one is scoped to."""
    records: list[ImportedCookie] = []

    try:
        # Copy DB (+ WAL sidecars) into a temp dir to avoid Windows lock errors and to
        # capture recent WAL-resident cookies the running browser hasn't checkpointed.
        import shutil
        import tempfile

        tmp_dir = Path(tempfile.mkdtemp(prefix="bi_cr_cookies_"))

        try:
            db_copy = _copy_db_with_sidecars(db_path, tmp_dir)

            conn = None
            try:
                conn = sqlite3.connect(str(db_copy))
                cursor = conn.cursor()

                # Recover the DPAPI master key once so encrypted values can be decrypted.
                master_key = _chromium_master_key(db_path)

                # `host_key` keeps the jar's own scope marker (a leading dot means subdomains
                # too), which is what lets a multi-target run send each site only its own jar.
                selected = _present_columns(cursor, "cookies", (
                    "name", "value", "encrypted_value", "host_key", "path", "is_secure",
                ))
                columns = ", ".join(selected)
                if domain and "host_key" in selected:
                    cursor.execute(
                        f"SELECT {columns} FROM cookies WHERE host_key LIKE ?",
                        (f"%{domain}%",)
                    )
                else:
                    cursor.execute(f"SELECT {columns} FROM cookies")

                def _record(name: str, value: str, fields: dict[str, object]) -> None:
                    host = str(fields.get("host_key") or "")
                    records.append(ImportedCookie(
                        name=name, value=value, domain=host,
                        path=str(fields.get("path") or "/"),
                        secure=bool(fields.get("is_secure")),
                        host_only=bool(host) and not host.startswith("."),
                    ))

                undecryptable = False
                for row in cursor.fetchall():
                    fields = dict(zip(selected, row, strict=True))
                    name = fields.get("name")
                    if not name:
                        continue
                    value = fields.get("value")
                    if value:
                        _record(str(name), str(value), fields)
                        continue
                    encrypted_value = fields.get("encrypted_value")
                    if encrypted_value:
                        decrypted = _decrypt_chromium_value(bytes(encrypted_value), master_key)
                        if decrypted is not None:
                            _record(str(name), decrypted, fields)
                        else:
                            undecryptable = True

                if undecryptable and not records:
                    logger.info(
                        "Chrome cookies are encrypted and could not be decrypted "
                        "(install the optional 'cryptography' package, or the profile uses "
                        "app-bound encryption). Alternatively export via a cookie extension "
                        "and use --cookies-file with the exported JSON."
                    )

            except sqlite3.Error as e:
                logger.warning(f"Could not read Chromium cookies: {e}")
            finally:
                if conn:
                    conn.close()
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    except Exception as e:
        logger.warning(f"Could not read Chromium cookies: {e}")

    return tuple(records)


def _domain_matches(cookie_domain: str, target_domain: str) -> bool:
    """Check if cookie domain matches target domain."""
    # Remove leading dot and normalize case (domains are case-insensitive)
    cookie_domain = cookie_domain.lstrip(".").lower()
    target_domain = target_domain.lstrip(".").lower()

    # Exact match
    if cookie_domain == target_domain:
        return True

    # Subdomain match: target is subdomain of cookie domain
    if target_domain.endswith(f".{cookie_domain}"):
        return True

    # Reverse match: cookie is subdomain of target domain
    if cookie_domain.endswith(f".{target_domain}"):
        return True

    return False
