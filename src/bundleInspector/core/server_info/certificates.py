"""The leaf certificate of a connection as named attributes."""

from __future__ import annotations

import hashlib
from typing import Any

from bundleInspector.core.server_info.facts import MAX_COUNT, MAX_SAN_SAMPLE, clean_text

MAX_CERTIFICATE_BYTES = 64 * 1024
MAX_NAMES = 1000


def read_certificate(der: bytes) -> tuple[dict[str, list[str]], dict[str, Any]]:
    """Catalogue items (``subject.CN`` ...) and the summary a report shows.

    A certificate is untrusted input: every part that cannot be read is left out.
    """
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    if len(der) > MAX_CERTIFICATE_BYTES:
        raise ValueError("certificate too large")
    certificate = x509.load_der_x509_certificate(der)
    short = {
        NameOID.COMMON_NAME: "CN", NameOID.ORGANIZATION_NAME: "O", NameOID.ORGANIZATIONAL_UNIT_NAME: "OU",
        NameOID.LOCALITY_NAME: "L", NameOID.STATE_OR_PROVINCE_NAME: "ST", NameOID.COUNTRY_NAME: "C",
        NameOID.EMAIL_ADDRESS: "email",
    }
    items: dict[str, list[str]] = {}
    summary: dict[str, Any] = {"fingerprint": hashlib.sha256(der).hexdigest()}
    for side in ("subject", "issuer"):
        try:
            attributes = [
                (short[attribute.oid], str(attribute.value))
                for attribute in getattr(certificate, side) if attribute.oid in short
            ]
        except ValueError:
            attributes = []
        for name, value in attributes:
            items.setdefault(f"{side}.{name}", []).append(value)
        items[f"{side}_names"] = [",".join(name for name, _ in attributes)]
        by_name = dict(reversed(attributes))
        label = by_name.get("CN") or by_name.get("O")
        summary[side] = clean_text(label)[0] if label else None
    items["self_signed"] = [str(certificate.subject.public_bytes() == certificate.issuer.public_bytes()).lower()]
    try:
        constraints = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
        items["ca"] = [str(constraints.ca).lower()]
    except (x509.ExtensionNotFound, ValueError):
        items["ca"] = ["absent"]
    try:
        names = certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)[:MAX_NAMES]
    except (x509.ExtensionNotFound, ValueError):
        names = []
    items["san"], items["san_count"] = list(names), [str(len(names))]
    items["lifetime_days"] = [str((certificate.not_valid_after_utc - certificate.not_valid_before_utc).days)]
    summary["san_count"] = min(len(names), MAX_COUNT)
    summary["san_sample"] = sorted({clean_text(name)[0] for name in names})[:MAX_SAN_SAMPLE]
    return items, summary
