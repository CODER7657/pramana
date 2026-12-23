"""Whose signature counts: the issuers a merchant has decided to trust.

AP2 leaves this decision to a function its caller supplies, so a careless one makes
every signature worthless. :class:`TrustedIssuers` cannot be left empty by accident:
with nothing configured it does not start. A certificate must be in date, and one
that issued another must have been allowed to.

It is not a full PKIX validator. It does no revocation and does not read name
constraints or extended key usage. A configured root is trusted for *every*
certificate it issues, so give it a root that exists for mandate issuers, not a
public web root.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from itertools import pairwise
from pathlib import Path
from typing import Any, Final

from cryptography import x509
from jwcrypto.jwk import JWK

MAX_CERTIFICATES: Final = 5
"""Longer ``x5c`` headers are refused before any of them is parsed."""


class UntrustedIssuerError(Exception):
    """The mandate's signer is not one this merchant trusts."""


class TrustedIssuers:
    """Finds the key a root mandate must be signed with, or refuses.

    ``keys`` maps a ``kid`` to a pinned issuer key. ``roots`` are certificates that
    may vouch for an issuer through the ``x5c`` header.
    """

    def __init__(
        self,
        *,
        keys: Mapping[str, JWK] | None = None,
        roots: Sequence[x509.Certificate] = (),
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._keys = dict(keys or {})
        self._roots = tuple(roots)
        self._clock = clock or (lambda: datetime.now(UTC))
        if not self._keys and not self._roots:
            raise ValueError(
                "no trusted issuer: configure at least one key or one root "
                "certificate, or every self-signed mandate would be accepted"
            )

    @classmethod
    def load(cls, path: Path) -> TrustedIssuers:
        """Read a PEM file of root certificates, or a JSON Web Key Set.

        Raises ``ValueError`` for anything unusable, so a typo stops the start-up.
        """
        try:
            raw = path.read_bytes()
            if raw.lstrip().startswith(b"-----BEGIN"):
                return cls(roots=x509.load_pem_x509_certificates(raw))
            entries = json.loads(raw)["keys"]
            keys = {entry["kid"]: JWK(**entry) for entry in entries}
        except Exception as exc:
            raise ValueError(f"cannot read trusted issuers from {path}") from exc
        if len(keys) != len(entries) or not all(
            isinstance(kid, str) and kid for kid in keys
        ):
            raise ValueError("every trusted issuer key needs its own kid")
        if any(key.get("kty") != "EC" or key.has_private for key in keys.values()):
            raise ValueError("trusted issuer keys must be public EC keys")
        return cls(keys=keys)

    def __call__(self, token: Any) -> JWK:
        """The key for the root hop. Whether it signed the token is AP2's check."""
        header = token.header
        if "x5c" in header and self._roots:
            return self._from_certificates(header["x5c"])
        return self._pinned(header.get("kid"))

    def _pinned(self, kid: Any) -> JWK:
        if kid is None and len(self._keys) == 1:
            # Nothing to choose between, and a wrong signer still fails: the
            # signature is checked against this key.
            return next(iter(self._keys.values()))
        key = self._keys.get(kid) if isinstance(kid, str) else None
        if key is None:
            raise UntrustedIssuerError("the mandate names no issuer key we trust")
        return key

    def _from_certificates(self, x5c: Any) -> JWK:
        from ap2.sdk.utils import b64url_decode  # noqa: PLC0415

        if not isinstance(x5c, list) or not 0 < len(x5c) <= MAX_CERTIFICATES:
            raise UntrustedIssuerError("x5c must list one to five certificates")
        try:
            chain = [x509.load_der_x509_certificate(b64url_decode(c)) for c in x5c]
        except Exception as exc:
            raise UntrustedIssuerError(f"unreadable certificate: {exc}") from exc

        for cert in chain:
            self._require_in_date(cert)
        for below, (cert, issuer) in enumerate(pairwise(chain)):
            _require_may_issue(issuer, below)
            if not _issued_by(cert, issuer):
                raise UntrustedIssuerError("the certificates do not form a chain")
        if not any(self._vouches(root, chain[-1]) for root in self._roots):
            raise UntrustedIssuerError("no trusted root issued this certificate")
        return JWK.from_pyca(chain[0].public_key())

    def _vouches(self, root: x509.Certificate, cert: x509.Certificate) -> bool:
        now = self._clock()
        in_date = root.not_valid_before_utc <= now <= root.not_valid_after_utc
        return in_date and (cert == root or _issued_by(cert, root))

    def _require_in_date(self, cert: x509.Certificate) -> None:
        now = self._clock()
        if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
            raise UntrustedIssuerError("a certificate is expired or not yet valid")


def _issued_by(cert: x509.Certificate, issuer: x509.Certificate) -> bool:
    try:
        cert.verify_directly_issued_by(issuer)
    except Exception:
        # Wrong name, wrong signature or an algorithm we cannot check: in every
        # case nobody has shown that this issuer signed this certificate.
        return False
    return True


def _require_may_issue(cert: x509.Certificate, below: int) -> None:
    """Refuse a certificate used as an issuer without permission to be one."""
    try:
        basic = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except (x509.ExtensionNotFound, x509.DuplicateExtension, ValueError) as exc:
        raise UntrustedIssuerError(
            "a certificate in the chain may not issue others"
        ) from exc
    if not basic.ca or (basic.path_length is not None and basic.path_length < below):
        raise UntrustedIssuerError("a certificate in the chain may not issue others")
    try:
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        return
    if not usage.key_cert_sign:
        raise UntrustedIssuerError("a certificate in the chain may not issue others")
