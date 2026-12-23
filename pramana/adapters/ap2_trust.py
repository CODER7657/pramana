"""Whose signature counts: the issuers a merchant has decided to trust.

AP2 leaves this decision to a function its caller supplies, so a careless one makes
every signature worthless. :class:`TrustedIssuers` cannot be left empty by accident:
with nothing configured it does not start. A certificate must be in date, and one
that issued another must have been allowed to.

With ``revocations``, every certificate also needs a current list from whoever issued
it, and must not be on it. Without, revoked certificates are not noticed.

It is not a full PKIX validator. It does not read name constraints or extended key
usage, and it never fetches anything. A configured root is trusted for *every*
certificate it issues, so give it a root that exists for mandate issuers, not a
public web root.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from itertools import pairwise
from pathlib import Path
from typing import Any, Final

from cryptography import x509
from jwcrypto.jwk import JWK

MAX_CERTIFICATES: Final = 5
"""Longer ``x5c`` headers are refused before any of them is parsed."""

_PEM_LIST: Final = re.compile(
    rb"-----BEGIN X509 CRL-----.+?-----END X509 CRL-----", re.DOTALL
)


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
        revocations: Path | None = None,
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
        self._revocations = revocations
        self._parsed: tuple[bytes, tuple[x509.CertificateRevocationList, ...]] | None
        self._parsed = None
        if revocations is not None:
            if not self._roots:
                raise ValueError("revocation lists need roots: pinned keys have none")
            try:
                self._lists()
            except UntrustedIssuerError as exc:
                raise ValueError(str(exc)) from exc

    @classmethod
    def load(cls, path: Path, *, revocations: Path | None = None) -> TrustedIssuers:
        """Read a PEM file of root certificates, or a JSON Web Key Set.

        ``revocations`` is a PEM file of certificate revocation lists. It is read
        again for every payment, so replacing the file is enough to update it.

        Raises ``ValueError`` for anything unusable, so a typo stops the start-up.
        """
        roots: list[x509.Certificate] = []
        entries: list[Any] = []
        keys: dict[Any, JWK] = {}
        try:
            raw = path.read_bytes()
            if raw.lstrip().startswith(b"-----BEGIN"):
                roots = x509.load_pem_x509_certificates(raw)
            else:
                entries = json.loads(raw)["keys"]
                keys = {entry["kid"]: JWK(**entry) for entry in entries}
        except Exception as exc:
            raise ValueError(f"cannot read trusted issuers from {path}") from exc
        if roots:
            return cls(roots=roots, revocations=revocations)
        if len(keys) != len(entries) or not all(
            isinstance(kid, str) and kid for kid in keys
        ):
            raise ValueError("every trusted issuer key needs its own kid")
        if any(key.get("kty") != "EC" or key.has_private for key in keys.values()):
            raise ValueError("trusted issuer keys must be public EC keys")
        return cls(keys=keys, revocations=revocations)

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
        root = next((r for r in self._roots if self._vouches(r, chain[-1])), None)
        if root is None:
            raise UntrustedIssuerError("no trusted root issued this certificate")
        if self._revocations is not None:
            lists = self._lists()
            for cert, issuer in pairwise((*chain, root)):
                if cert != issuer:
                    self._require_not_revoked(cert, issuer, lists)
        return JWK.from_pyca(chain[0].public_key())

    def _lists(self) -> tuple[x509.CertificateRevocationList, ...]:
        """The lists as they are on disk now. Parsed again only when they changed."""
        assert self._revocations is not None  # noqa: S101
        try:
            raw = self._revocations.read_bytes()
            if self._parsed is None or self._parsed[0] != raw:
                found = tuple(map(x509.load_pem_x509_crl, _PEM_LIST.findall(raw)))
                if not found or raw.count(b"-----BEGIN") != len(found):
                    raise ValueError("expected only revocation lists")  # noqa: TRY301
                self._parsed = (raw, found)
            return self._parsed[1]
        except (OSError, ValueError) as exc:
            raise UntrustedIssuerError("cannot read the revocation lists") from exc

    def _require_not_revoked(
        self,
        cert: x509.Certificate,
        issuer: x509.Certificate,
        lists: Sequence[x509.CertificateRevocationList],
    ) -> None:
        now, current = self._clock(), False
        for crl in lists:
            if not _list_from(crl, issuer):
                continue
            if crl.get_revoked_certificate_by_serial_number(cert.serial_number):
                raise UntrustedIssuerError("a certificate has been revoked")
            ends = crl.next_update_utc
            in_date = ends is not None and crl.last_update_utc <= now <= ends
            current |= in_date and _covers_everything(crl)
        if not current:
            raise UntrustedIssuerError("no current revocation list from an issuer")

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


def _list_from(crl: x509.CertificateRevocationList, issuer: x509.Certificate) -> bool:
    """Whether this issuer signed the list, and may."""
    try:
        if crl.issuer != issuer.subject or not crl.is_signature_valid(
            issuer.public_key()  # type: ignore[arg-type]
        ):
            return False
        usage = issuer.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        return True
    except Exception:
        return False
    return usage.crl_sign


def _covers_everything(crl: x509.CertificateRevocationList) -> bool:
    """Whether a certificate missing from this list is known to be good.

    A critical extension means it covers only part of what the issuer signed, or only
    what changed. Such a list can still revoke, but it clears nobody.
    """
    try:
        return not any(extension.critical for extension in crl.extensions)
    except Exception:
        return False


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
