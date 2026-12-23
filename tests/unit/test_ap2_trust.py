"""Which issuers count, and every way a certificate can fail to."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from ap2.sdk.utils import b64url_encode
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from jwcrypto.jwk import JWK

from pramana.adapters.ap2_trust import TrustedIssuers, UntrustedIssuerError

NOW = datetime(2026, 12, 23, tzinfo=UTC)


class Party:
    """A key and a certificate, issued by ``by`` or by itself."""

    def __init__(
        self,
        name: str,
        by: Party | None = None,
        *,
        ca: bool = False,
        path_length: int | None = None,
        may_sign: bool | None = None,
        start: int = -1,
        end: int = 1,
        issuer_name: str | None = None,
    ) -> None:
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.name = name
        signer = by or self
        builder = (
            x509.CertificateBuilder()
            .subject_name(_name(name))
            .issuer_name(_name(issuer_name or signer.name))
            .public_key(self.key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(NOW + timedelta(days=start))
            .not_valid_after(NOW + timedelta(days=end))
        )
        if ca:
            builder = builder.add_extension(
                x509.BasicConstraints(ca=True, path_length=path_length), critical=True
            )
        if may_sign is not None:
            builder = builder.add_extension(
                x509.KeyUsage(
                    digital_signature=True, content_commitment=False,
                    key_encipherment=False, data_encipherment=False,
                    key_agreement=False, key_cert_sign=may_sign, crl_sign=False,
                    encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
        self.cert = builder.sign(signer.key, hashes.SHA256())


def _name(value: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, value)])


def token(*chain: Party, **header: Any) -> Any:
    if chain:
        header["x5c"] = [
            b64url_encode(p.cert.public_bytes(Encoding.DER)) for p in chain
        ]
    return SimpleNamespace(header=header)


def trusting(*roots: Party) -> TrustedIssuers:
    return TrustedIssuers(roots=[r.cert for r in roots], clock=lambda: NOW)


def same_key(found: JWK, party: Party) -> bool:
    return bool(
        found.thumbprint() == JWK.from_pyca(party.key.public_key()).thumbprint()
    )


ROOT = Party("Root", ca=True)


class TestWhoIsAccepted:
    def test_an_issuer_directly_under_the_root(self) -> None:
        issuer = Party("Issuer", ROOT)
        assert same_key(trusting(ROOT)(token(issuer)), issuer)

    @pytest.mark.parametrize("may_sign", [None, True])
    def test_an_issuer_under_a_real_intermediate(self, may_sign: bool | None) -> None:
        middle = Party("Middle", ROOT, ca=True, path_length=0, may_sign=may_sign)
        issuer = Party("Issuer", middle)
        assert same_key(trusting(ROOT)(token(issuer, middle)), issuer)

    def test_a_chain_that_includes_the_root(self) -> None:
        issuer = Party("Issuer", ROOT)
        assert same_key(trusting(ROOT)(token(issuer, ROOT)), issuer)

    def test_any_of_several_roots(self) -> None:
        issuer = Party("Issuer", ROOT)
        assert same_key(trusting(Party("Other", ca=True), ROOT)(token(issuer)), issuer)


LEAF = Party("Any Shop", ROOT)
EXPIRED = Party("Expired", ROOT, ca=True, start=-9, end=-1)
NO_SIGNING = Party("Middle", ROOT, ca=True, may_sign=False)
SHORT = Party("Short", ROOT, ca=True, path_length=0)
BELOW_SHORT = Party("Below", SHORT, ca=True)
OLD_ROOT = Party("Old Root", ca=True, start=-9, end=-1)
IMPOSTOR = Party("Root", ca=True)


class TestWhoIsRefused:
    @pytest.mark.parametrize(
        ("root", "chain"),
        [
            pytest.param(ROOT, [Party("Self")], id="self-signed"),
            pytest.param(ROOT, [Party("Issuer", IMPOSTOR)], id="same-name-other-key"),
            pytest.param(ROOT, [Party("Forged", LEAF), LEAF], id="leaf-as-issuer"),
            pytest.param(
                ROOT, [Party("Issuer", NO_SIGNING), NO_SIGNING], id="key-usage"
            ),
            pytest.param(
                ROOT,
                [Party("Issuer", BELOW_SHORT), BELOW_SHORT, SHORT],
                id="path-too-long",
            ),
            pytest.param(ROOT, [Party("Issuer", EXPIRED), EXPIRED], id="old-middle"),
            pytest.param(ROOT, [Party("Issuer", ROOT, start=-9, end=-1)], id="expired"),
            pytest.param(ROOT, [Party("Issuer", ROOT, start=1, end=9)], id="too-early"),
            pytest.param(OLD_ROOT, [Party("Issuer", OLD_ROOT)], id="expired-root"),
            pytest.param(ROOT, [Party("Self"), SHORT], id="not-a-chain"),
            pytest.param(
                ROOT, [Party("Issuer", ROOT, issuer_name="Else")], id="wrong-name"
            ),
            pytest.param(ROOT, [LEAF] * 6, id="too-many"),
        ],
    )
    def test_certificates(self, root: Party, chain: list[Party]) -> None:
        with pytest.raises(UntrustedIssuerError):
            trusting(root)(token(*chain))

    @pytest.mark.parametrize("x5c", [[], "text", None, {}, ["!!"], [1], [None]])
    def test_a_malformed_header(self, x5c: Any) -> None:
        with pytest.raises(UntrustedIssuerError):
            trusting(ROOT)(token(x5c=x5c))


class TestPinnedKeys:
    A, B = (JWK.generate(kty="EC", crv="P-256") for _ in range(2))

    def test_by_name(self) -> None:
        trust = TrustedIssuers(keys={"a": self.A, "b": self.B})
        assert trust(token(kid="b")) is self.B

    def test_the_only_key_needs_no_name(self) -> None:
        assert TrustedIssuers(keys={"a": self.A})(token()) is self.A

    @pytest.mark.parametrize("header", [{}, {"kid": "c"}, {"kid": ["a"]}, {"kid": 1}])
    def test_an_unknown_name_is_refused(self, header: dict[str, Any]) -> None:
        trust = TrustedIssuers(keys={"a": self.A, "b": self.B})
        with pytest.raises(UntrustedIssuerError):
            trust(token(**header))

    def test_certificates_are_not_believed_without_a_root(self) -> None:
        trust = TrustedIssuers(keys={"a": self.A})
        assert trust(token(Party("Self"))) is self.A

    @pytest.mark.parametrize("empty", [{}, {"keys": {}}, {"roots": []}])
    def test_nothing_configured_does_not_start(self, empty: dict[str, Any]) -> None:
        with pytest.raises(ValueError, match="no trusted issuer"):
            TrustedIssuers(**empty)
