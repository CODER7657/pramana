"""Revoked certificates. Every doubt about a list must end in a refusal."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding

from pramana.adapters.ap2_trust import TrustedIssuers, UntrustedIssuerError
from tests.unit.test_ap2_trust import NOW, Party, token


def crl(
    by: Party,
    *revoked: Party,
    name: str | None = None,
    start: int = -1,
    end: int | None = 1,
    extension: x509.ExtensionType | None = None,
) -> bytes:
    subject = by.cert.subject if name is None else x509.Name(
        [x509.NameAttribute(x509.NameOID.COMMON_NAME, name)]
    )
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(subject)
        .last_update(NOW + timedelta(days=start))
        .next_update(NOW + timedelta(days=end or 0))
    )
    for party in revoked:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(party.cert.serial_number)
            .revocation_date(NOW - timedelta(hours=1))
            .build()
        )
    if extension is not None:
        builder = builder.add_extension(extension, critical=True)
    return builder.sign(by.key, hashes.SHA256()).public_bytes(Encoding.PEM)


class Chain:
    """root -> middle -> bank, and the file the merchant keeps its lists in."""

    def __init__(self, folder: Path) -> None:
        self.root = Party("Root", ca=True)
        self.middle = Party("Middle", self.root, ca=True)
        self.bank = Party("Bank", self.middle)
        self.path = folder / "lists.pem"
        self.save(crl(self.root), crl(self.middle))
        self.trust = TrustedIssuers(
            roots=[self.root.cert], revocations=self.path, clock=lambda: NOW
        )

    def save(self, *lists: bytes) -> None:
        self.path.write_bytes(b"".join(lists))

    def ask(self) -> Any:
        return self.trust(token(self.bank, self.middle))


@pytest.fixture
def chain(tmp_path: Path) -> Chain:
    return Chain(tmp_path)


def test_a_good_chain_with_current_lists_is_accepted(chain: Chain) -> None:
    assert chain.ask() is not None


def test_a_revoked_signer_or_intermediate_is_refused(chain: Chain) -> None:
    chain.save(crl(chain.root), crl(chain.middle, chain.bank))
    with pytest.raises(UntrustedIssuerError, match="revoked"):
        chain.ask()
    chain.save(crl(chain.root, chain.middle), crl(chain.middle))
    with pytest.raises(UntrustedIssuerError, match="revoked"):
        chain.ask()


def test_a_new_file_counts_at_once(chain: Chain) -> None:
    chain.ask()
    chain.save(crl(chain.root), crl(chain.middle, chain.bank))
    with pytest.raises(UntrustedIssuerError):
        chain.ask()
    chain.save(crl(chain.root), crl(chain.middle))
    assert chain.ask() is not None


def test_a_list_is_needed_from_every_issuer(chain: Chain) -> None:
    for only in (chain.root, chain.middle):
        chain.save(crl(only))
        with pytest.raises(UntrustedIssuerError, match="no current"):
            chain.ask()


@pytest.mark.parametrize(
    "bad",
    [
        {"start": -3, "end": -2},
        {"start": 1, "end": 2},
        {"extension": x509.DeltaCRLIndicator(1)},
        {
            "extension": x509.IssuingDistributionPoint(
                None, None, True, False, None, False, False
            )
        },
    ],
    ids=["expired", "future", "delta", "partial"],
)
def test_a_list_that_cannot_clear_anyone_does_not(
    chain: Chain, bad: dict[str, Any]
) -> None:
    chain.save(crl(chain.root), crl(chain.middle, **bad))
    with pytest.raises(UntrustedIssuerError, match="no current"):
        chain.ask()


def test_an_expired_list_still_revokes(chain: Chain) -> None:
    old = crl(chain.middle, chain.bank, start=-3, end=-2)
    chain.save(crl(chain.root), crl(chain.middle), old)
    with pytest.raises(UntrustedIssuerError, match="revoked"):
        chain.ask()


def test_a_delta_or_partial_list_still_revokes(chain: Chain) -> None:
    partial = x509.IssuingDistributionPoint(
        None, None, True, False, None, False, False
    )
    for extension in (x509.DeltaCRLIndicator(1), partial):
        extra = crl(chain.middle, chain.bank, extension=extension)
        for lists in ([crl(chain.middle), extra], [extra, crl(chain.middle)]):
            chain.save(crl(chain.root), *lists)
            with pytest.raises(UntrustedIssuerError, match="revoked"):
                chain.ask()


def test_somebody_elses_list_under_the_same_name_does_not_count(chain: Chain) -> None:
    impostor = Party("Middle", ca=True)
    chain.save(crl(chain.root), crl(impostor))
    with pytest.raises(UntrustedIssuerError, match="no current"):
        chain.ask()
    # Nor can it block a certificate the real issuer still stands behind.
    chain.save(crl(chain.root), crl(chain.middle), crl(impostor, chain.bank))
    assert chain.ask() is not None


def test_an_issuer_not_allowed_to_sign_lists_does_not_count(tmp_path: Path) -> None:
    chain = Chain(tmp_path)
    chain.middle = Party("Middle", chain.root, ca=True, may_sign=True)
    chain.bank = Party("Bank", chain.middle)
    chain.save(crl(chain.root), crl(chain.middle))
    with pytest.raises(UntrustedIssuerError, match="no current"):
        chain.ask()


@pytest.mark.parametrize("broken", [b"", b"junk", None], ids=["empty", "junk", "gone"])
def test_a_file_that_breaks_later_refuses(chain: Chain, broken: bytes | None) -> None:
    chain.ask()
    if broken is None:
        chain.path.unlink()
    else:
        chain.path.write_bytes(broken)
    with pytest.raises(UntrustedIssuerError, match="cannot read"):
        chain.ask()


def test_a_half_written_list_refuses(chain: Chain) -> None:
    whole = chain.path.read_bytes()
    chain.path.write_bytes(whole[:-40])
    with pytest.raises(UntrustedIssuerError, match="cannot read"):
        chain.ask()


def test_a_bad_file_stops_the_start(chain: Chain, tmp_path: Path) -> None:
    for path in (tmp_path / "missing.pem", tmp_path / "bad.pem"):
        if path.name == "bad.pem":
            path.write_bytes(chain.root.cert.public_bytes(Encoding.PEM))
        with pytest.raises(ValueError, match="revocation lists"):
            TrustedIssuers(roots=[chain.root.cert], revocations=path)


def test_pinned_keys_have_no_lists(chain: Chain) -> None:
    from jwcrypto.jwk import JWK  # noqa: PLC0415

    key = JWK.from_pyca(chain.bank.key.public_key())
    with pytest.raises(ValueError, match="need roots"):
        TrustedIssuers(keys={"a": key}, revocations=chain.path)
