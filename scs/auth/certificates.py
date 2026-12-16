"""Authentication module, part 2: X.509 certificates.  Owner: Mariam Shemies

The role ('user' or 'server') goes in the Organizational Unit field. It stops a
user who registers under the server's name from pretending to be the server.
"""
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID

from scs.errors import AuthenticationError

CA_DAYS = 3650
# Certificates start a little in the past, so a computer whose clock is slightly
# behind does not refuse a new one.
CLOCK_SKEW = timedelta(minutes=5)


def _build(subject, issuer, public_key, signing_key, days: int, is_ca: bool) -> bytes:
    """Create and sign one certificate. Used for the CA and for everyone else."""
    now = datetime.now(timezone.utc)
    end = now + timedelta(days=days)
    # With days=-1 the end is yesterday. The start must still come before it.
    start = min(now, end) - CLOCK_SKEW
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(end)
        # Critical: software that does not understand this field must refuse the
        # certificate instead of ignoring the field.
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
        .sign(signing_key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def create_ca(name: str, private_pem: bytes) -> bytes:
    """Return a self-signed CA certificate (PEM) for an RSA private key."""
    key = serialization.load_pem_private_key(private_pem, password=None)
    # Self-signed: subject and issuer are the same, and the key signs itself.
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    return _build(subject, subject, key.public_key(), key, CA_DAYS, is_ca=True)


def issue_certificate(
    ca_private_pem: bytes,
    ca_cert_pem: bytes,
    subject: str,
    public_pem: bytes,
    role: str = "user",
    days: int = 365,
) -> bytes:
    """Return a certificate (PEM) that binds `subject` and `role` to a public key."""
    ca_key = serialization.load_pem_private_key(ca_private_pem, password=None)
    ca_cert = x509.load_pem_x509_certificate(ca_cert_pem)
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, subject),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, role),
    ])
    public_key = serialization.load_pem_public_key(public_pem)
    # ca=False: the owner cannot use this certificate to sign other certificates.
    return _build(name, ca_cert.subject, public_key, ca_key, days, is_ca=False)


def verify_certificate(
    cert_pem: bytes,
    ca_cert_pem: bytes,
    expected_name: str | None = None,
    expected_role: str | None = None,
) -> bytes:
    """Check signature, dates, name and role, then return the public key as PEM.

    Raise AuthenticationError if any check fails.
    """
    try:
        cert = x509.load_pem_x509_certificate(cert_pem)
        ca = x509.load_pem_x509_certificate(ca_cert_pem)
        # The signature check below does not look at this field. Without it, any
        # user could sign certificates with their own key.
        is_ca = ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        # Checks that the issuer name is the CA's name and the signature is the CA's.
        cert.verify_directly_issued_by(ca)
        public_pem = cert.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    except Exception as error:
        # A damaged certificate can fail in many ways inside the library. All of
        # them mean the same to the caller: do not trust it.
        raise AuthenticationError("the certificate is not valid") from error

    if not is_ca:
        raise AuthenticationError("the issuer is not a certificate authority")
    now = datetime.now(timezone.utc)
    for item in (cert, ca):
        if not item.not_valid_before_utc <= now <= item.not_valid_after_utc:
            raise AuthenticationError("the certificate is expired or not valid yet")
    _check_field(cert, NameOID.COMMON_NAME, expected_name, "name")
    _check_field(cert, NameOID.ORGANIZATIONAL_UNIT_NAME, expected_role, "role")
    return public_pem


def _check_field(cert, oid, expected: str | None, label: str) -> None:
    if expected is None:
        return  # the caller did not ask for this check
    values = [attribute.value for attribute in cert.subject.get_attributes_for_oid(oid)]
    # Comparing the whole list also refuses a certificate with two names.
    if values != [expected]:
        raise AuthenticationError(f"the certificate has the wrong {label}")
