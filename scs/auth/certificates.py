"""Authentication module, part 2: X.509 certificates.  Owner: Mariam Shemies

The role ('user' or 'server') goes in the Organizational Unit field. It stops a
user who registers under the server's name from pretending to be the server.
"""


def create_ca(name: str, private_pem: bytes) -> bytes:
    """Return a self-signed CA certificate (PEM) for an RSA private key."""
    raise NotImplementedError


def issue_certificate(
    ca_private_pem: bytes,
    ca_cert_pem: bytes,
    subject: str,
    public_pem: bytes,
    role: str = "user",
    days: int = 365,
) -> bytes:
    """Return a certificate (PEM) that binds `subject` and `role` to a public key."""
    raise NotImplementedError


def verify_certificate(
    cert_pem: bytes,
    ca_cert_pem: bytes,
    expected_name: str | None = None,
    expected_role: str | None = None,
) -> bytes:
    """Check signature, dates, name and role, then return the public key as PEM.

    Raise AuthenticationError if any check fails.
    """
    raise NotImplementedError
