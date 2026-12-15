# Public key cryptography

Hassan Hazem (23P0415) · CSE461 · Secure Communication Suite

## Background

Suppose Alice wants to send Bob a file while he is offline. AES can protect the file, but Bob needs the same secret key that Alice used. Sending that key alongside the file in plain text would give the server everything it needs to read the file. A public key lets Alice prepare a secret for Bob using information he can publish in advance.

RSA supports two distinct operations in this design. OAEP lets Alice encrypt a short secret for Bob. PSS lets Alice sign a message so Bob can check who sent it [1]. These operations use different keys in the exchange. Alice encrypts with Bob's public key and signs with her own private key. Anyone who has Bob's public key can encrypt something for him, so successful decryption alone cannot establish who sent it.

A live connection has different requirements. Both parties are present and can contribute fresh secrets. X25519 lets them compute a common value after exchanging public keys [2]. TLS 1.3 illustrates why ephemeral Diffie–Hellman is useful for forward secrecy [3]. The suite uses this principle in its own handshake.

## Objective

The public key module lets two users protect a message without first sharing a password, check signatures and agree on fresh secrets for live connections. It supports requirements F3 and F4 for key sharing, S4 for sender authentication and S7 for protecting recorded traffic. The module supplies the cryptographic operations. The certificate and channel code must establish whose public key is being used and which handshake fields the signature covers.

## Method

**Choosing and identifying keys.** PyCryptodome generates RSA keys with a default modulus of 3072 bits. NIST associates that size with approximately 128 bits of classical security [4, Table 2]. The module rejects generation below 2048 bits. It exports the private key in unencrypted PKCS#8 PEM for the key store to protect. To compare contacts, users can read out a SHA-256 fingerprint in sixteen groups. Hashing the binary DER public key keeps line breaks in PEM from changing the result. The comparison needs a trusted second channel.

**Protecting stored messages.** OAEP limits the input to k − 2h − 2 bytes, where k is the RSA modulus length in bytes and h is the digest length [1, Sec. 7.1.1]. With RSA-3072 and SHA-256 this gives 384 − 64 − 2 = 318 bytes. A 32-byte AES key fits easily. Even a small file can exceed that limit.

For each envelope, the module requests a fresh key from the block cipher module. AES-256-GCM protects the payload and authenticates it with a tag [5]. RSA-OAEP encrypts only the AES key. This keeps the number of RSA encryptions at one as the message grows. The envelope starts with a two-byte big-endian length, followed by the wrapped key and the AES blob. With the default RSA size the wrapped key occupies 384 bytes.

The receiver checks the boundary, unwraps the key, checks its length and asks the block cipher module to authenticate and decrypt the payload. A damaged envelope, wrong key or failed tag produces the same decryption error. This avoids revealing the failing step through the message. It does not establish that every failure takes the same time.

**Checking authorship.** The message layer supplies the header and body to the signing function. RSA-PSS signs their SHA-256 digest. Verification returns false if the data changes, the signature is malformed or the public key belongs to someone else. The receiver must also validate the sender's certificate and check the message ID to reject replays.

**Protecting connections.** Each endpoint creates a fresh X25519 pair and exchanges its 32-byte public value. The server signs the handshake to bind those values to its identity. Without authentication, an intermediary could substitute its own public values. The X25519 operation rejects invalid lengths and exchanges that yield a zero secret. The channel design passes the shared secret to HKDF-SHA256 to derive separate keys for each direction. Once the ephemeral secrets and session keys are discarded, later theft of the server's RSA signing key alone cannot recover past session keys.

## Results

I ran `python scripts/bench_public_key.py` on an Intel Core i7-9750H CPU @ 2.60 GHz with Python 3.13.5. The table gives median elapsed time in milliseconds across five key generations and ten calls per other operation. RSA encryption and signing used 32 bytes of input. The times include PEM import where the function accepts PEM. X25519 agreement measures one endpoint using existing keys and excludes the network, signature and key derivation.

| Algorithm | Key generation | Encrypt | Decrypt | Sign | Verify | Agree |
|---|---:|---:|---:|---:|---:|---:|
| RSA-2048 | 230.0675 | 0.3233 | 15.7805 | 16.0659 | 0.3250 | — |
| RSA-3072 | 774.8950 | 0.4260 | 37.2012 | 37.0827 | 0.3779 | — |
| RSA-4096 | 2188.4130 | 0.4515 | 61.3000 | 61.4710 | 0.4775 | — |
| X25519 | 0.0495 | — | — | — | — | 0.0744 |

Five of six contract tests and five of six additional tests passed. They covered the exact OAEP size boundary, wrong keys, malformed signatures, stable fingerprints and the published X25519 example [2, Sec. 6.1]. The full suite had 11 passes and 60 skips. The unfinished block cipher caused both public key skips. In a separate run, an in-memory AES-GCM substitute using the specified blob layout allowed all twelve public key tests to pass, including the 100,000-byte round trip and modified wrapped key. Integration with the team's block cipher remains unverified.

## Conclusion

On this computer, RSA key generation took longer than any other measured operation. Signing and decryption also became more expensive as the modulus grew. The results support generating long-lived RSA keys during setup and using inexpensive ephemeral X25519 keys for each connection. These measurements cover local function calls only. Stored envelopes still depend on the recipient's long-term RSA key. Anyone who obtains that private key can decrypt previously copied envelopes even if the original network session had forward secrecy.

**References**

[1] K. Moriarty et al., “PKCS #1: RSA Cryptography Specifications Version 2.2,” RFC 8017, Nov. 2016. [Secs. 7.1 and 8.1](https://www.rfc-editor.org/rfc/rfc8017.html).

[2] A. Langley, M. Hamburg, and S. Turner, “Elliptic Curves for Security,” RFC 7748, Jan. 2016. [Sec. 6.1](https://www.rfc-editor.org/rfc/rfc7748.html#section-6.1).

[3] E. Rescorla, “The Transport Layer Security (TLS) Protocol Version 1.3,” RFC 8446, Aug. 2018. [Sec. 2.2](https://www.rfc-editor.org/rfc/rfc8446.html#section-2.2).

[4] E. Barker, “Recommendation for Key Management: Part 1 – General,” NIST SP 800-57 Part 1 Rev. 5, May 2020. [doi:10.6028/NIST.SP.800-57pt1r5](https://doi.org/10.6028/NIST.SP.800-57pt1r5).

[5] D. McGrew, “An Interface and Algorithms for Authenticated Encryption,” RFC 5116, Jan. 2008. [Sec. 5.2](https://www.rfc-editor.org/rfc/rfc5116.html#section-5.2).
