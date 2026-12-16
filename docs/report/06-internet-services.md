# 6. Internet services security: secure channel, messages and tunnel

Abdelrahman Zayed (23P0094)

## Background

Data sent between two computers can be read, changed, delayed, dropped or replaced by whoever controls a point on the way. A protocol that protects it has to solve three problems: agree on a key, prove who is on the other side, and protect every message after that.

**Agreeing on a key.** Older versions of TLS let the client encrypt a secret with the server's RSA key. TLS 1.3 removed this option, so all of its public key exchanges now have forward secrecy: a key stolen later does not open traffic recorded earlier [1, Sec. 1.2]. It does this with temporary Diffie-Hellman keys.

**Proving identity.** Diffie-Hellman alone does not say who holds the other key, so an attacker in the middle can exchange keys with each side separately. Signing the exchange stops that, but Krawczyk shows that a careless signature still leaves a hole. In his identity misbinding attack the attacker learns no key, yet one side ends up believing that it shares the key with the wrong person [2]. His SIGMA design adds a MAC over the identity, with a key that comes from the shared secret. TLS 1.3 also signs the handshake and finishes with a MAC over it [1, Sec. 2].

**Protecting each record.** TLS 1.3 numbers its records in each direction and uses the number when it encrypts, so a replayed or reordered record fails the check [1, Sec. 5.3]. It also sends an explicit closing message, because otherwise the receiver cannot tell a finished connection from one that an attacker cut short [1, Sec. 6.1].

**Protecting messages from the server.** A channel like TLS ends at the server, which can read everything. End-to-end encryption keeps the server out. Davis described a flaw in the obvious way to do it, signing and then encrypting: the recipient can decrypt the signed message and encrypt it again for someone else, who then thinks that the sender wrote to them. The simplest of his fixes is to put the recipient's name inside the signed text [3]. The Double Ratchet used by Signal goes further and takes a new key for every message, which gives forward secrecy to each one [4].

| | Protects on the network | Hides content from the server | Forward secrecy |
|---|---|---|---|
| TLS 1.3 [1] | Yes | No | Per connection |
| Sign, then encrypt for the recipient [3] | Yes | Yes | No |
| Double Ratchet [4] | Yes | Yes | Per message |
| Our suite | Yes | Yes | Per connection, not for stored messages |

## Objective

This part combines the other five modules to protect real network traffic. It must:

1. Give every connection new keys, and refuse a fake server before the user sends a password (F4, S2, S7).
2. Detect any record that was changed, replayed, reordered, dropped or cut off (S1).
3. Deliver messages and files through a server that cannot read them, with proof of who sent them (F10, S3, S4).
4. Protect an existing TCP service without changing it (F11).

## Method

**The handshake.** `scs/net/channel.py` follows the ideas of TLS 1.3 and SIGMA in four messages:

1. The client sends a random value and a temporary X25519 public key.
2. The server sends the same, with its certificate and an RSA-PSS signature over everything so far.
3. The client sends an HMAC over the whole handshake.
4. The server does the same with a different key.

Before step 3 the client checks that the certificate was issued by the CA it trusts, carries the expected server name and has the role `server`. It then checks the signature with the key in that certificate. Both sides run HKDF-SHA256 on the X25519 secret and the handshake hash, which gives two AES keys, one per direction, and two HMAC keys. The server's certificate is part of both the signature and the HMAC, so its identity is tied to the keys.

**Records.** Each message becomes one AES-256-GCM record. Its direction and its number are authenticated data and are never sent. Both sides count on their own, so a record in the wrong place fails the tag check and the connection ends. A special closing record marks the normal end.

**Login.** A user logs in with a password inside the channel, or signs the handshake hash with their private key. The hash is different for every connection, so a recorded signature is worthless on the next one.

**Messages.** `scs/net/envelope.py` protects a message from one user to another:

1. Write a header with the sender, recipient, time, message ID and the SHA-256 of the body.
2. Sign the header and body with the sender's RSA key.
3. Encrypt everything with a new AES key, and encrypt that key for the recipient.

The recipient's name is inside the signature, which is the fix that Davis recommends [3]. The receiving client checks the signature, the recipient's name and the hash, and refuses an ID that it has seen before. It also remembers each contact's key fingerprint and refuses a key that changes.

**Sharing a key.** Two users can also share an AES key from their key stores, for example for files that they both work on. The key management module seals the key for the recipient, and it is sent as a signed message like any file.

**The tunnel.** `scs/net/tunnel.py` puts the channel in front of any TCP service. One end runs beside the service, the other on the user's computer. The user's program connects to the local end and the service sees an ordinary connection. Neither has to be changed.

**How are the modules integrated?** Each module has a fixed interface that was agreed on the first day, with 33 contract tests that check it. The table shows where each one is used.

| Module | Used in the handshake | Used for records and messages |
|---|---|---|
| Block cipher | | Every record, message and file |
| Public key | X25519 exchange, server signature | Message signatures, sealing the message key |
| Hashing | Handshake hash, HKDF, HMAC | SHA-256 of the body |
| Key management | Opens the server's key | Opens the user's key |
| Authentication | Server certificate | Passwords, certificates of contacts |

**Why not use TLS directly?** For a real product we would: Python's `ssl` module is reviewed by many more people than our code. The project asks us to apply our own modules to an internet service, so we built a small protocol from known parts.

## Results

**Tests.** The complete suite has 178 automated tests and all of them pass. 49 of them cover this part: 11 for the channel, 19 for the whole system with a running server, 14 for a hostile network, and 5 for the command line. The tests lower the scrypt cost to save time, and one test checks that the program itself uses the full cost. We ran three kinds of tests: unit tests of single functions against published test vectors, contract tests between modules, and integration tests that play the attacker.

The hostile network tests put a proxy between a client and the live server. The proxy can change, repeat or drop any message. We first let it pass everything on unchanged. Alice could log in and send a message, so the proxy alone breaks nothing.

| Attack | What the test does | Result |
|---|---|---|
| Reading traffic | Records every byte sent and searches for the message and password | Neither is found |
| Changing the handshake or login | The proxy flips one bit in each of the first six messages in turn | Refused every time |
| Changing a record | Flips one bit | Record refused, connection ends |
| Replaying or reordering records | Sends a record twice, or leaves one out | Record refused, connection ends |
| Sending a record back to its author | Returns the client's record to the client | Record refused, connection ends |
| Sending garbage | Sends random bytes, a web request or a false length | The server keeps working for others |
| Cutting the connection | Closes the socket without the closing record | Reported as an error |
| Fake server | Uses a wrong name, a stolen certificate without its key, or a user's certificate | Refused before login |
| Changing a stored message | Flips one bit in the server's copy | Shown as blocked |
| Forging the sender | Mallory writes "from alice" and signs with her own key | Shown as blocked |
| Replaying a stored message | The server delivers the same message twice | Second copy blocked |
| Replacing a contact's key | Changes the remembered fingerprint | Sending is refused |

We also let six clients register and send at the same time. All 30 messages arrived once, and each sender's messages kept their order.

**Speed.** `python scripts/bench_network.py` ran on a Linux virtual machine with two cores of an Intel Xeon at 2.10 GHz and Python 3.13.18. Client and server were on the same machine, so the times leave out the network.

| Operation | Median | Slowest |
|---|---:|---:|
| TCP connection only (50 runs) | 0.01 ms | 0.45 ms |
| TCP connection and handshake (50 runs) | 41.6 ms | 63.4 ms |
| Password login (10 runs) | 716.3 ms | 796.9 ms |
| Certificate login (10 runs) | 397.0 ms | 527.8 ms |
| 100-character message, from send to read (50 runs) | 86.3 ms | 142.3 ms |
| 5 MB file, from send to read (5 runs) | 286.7 ms | 308.1 ms |

| 100 MB download (5 runs) | Median speed |
|---|---:|
| Directly from the service | 3134 MB/s |
| Through the tunnel | 268 MB/s |

The handshake sends 1983 bytes in total. The server's first reply accounts for 1851 of them, because it carries the certificate and the signature.

A message takes about twice as long as a handshake. It needs two operations with an RSA private key, one to sign and one to open, where the handshake needs only the server's signature. A login takes longer on purpose. A password login runs scrypt twice, once on the server and once to open the user's key store. A certificate login runs it only for the key store. Requirement N2 asks for less than one second, and the measured time is well inside it.

The tunnel first reached 52 MB/s. Measuring single records explained why. Encrypting 1 KB took 55 µs and 32 KB took 67 µs, so most of the time went into preparing the cipher and not into encrypting. Reading up to 256 KB at a time instead of 32 KB raised the speed to 268 MB/s with no change to security. It is still far below the direct connection. Both ends of the tunnel ran in one Python process here, so they shared one interpreter, and two computers may do better.

## Conclusion

**How does the suite secure internet services?** In two layers. The channel protects everything between a client and the server, and the envelope protects messages from the server itself. The tunnel offers the first layer to programs that know nothing about it. Every attack that we tested was refused.

The limits are:

- Everything depends on receiving the right CA certificate. An attacker who replaces `ca.pem` during setup can pose as the server.
- The server is also the CA. A dishonest server could issue a false certificate for a contact the user has never talked to. Comparing fingerprints in person reveals it.
- The server sees who writes to whom, when, and how much.
- Stored messages have no forward secrecy. Whoever steals a user's RSA key can open every sealed message they copied before. The Double Ratchet solves this [4].
- The tunnel proves the server's identity to the client but not the other way round.
- The protocol is our own and has not been reviewed by experts. Passing our tests does not prove it secure.

## References

[1] E. Rescorla, "The Transport Layer Security (TLS) Protocol Version 1.3," RFC 8446, Aug. 2018. [Online]. Available: https://www.rfc-editor.org/rfc/rfc8446.html

[2] H. Krawczyk, "SIGMA: The 'SIGn-and-MAc' Approach to Authenticated Diffie-Hellman and Its Use in the IKE Protocols," in *Advances in Cryptology - CRYPTO 2003*, Lecture Notes in Computer Science, vol. 2729. Berlin, Germany: Springer, 2003, pp. 400-425. doi: 10.1007/978-3-540-45146-4_24.

[3] D. Davis, "Defective Sign & Encrypt in S/MIME, PKCS#7, MOSS, PEM, PGP, and XML," 2001. [Online]. Available: https://theworld.com/~dtd/sign_encrypt/sign_encrypt7.html

[4] T. Perrin, M. Marlinspike, and R. Schmidt, "The Double Ratchet Algorithm," Revision 4, Signal, Nov. 2025. [Online]. Available: https://signal.org/docs/specifications/doubleratchet/
