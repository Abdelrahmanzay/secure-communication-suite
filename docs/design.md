# Design

## Layers

```mermaid
flowchart TD
    GUI[Desktop window] --> Client
    CLI[Command line] --> Client[Chat client]
    Client --> Channel[Secure channel]
    Server[Chat server] --> Channel
    Tunnel[TCP tunnel] --> Channel
    Client --> Envelope[Message envelope]
    Client --> Keys[Key store]
    Server --> Keys
    Server --> Auth[Passwords and certificates]
    Channel --> Auth
    Channel --> Crypto[Block cipher, public key, hashing]
    Envelope --> Crypto
    Keys --> Crypto
```

A layer calls only the layers below it. The functions each module must offer, with their errors, are in the docstrings of the source files.

## Algorithm choices

| Need | Choice | Reason | Alternative we rejected |
|---|---|---|---|
| Encryption | AES-256-GCM | Encrypts and detects changes in one step | DES has a 56-bit key and can be searched by brute force. CBC needs a separate MAC |
| Key transport and signatures | RSA-3072, OAEP and PSS | 128-bit security level in NIST SP 800-57 | RSA-1024 is too short. PKCS#1 v1.5 encryption is open to padding attacks |
| Session key agreement | X25519 | New keys for each connection, so old traffic stays safe if the RSA key leaks | RSA key transport has no forward secrecy |
| Hash | SHA-256 | No practical collisions known | MD5 collisions can be made in seconds |
| Passwords | scrypt | Uses a lot of memory, which slows down guessing on GPUs | A plain SHA-256 hash is too fast to guess |
| Certificates | X.509 | Same format as HTTPS | A home-made format |

PyCryptodome is the library in the specification's skeleton code. It does not create X.509 certificates, so the authentication module uses `cryptography` for that.

## Secure channel

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    C->>S: random, ephemeral X25519 key
    S->>C: random, ephemeral X25519 key, certificate, RSA-PSS signature
    Note over C: check certificate, name, role and signature
    Note over C,S: X25519 secret, then HKDF-SHA256, gives 4 keys
    C->>S: HMAC over the handshake
    S->>C: HMAC over the handshake
    C->>S: AES-GCM records
    S->>C: AES-GCM records
```

The signature covers every handshake field sent before it. The two directions use different keys. Each record carries its direction and a counter as authenticated data, so a record that is replayed, dropped, reordered or sent back to its author fails the GCM check. A final "close" record lets the receiver tell a normal end from a cut connection.

## Messages

The client signs the header and body with the sender's RSA key, then encrypts the result for the recipient: a random AES key encrypts the data and the recipient's RSA key encrypts the AES key. The header holds sender, recipient, time, message ID and SHA-256 of the body.

An AES key from a key store is shared the same way: it is sealed with the recipient's public key and sent as a file that ends in `.sealedkey`.

On arrival the client checks the signature against the sender's certificate, checks that the message was written for this user, compares the SHA-256, and refuses an ID it has already seen.

## Accounts

1. The client creates an RSA key pair. The private key stays in the key store on the user's computer.
2. It sends the username, password and public key, and signs the connection's handshake hash to prove it owns the private key.
3. The server saves the password hash and issues a certificate for the public key.

A user logs in with the password, or signs the handshake hash with the private key. Because that hash is different for every connection, a captured signature is useless later.

Certificates contain a role. A user certificate is not accepted as a server certificate.

## Data on disk

| File | Content | Protection |
|---|---|---|
| `server.keystore` | CA key and server key | AES-GCM under a key from the passphrase |
| `users.json` | Salt, scrypt hash, failed logins | Hash cannot be reversed |
| `certs/<user>.pem` | Certificates | Public |
| `mail/<user>/*.bin` | Waiting messages | Sealed for the recipient |
| `<user>.keystore` | User's private key | AES-GCM under a key from the password |
| `<user>.contacts.json` | Known fingerprints | Public |

## Known limits

- The server is also the CA, so a dishonest server could issue a fake certificate for a new contact. The client remembers fingerprints and refuses a changed key, and users can compare fingerprints in person for the first contact.
- The server knows who sends messages to whom, when, and how large they are.
- There is forward secrecy on the network, but not for stored messages: whoever gets a user's RSA key can open sealed messages they copied earlier.
- The same password protects the account and the local key store, and the server sees it during a password login. Certificate login does not send it.
- The tunnel authenticates the server to the client. Access control for the client is left to the service behind it.
- There is no certificate revocation.
