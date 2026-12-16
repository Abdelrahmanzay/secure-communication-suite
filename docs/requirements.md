# Software requirements specification

## Purpose and scope

The suite lets registered users exchange messages and files that only the recipient can read, protects files on disk, and can put an encrypted channel in front of an existing TCP service. It runs on Windows, Linux and macOS with Python 3.10 or newer.

Out of scope: group chats, mobile clients, hiding who talks to whom, and protection of a computer that is already infected.

## Users

- A chat user sends and receives messages and files.
- A server administrator sets up the server and hands out the CA certificate.

## Functional requirements

Each user story in the specification maps to one or more requirements.

| ID | Requirement | User story | Test |
|---|---|---|---|
| F1 | Encrypt and decrypt messages with AES-256 | Encrypt my messages with a block cipher | `test_contract_block_cipher` |
| F2 | Encrypt files of any size without loading them into memory | Encrypt my messages with a block cipher | `test_contract_block_cipher` |
| F3 | Share an AES key with another user through their public key | Share keys with public key cryptosystems | `test_contract_keystore`, `test_integration`, `test_cli` |
| F4 | Agree on new session keys for every connection | Share keys with public key cryptosystems | `test_channel` |
| F5 | Detect any change to a message or file | Verify integrity with hashing functions | `test_contract_hashing`, `test_integration` |
| F6 | Store keys encrypted under a passphrase | Manage my keys securely | `test_contract_keystore` |
| F7 | Create, list, rotate, export and delete keys | Manage my keys securely | `test_contract_keystore`, `test_cli` |
| F8 | Log in with a password | Authenticate myself | `test_contract_auth`, `test_integration` |
| F9 | Log in with a certificate | Authenticate myself | `test_contract_auth`, `test_integration` |
| F10 | Send messages and files through a server that cannot read them | Secure my internet services | `test_integration` |
| F11 | Protect an existing TCP service without changing it | Secure my internet services | `test_integration` |
| F12 | Offer a command line and a desktop window | All | `test_cli`, `test_gui` |

## Security requirements

| ID | Requirement |
|---|---|
| S1 | A network attacker cannot read traffic, change it, replay it or reorder it unnoticed |
| S2 | A fake server is refused before the user sends a password |
| S3 | The server never holds message text or users' private keys |
| S4 | A message shown as coming from Alice was signed with Alice's key |
| S5 | Passwords are stored only as salted scrypt hashes |
| S6 | Five wrong passwords in a row lock the account for 60 seconds |
| S7 | Stealing the server's private key does not decrypt traffic recorded earlier |
| S8 | Key files without the passphrase reveal names and types of keys, but no secret keys |

## Other requirements

| ID | Requirement |
|---|---|
| N1 | Cryptographic primitives come from PyCryptodome, `cryptography` and the Python standard library |
| N2 | A text message reaches a connected user on the same network in under one second |
| N3 | Errors are shown in one readable line, without a traceback |
| N4 | All automated tests finish in under two minutes |
