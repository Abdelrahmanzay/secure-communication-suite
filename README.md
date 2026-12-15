# Secure Communication Suite

A Python application for sending encrypted messages and files, and for putting an encrypted channel in front of any TCP service. Course project for CSE461 Cryptography and Security, Ain Shams University, Fall 2026.

| Module | What it uses | Code |
|---|---|---|
| Block cipher | AES-256-GCM | `scs/crypto/block_cipher.py` |
| Public key | RSA-3072 (OAEP, PSS), X25519 | `scs/crypto/public_key.py` |
| Hashing | SHA-256, HMAC, HKDF | `scs/crypto/hashing.py` |
| Key management | scrypt + AES-GCM key store, rotation, key export | `scs/keys/keystore.py` |
| Authentication | scrypt passwords with lockout, X.509 certificates | `scs/auth/` |
| Internet services security | Secure channel, chat server, TCP tunnel | `scs/net/` |

## Setup

Python 3.10 or newer.

```
git clone https://github.com/Abdelrahmanzay/secure-communication-suite
cd secure-communication-suite
python -m venv .venv
.venv\Scripts\activate          (Windows)
source .venv/bin/activate       (Linux, macOS)
pip install -r requirements.txt
python -m pytest
```

Tests for a module that is not finished yet are skipped.

## Chat

Start the server:

```
python -m scs server-init
python -m scs server-run
```

In two other terminals:

```
python -m scs register --user alice --home alice_data --ca server_data/ca.pem
python -m scs register --user bob --home bob_data --ca server_data/ca.pem

python -m scs send --user alice --home alice_data --ca server_data/ca.pem bob "hello"
python -m scs send --user alice --home alice_data --ca server_data/ca.pem bob --file notes.pdf
python -m scs inbox --user bob --home bob_data --ca server_data/ca.pem
```

To use two computers, run the server with `--host 0.0.0.0`, copy `ca.pem` to the other computer, and add `--server ADDRESS:9461` to the client commands.

`python -m scs gui` opens the desktop window.

## Files and keys

```
python -m scs keys create
python -m scs keys new files
python -m scs encrypt-file notes.pdf notes.enc --key files
python -m scs decrypt-file notes.enc notes2.pdf --key files
python -m scs keys rotate files
python -m scs hash notes.pdf
```

After a rotation, open older files with `--key-version 1`.

## Securing another service

This puts the secure channel in front of a plain web server on port 8000:

```
python -m http.server 8000
python -m scs tunnel-server --listen 127.0.0.1:9462 --target 127.0.0.1:8000
python -m scs tunnel-client --listen 127.0.0.1:8080 --remote 127.0.0.1:9462 --ca server_data/ca.pem
```

Open http://127.0.0.1:8080 in a browser.

## Demo

`python scripts/demo.py` registers two users, sends a message, and then tries three attacks.

## Documents

- [Project plan](docs/project-plan.md)
- [Requirements](docs/requirements.md)
- [Design](docs/design.md)
- [Report sections](docs/report/README.md)
- [How we work](CONTRIBUTING.md)

## Team

| Name | ID | Responsible for |
|---|---|---|
| Abdelrahman Zayed | 23P0094 | Internet services security, command line, integration |
| Ahmed ElSayed | 23P0019 | Block cipher |
| Hassan Hazem | 23P0415 | Public key |
| Jana Wael | 23P0200 | Hashing, desktop window |
| Mariam Shemies | 23P0178 | Authentication |
| Mostafa Amr | 23P0206 | Key management |
