# 4. Key Management

Mostafa Amr (23P0206)

## 4.1 Background

Strong encryption is only as safe as the keys behind it. NIST SP 800-57 Part 1 [1] describes the life of a key as a series of states: pre-activation, active, suspended, deactivated, compromised and destroyed (Section 7). It also says that "all key information requires integrity protection" (Section 6.2.2.2), not only secrecy. The link between a key and its use must be protected as well, either by keeping keys apart or by "appropriate metadata associated with the keying material" (Section 6.2.2.4). Keys should have a limited cryptoperiod, which "limits the amount of exposure if a single key is compromised" (Section 5.3). A data-encryption key may still be needed after that period to decrypt old data (Section 5.3.6). A deactivated key "shall not be used to apply cryptographic protection" but may still be used to process data protected earlier (Section 7.4).

A key store that a person unlocks with a passphrase needs a password-based key derivation function (KDF), because a passphrase has far less entropy than a 256-bit key. NIST SP 800-132 [2] covers PBKDF2. It requires a random salt of at least 128 bits (Section 5.1) and an iteration count "as large as possible, as long as the time required ... is acceptable for the users" (Section 5.2). It describes two ways to use the derived master key. In Option 2a, the master key directly protects randomly generated data-protection keys with an approved authenticated encryption mode, which also detects a wrong password (Section 5.4).

PBKDF2 only costs CPU time, so an attacker with GPUs or custom chips can test many passwords in parallel cheaply. scrypt, defined in RFC 7914 [3], is "based on memory-hard functions, which offer added protection against attacks using custom hardware". Each guess needs about 128·r·N bytes of memory. The RFC says that "r=8 and p=1 appears to yield good results" but gives no fixed N; it asks users to tune N to the memory and time available. Argon2, defined in RFC 9106 [4], is a newer memory-hard function. Its Argon2id variant must be supported by every implementation, and the RFC recommends either 2 GiB of memory with one pass, or 64 MiB with three passes (Section 4).

The OWASP Password Storage Cheat Sheet [5] ranks these options. Argon2id comes first (minimum 19 MiB, t=2, p=1). scrypt is used "when the former is not available" (minimum N=2^17, r=8, p=1, or equivalent settings such as N=2^15, r=8, p=3). PBKDF2-HMAC-SHA256 needs 600,000 iterations and is preferred only where FIPS-140 validation is required.

| | PBKDF2 | scrypt | Argon2id |
|---|---|---|---|
| Standard | NIST SP 800-132 [2] | RFC 7914 [3] | RFC 9106 [4] |
| Cost for the attacker | CPU time only | CPU time and memory | CPU time and memory, separately tunable |
| OWASP minimum [5] | 600,000 iterations (SHA-256) | N=2^17, r=8, p=1 | 19 MiB, t=2, p=1 |
| In the Python standard library | Yes (`hashlib.pbkdf2_hmac`) | Yes (`hashlib.scrypt`) | No, needs an extra package |

## 4.2 Objective

The module must store each user's secret keys (AES keys for files, the RSA private key for identity) so that:

1. A copy of the key file without the passphrase reveals key names and types, but no secret (requirement S8).
2. Any change to the file, including moving an entry to another name or version, is detected.
3. AES keys can be rotated while old files stay readable.
4. An AES key can be sent to another user so that only that user can open it (requirement F3).
5. A crash during saving never destroys the store.

This answers the specification's question: how does the key management module secure key distribution and storage?

## 4.3 Method

**Algorithm choice.** We use scrypt, not Argon2id, because it ships with Python's standard library (requirement N1 lists PyCryptodome, `cryptography` and the standard library), and it is the OWASP choice when Argon2id is not available [5]. We use it instead of PBKDF2 because it is memory-hard [3]. Secrets are encrypted with AES-256-GCM from the block cipher module, which gives the confidentiality and integrity that SP 800-57 asks for [1].

**Storage.** One JSON file holds all keys of one user. When the store is created, a 16-byte (128-bit) salt is drawn from the OS random generator, as SP 800-132 Section 5.1 requires [2]. scrypt (N=2^17, r=8, p=1) turns the passphrase and salt into a 256-bit key encryption key (KEK). The KEK never touches the disk. This is Option 2a of SP 800-132: the password-derived key protects randomly generated keys with authenticated encryption [2]. The file holds the salt, the scrypt parameters and a format version in plain text, so the store can still be opened if the defaults change later. It also holds a fixed text encrypted under the KEK. A wrong passphrase gives a different KEK, the GCM tag check of this value fails, and `open` reports a wrong passphrase even when the store has no keys.

**Binding keys to their metadata.** Each secret is encrypted with AAD (additional authenticated data) made of the label `secret`, the key name, its kind (`aes` or `rsa`), the version number and the public part. Each field is written as a 4-byte length followed by its bytes, so two different combinations can never produce the same AAD. Without the length, the names "ab" + "c" and "a" + "bc" would both give "abc". The AAD is not stored; it is rebuilt from the file on every read. If an attacker swaps two entries, changes an RSA key to `aes`, renumbers versions or replaces the public key, the rebuilt AAD differs and GCM rejects the entry. This keeps the association between a key and its metadata intact, as SP 800-57 Section 6.2.2.4 requires [1].

**Damaged files.** `open` checks the file's structure once. A missing field, bad base64, wrong type or unsupported format raises `KeyStoreError` with a clear message. The scrypt parameters read from the file are limited to N ≤ 2^20, so a modified file cannot make the program allocate gigabytes of memory.

**Atomic saving.** Every change writes the complete file to a temporary file in the same folder, calls `fsync`, and replaces the old file with `os.replace`. The replacement is atomic, so after a power cut the file is either the old store or the new one.

**The life of a key.**

1. *Creation*: `generate_aes` takes 32 bytes from the OS random generator through the block cipher module. RSA key pairs come from the public key module and are added with `add`. An AES key of the wrong length is refused.
2. *Active use*: `get` decrypts the newest version on request; `info` shows name, kind, version and creation time without decrypting anything.
3. *Rotation*: `rotate` adds a new random version, which becomes the active key. Older versions are kept and can be read with `get(name, version)`. This matches the deactivated state of SP 800-57: no longer used for new encryption, but still able to decrypt old data [1]. RSA keys cannot be rotated here, because a new RSA key needs a new certificate from the authentication module.
4. *Distribution*: `export_key` seals the newest version of an AES key for a recipient with `public_key.seal`. A fresh AES key encrypts the data, and RSA-OAEP with the recipient's 3072-bit key encrypts that AES key. SP 800-57 rates RSA-3072 at 128-bit security [1, Table 2]. The recipient's `import_key` opens it with their private key and stores it under their own KEK. A wrong private key or a changed message raises `KeyStoreError`. RSA private keys cannot be exported. The sender must have the right public key, which the suite checks with certificates and fingerprints. In the window's Keys tab, or with the `share-key` and `receive-key` commands, the sealed key travels as a signed message, so the recipient also knows who sent it.
5. *Passphrase change*: `change_passphrase` decrypts every version of every key, picks a new salt, derives a new KEK and encrypts everything again. SP 800-132 requires this re-protection whenever the password changes [2, Section 5.4]. Everything is decrypted before anything is written, so a damaged entry stops the change, and the result is saved in one atomic write.
6. *Destruction*: `delete` removes the key and all its versions from the file.

**Parameters.** We use N=2^17, r=8 and p=1, the OWASP minimum for scrypt [5]. Each guess needs 128 MiB. Section 4.4 shows it takes about 0.8 s on our test computer. The store is opened once per login or server start, so this delay is acceptable for users, which is the rule of SP 800-132 Section 5.2 [2].

## 4.4 Results

All results come from one computer: 12th Gen Intel Core i7-12650H, Windows 11, Python 3.12.10 (CPython), OpenSSL 3.0.16. Both tables come from one run of `python scripts/bench_keystore.py`. Each value is the median of five runs.

**Table 4.1: Time of one scrypt key derivation (r=8, p=1)**

| N | Memory | Time |
|---|---|---|
| 2^14 | 16 MiB | 106.8 ms |
| 2^15 | 32 MiB | 201.9 ms |
| 2^16 | 64 MiB | 409.6 ms |
| 2^17 (our choice) | 128 MiB | 790.9 ms |

Each doubling of N roughly doubles the time and the memory, as expected from 128·r·N.

**Table 4.2: Time to open a store (N=2^17)**

| Keys | File size | Open | Open and read every key |
|---|---|---|---|
| 1 | 0.5 KiB | 793.5 ms | 770.6 ms |
| 10 | 3.1 KiB | 767.7 ms | 795.9 ms |
| 100 | 29.4 KiB | 791.2 ms | 864.3 ms |

Opening takes the same time with 1 or 100 keys, because scrypt runs once per open and AES-GCM decryption of a 32-byte key is tiny next to it. Opening costs about the same as one scrypt derivation in Table 4.1. The differences between rows are smaller than the noise between runs.

**Tests.** `tests/test_contract_keystore.py` (8 tests) checks the interface that the other modules use. `tests/test_keystore.py` (25 tests) adds attacks on the file and other edge cases:

- two entries swapped inside the JSON file are rejected;
- a changed `kind`, a renumbered version, a replaced public key and a changed check value are rejected;
- a file that asks for N=2^30, a non-power-of-two N, an unknown format or bad base64 is rejected without running scrypt;
- all three versions of a rotated key and an RSA key survive a passphrase change, and the salt changes;
- importing a key with the wrong private key fails and adds nothing;
- neither the secrets (raw, base64 or hex) nor the passphrase appear in the file, while names and kinds do (S8);
- when the final `os.replace` fails, the old file still opens and no temporary file is left behind;
- the AAD encoding gives different bytes for ("ab", "c") and ("a", "bc").

To keep the test suite fast, the tests lower N to 2^14; `test_real_scrypt_cost` in `tests/test_integration.py` checks that the program itself uses at least N=2^17. All 33 key store tests pass and none are skipped (`33 passed in 7.07s`).

## 4.5 Conclusion

The tests show that the key store keeps secrets out of the file, detects every tampering attempt we tried (swapped, renamed, renumbered or retyped entries), survives a crash during saving, and keeps old key versions usable after rotation and a passphrase change. Key distribution relies on RSA-OAEP sealing, so only the holder of the recipient's private key can read a shared key.

The limits are:

- **A weak passphrase stays weak.** A stolen store file can be attacked offline. scrypt makes each guess cost 128 MiB and about 0.8 s on our test computer, but it cannot save a passphrase that is easy to guess. The parameters are saved in each file, so they can be raised later without breaking old stores.
- **Older stores keep their old cost.** `open` uses the parameters saved in the file, so a store created with N=2^15 still opens with N=2^15. It moves to N=2^17 only when its passphrase is changed, because `change_passphrase` writes the current parameters.
- **Slower unlocking.** Each open now takes about 0.8 s instead of 0.2 s, and needs 128 MiB of memory for that moment.
- **Deletion is not erasure.** `delete` and `change_passphrase` remove data from the current file only. Copies may remain in backups or in old disk blocks, especially on SSDs, and an old copy of the file still opens with the old passphrase. Python also cannot reliably wipe keys from memory.
- **Metadata is visible.** Key names, kinds, version numbers and creation times are stored in plain text (allowed by S8). Creation times are not covered by the AAD, so they could be changed without detection.
- **One writer at a time.** Two programs that change the same store at once can lose one of the changes.
- **No Argon2id.** Argon2id is the first choice of OWASP and RFC 9106 [4], [5], but it needs a package outside the allowed libraries.

## References

[1] E. Barker, "Recommendation for Key Management: Part 1 – General," NIST Special Publication 800-57 Part 1, Rev. 5, May 2020. [Online]. Available: https://doi.org/10.6028/NIST.SP.800-57pt1r5

[2] M. S. Turan, E. Barker, W. Burr, and L. Chen, "Recommendation for Password-Based Key Derivation, Part 1: Storage Applications," NIST Special Publication 800-132, Dec. 2010. [Online]. Available: https://doi.org/10.6028/NIST.SP.800-132

[3] C. Percival and S. Josefsson, "The scrypt Password-Based Key Derivation Function," RFC 7914, Aug. 2016. [Online]. Available: https://doi.org/10.17487/RFC7914

[4] A. Biryukov, D. Dinu, D. Khovratovich, and S. Josefsson, "Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications," RFC 9106, Sep. 2021. [Online]. Available: https://doi.org/10.17487/RFC9106

[5] OWASP Foundation, "Password Storage Cheat Sheet," OWASP Cheat Sheet Series. [Online]. Available: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html (accessed Dec. 15, 2026).
