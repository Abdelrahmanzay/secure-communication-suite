# 1. Block cipher: AES-256-GCM

Ahmed ElSayed (23P0019)

## Background

A block cipher encrypts a fixed-size block of data under a secret key. To encrypt messages of any length, it is used inside a mode of operation. The choice of cipher decides how hard the key is to guess; the choice of mode decides what the attacker can still do with the ciphertext. We compared three options.

**DES.** The Data Encryption Standard encrypts 64-bit blocks. Its key is 64 bits long, but only 56 of them are random; the other 8 are parity bits [1]. That gives 2^56, about 7.2 x 10^16, possible keys, against 2^128 for the smallest AES key, which is small enough to try every key with dedicated hardware. NIST withdrew the standard on 19 May 2005 [1]. Stallings covers its structure and weaknesses in Chapter 4 [5]. We include DES in the measurement only as a reference point.

**AES-CBC.** AES, standardised in FIPS 197, encrypts 128-bit blocks with a 128, 192 or 256-bit key, using 10, 12 or 14 rounds [2]. Cipher Block Chaining (CBC) XORs each plaintext block with the previous ciphertext block before encrypting it. SP 800-38A defines CBC as a confidentiality mode: it hides the data but does not detect changes [3]. It also needs an unpredictable IV, a plaintext that is a whole number of blocks (so padding has to be added), and its encryption cannot run in parallel because each block depends on the one before [3]. To detect tampering, CBC must be combined with a separate MAC under a second key, and the two must be put together in the right order.

**AES-GCM.** Galois/Counter Mode encrypts with a counter and computes an authentication tag over the ciphertext and over optional associated data (AAD), which is authenticated but not encrypted [4]. One call therefore gives confidentiality and integrity. SP 800-38D recommends a 96-bit IV [4]. Its most important rule is that an IV must never repeat under the same key: if it does, an attacker can probably recover the hash subkey and forge valid ciphertexts [4]. When IVs are random, the key may be used for at most 2^32 encryptions [4]. Stallings describes block cipher modes in Chapter 7 [5].

| | DES-CBC | AES-CBC | AES-GCM |
|---|---|---|---|
| Block size | 64 bits | 128 bits | 128 bits |
| Key size | 56 effective bits | 128 to 256 bits | 128 to 256 bits |
| Detects changes | No | No, needs a separate MAC | Yes, 16-byte tag |
| Padding | Needed | Needed | Not needed |
| Parallel encryption | No | No | Yes (counter mode) |
| Main risk | Brute force of the key | Padding and MAC mistakes | Reusing a nonce |

## Objective

The module must:

1. Encrypt and decrypt messages with AES-256 (requirement F1), and reject any change to a message, its nonce, its tag or its context.
2. Encrypt files of any size without loading them into memory (F2), and detect chunks that were reordered, removed, cut off or copied from another file.
3. Never leave a partly decrypted file behind when decryption fails.
4. Offer a worker thread that encrypts messages from a queue, as in the specification's skeleton.
5. Keep the interface in `scs/crypto/block_cipher.py` fixed, because the public key module, the key store and the secure channel call it.

## Method

**How does the block cipher module work?**

*Keys.* `generate_key()` returns 32 bytes from PyCryptodome's `get_random_bytes`, which reads the operating system's random generator. `encrypt()` refuses any other key length with `ValueError`. PyCryptodome would accept 16 or 24-byte keys, so without this check a short key could silently give AES-128.

*Messages.* `encrypt(key, plaintext, aad)` draws a new random 12-byte nonce, creates a new AES-GCM cipher with that nonce, feeds the AAD, and encrypts. It returns one byte string:

```
nonce (12 bytes) | tag (16 bytes) | ciphertext (same length as the plaintext)
```

We pass the nonce ourselves because PyCryptodome's default GCM nonce is 16 bytes, while 12 bytes (96 bits) is the length that SP 800-38D recommends [4], [6]. The AAD is not stored in the blob. The caller must supply the same AAD again to decrypt. The secure channel uses this to bind each record to its direction and counter.

`decrypt(key, blob, aad)` splits the blob, rebuilds the cipher with the stored nonce, and calls `decrypt_and_verify`, which checks the tag before it returns any plaintext. PyCryptodome raises `ValueError` when the tag does not match [6]; we turn that into `DecryptionError`. A blob shorter than 28 bytes or a key of the wrong length also raises `DecryptionError`, so a caller only has to handle one exception.

*Files.* `encrypt_file()` writes a random 16-byte file ID, then reads the source 64 KB at a time and encrypts each chunk with `encrypt()`. The AAD of each chunk is

```
file ID (16 bytes) | chunk index (8 bytes, big endian) | is-last flag (1 byte)
```

This AAD is what makes the file format safe:

- Swapping two chunks changes their index, so both tags fail.
- Copying a chunk from another file, even one encrypted with the same key, changes the file ID.
- Cutting the file at a chunk boundary turns a chunk with flag 0 into the last chunk, which the decryptor checks with flag 1.
- Cutting inside a chunk breaks that chunk's tag.

The encryptor reads one chunk ahead to know which chunk is the last. An empty file becomes one empty chunk marked as last, so it still has a tag and cannot be confused with a missing file.

`decrypt_file()` writes the plaintext to a temporary file in the destination folder. Only after every chunk has passed its tag check does it rename the temporary file to the real name with `os.replace`. If any check fails, the temporary file is deleted and `DecryptionError` is raised, so a damaged or forged file never produces output. Memory use stays at about two chunks for any file size.

*Worker.* `EncryptionWorker` is a thread that takes messages from one queue, encrypts them with `encrypt()`, and puts the blobs on a second queue. `None` stops it. The specification's skeleton creates one GCM cipher object and reuses it for every message. PyCryptodome does not allow this: a cipher object is stateful, and once a message has been encrypted it cannot encrypt another [6]. Even if it could, every message would share one nonce, which is exactly the misuse that SP 800-38D warns against [4]. Our worker therefore makes a new cipher with a new nonce per message. Several workers can share one key, because each call to `encrypt()` uses its own cipher object.

*Why these choices.* We chose AES because DES's key is too short [1]. We chose GCM over CBC because it detects changes in the same step as encryption and needs no padding [3], [4]. We chose 256-bit keys for a larger security margin; the measurement below shows the cost compared with AES-128. Random 96-bit nonces are simple and safe as long as one key does fewer than 2^32 encryptions [4]. For files, every chunk counts as one encryption, so one key can protect about 2^32 x 64 KB = 256 TB of file data, far more than this project needs. The key store's key rotation gives a new key well before that.

## Results

**Tests.** `tests/test_contract_block_cipher.py` (9 tests) and our own `tests/test_block_cipher.py` (10 tests) all pass, with none skipped. Our tests check:

- AES-256-GCM against Test Case 16 of the GCM specification by McGrew and Viega, the test vectors used for SP 800-38D [7]: `encrypt()` with the nonce fixed to the vector's IV gives exactly the expected tag and ciphertext, and `decrypt()` gives back the plaintext.
- 1000 encryptions of the same message under one key produce 1000 different nonces.
- Two swapped file chunks, a chunk taken from another file with the same key, and a wrong key are all rejected, and no output or temporary file is left.
- An empty file encrypts to 44 bytes (file ID, nonce and tag) and decrypts back to an empty file.
- Two workers sharing one key and one queue encrypt 200 messages; all decrypt correctly and all 200 nonces are different.

**Speed.** `scripts/bench_block_cipher.py` encrypts random data with PyCryptodome 4.8.0, five times per case, and prints the median. 1 MB is 1,048,576 bytes. Computer: 12th Gen Intel Core i9-12900H, Windows 11, Python 3.12.4.

| Algorithm | 1 MB (MB/s) | 50 MB (MB/s) |
|---|---|---|
| AES-256-GCM | 1278.4 | 1300.4 |
| AES-128-GCM | 1357.4 | 1432.5 |
| DES-CBC | 23.2 | 23.2 |

AES-256-GCM was about 9% slower than AES-128-GCM on 50 MB, which fits the larger number of rounds (14 against 10) [2]. DES-CBC was about 56 times slower than AES-256-GCM, even though GCM also computes an authentication tag. At 1300 MB/s, encryption is not the bottleneck for chat messages or for files read from disk.

## Conclusion

The module encrypts messages and files with AES-256-GCM and rejects every change we tried: to the nonce, tag, ciphertext or AAD, and to the order, origin or length of file chunks. It matches the official GCM test vector, so it is compatible with other correct implementations. On this computer AES-256-GCM is both much safer and much faster than DES, and costs only about 9% against AES-128.

Limits:

- Security depends on nonces never repeating. With random nonces each key must stay below 2^32 encryptions, which callers must respect by rotating keys.
- Associated data is authenticated but not encrypted, and the length of a message or file is visible from the ciphertext.
- An attacker who can write to the disk can replace an encrypted file with an older, complete file encrypted under the same key, and it will decrypt without error. Detecting that needs a version number or hash kept somewhere else.
- The 16-byte tag only proves that someone holding the key wrote the data. It does not say who; signatures in the public key module do that.
- The speed numbers come from one computer and one library and will differ on other hardware.

## References

[1] National Institute of Standards and Technology, "Data Encryption Standard (DES)," FIPS PUB 46-3, Oct. 1999 (withdrawn May 19, 2005). [Online]. Available: https://csrc.nist.gov/pubs/fips/46-3/final

[2] National Institute of Standards and Technology, "Advanced Encryption Standard (AES)," FIPS PUB 197, Nov. 2001, updated May 2023, doi: 10.6028/NIST.FIPS.197-upd1.

[3] M. Dworkin, "Recommendation for Block Cipher Modes of Operation: Methods and Techniques," NIST SP 800-38A, Dec. 2001, doi: 10.6028/NIST.SP.800-38A.

[4] M. Dworkin, "Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC," NIST SP 800-38D, Nov. 2007, doi: 10.6028/NIST.SP.800-38D.

[5] W. Stallings, *Cryptography and Network Security: Principles and Practice*, 8th ed. Hoboken, NJ, USA: Pearson, 2020, ch. 4, 6 and 7. [Online]. Available: https://www.pearson.com/en-us/subject-catalog/p/pgmtitle/P200000003477/9780135764213

[6] PyCryptodome, "Modern modes of operation for symmetric block ciphers," PyCryptodome documentation. [Online]. Available: https://www.pycryptodome.org/src/cipher/modern

[7] D. A. McGrew and J. Viega, "The Galois/Counter Mode of Operation (GCM)," submission to NIST, 2004. [Online]. Available: https://csrc.nist.rip/groups/ST/toolkit/BCM/documents/proposedmodes/gcm/gcm-spec.pdf
