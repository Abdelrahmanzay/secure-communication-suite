# 3. Hashing

Jana Wael (23P0200)

## Background

A cryptographic hash function maps a message of any length to a short, fixed-size digest. FIPS 180-4 defines the SHA-2 family and states its purpose directly: "The digests are used to detect whether messages have been changed since the digests were generated" [1]. SHA-256 processes the message in 512-bit blocks of 32-bit words and produces a 256-bit digest; before hashing, the message is padded with a single 1 bit, zero bits, and a 64-bit block holding the message length [1]. Any change to the input, even one bit, should give an unrelated digest.

A hash alone has no key, so anyone can compute it. HMAC, defined in RFC 2104, adds a secret key: HMAC(K, m) = H((K ⊕ opad) ‖ H((K ⊕ ipad) ‖ m)), where ipad and opad are the bytes 0x36 and 0x5C repeated to the block size [2]. RFC 2104 notes that "the cryptographic strength of HMAC depends on the properties of the underlying hash function" [2]. HKDF, defined in RFC 5869, builds a key derivation function from HMAC in two steps: Extract, which concentrates the entropy of the input into a pseudorandom key PRK = HMAC(salt, IKM), and Expand, which produces output blocks T(i) = HMAC(PRK, T(i−1) ‖ info ‖ i), up to 255 blocks [3].

MD5 was the common choice before SHA-2. In 2005 Wang and Yu published an efficient attack that finds MD5 collisions, two different messages with the same digest, in about 15 minutes to an hour on an IBM P690, and printed two real collision pairs [5]. The attacks then improved quickly: RFC 6151 reports that MD5 collisions can be found "in about one minute on a standard notebook PC" and cites a claim of "10 seconds or less on a 2.6Ghz Pentium4" [4]. The RFC concludes that "MD5 is no longer acceptable where collision resistance is required such as digital signatures" [4]. In 2008 Stevens, Sotirov and others used a chosen-prefix MD5 collision to create "a rogue Certification Authority (CA) certificate trusted by all common web browsers" [6]: a certificate authority had signed an MD5 hash, and the same hash also matched a certificate the attackers controlled. SHA-256 has no known practical collision, and our design document chose it for that reason.

| Property | MD5 | SHA-256 |
|---|---|---|
| Digest size | 128 bits | 256 bits [1] |
| Block size | 512 bits | 512 bits [1] |
| Collision resistance | Broken: collisions in seconds on a PC [4] | No practical collision known |
| Status | Not acceptable for signatures; HMAC-MD5 not for new protocols [4] | Approved standard [1] |
| Speed on our test computer | 809–954 MB/s | 1485–1894 MB/s (six runs, see Results) |

## Objective

The hashing module must give the rest of the suite four services, with fixed function names that other modules call:

1. `sha256` and `sha256_file`: a digest of data in memory, and of a file of any size without loading it whole into memory.
2. `verify_file`: compare a file with a published hash.
3. `hmac_sha256` and `verify_hmac`: create and check a keyed tag.
4. `hkdf`: turn a shared secret into several independent keys.

Every comparison of a hash or tag must take constant time, so that response time does not reveal how much of a guessed value was correct.

## Method

**Implementation.** `scs/crypto/hashing.py` uses Python's `hashlib` and `hmac` modules, which call OpenSSL. We did not write SHA-256 itself: a standard, tested implementation is less likely to contain mistakes. `sha256_file` reads the file in 64 KiB chunks and feeds each to the same hash object; because SHA-256 processes data in order, this gives the same digest as hashing the whole file. `verify_file` lowercases and trims the published hash, then compares with `hmac.compare_digest`, which takes the same time wherever the first difference is. `verify_hmac` recomputes the tag and compares it the same way.

HKDF is written from RFC 5869 on top of our own `hmac_sha256`. An empty salt is replaced by 32 zero bytes, as the RFC requires [3]. The output length is checked to be between 1 and 255 × 32 = 8160 bytes, because the block counter `i` is a single byte. The `info` label separates keys: the secure channel asks for `hkdf(shared, transcript, b"scs session keys v1", 128)` and splits the result into four 32-byte keys, two for each direction.

**How does the hashing module ensure data integrity?** It does so at three levels, because a plain hash protects against accidents but not against an attacker.

1. *Plain hash, against accidental change.* `sha256_file` and `verify_file` detect a damaged download or a corrupted disk. This works only if the expected hash comes from a trusted place. An attacker who can change the file can also replace the published hash with the hash of the new file. Since SHA-256 has no key, anyone can compute it, and the check still passes.
2. *HMAC, against an attacker without the key.* An HMAC tag can only be computed with the secret key. An attacker who changes the data cannot produce the matching tag, so replacing both the data and the tag no longer works. Our secure channel uses `hmac_sha256` over the SHA-256 of the whole handshake, with keys from HKDF, so each side proves it saw exactly the same handshake. HMAC only helps between parties who already share the key, and either of them could have made the tag.
3. *Signatures, for anyone and with proof of origin.* In the message envelope, the header contains the SHA-256 of the body, and the sender signs the header with RSA-PSS. A changed body no longer matches the signed digest, and a new digest would need a new signature from the sender's private key. This is where collision resistance matters: a signature covers only the digest, so with MD5 an attacker could prepare two bodies with the same digest and move the signature from one to the other, as in the rogue CA attack [6]. SHA-256 prevents this.

**Why SHA-256 and not MD5.** MD5 collisions take seconds [4], and they have already been used to forge a trusted certificate [6]. RFC 6151 says new protocols should not use HMAC-MD5 either [4]. SHA-256 is a current standard [1], its 256-bit output gives 128-bit collision resistance, and on our computer it is also faster than MD5 (see Results).

## Results

**Tests.** `tests/test_contract_hashing.py` (4 tests, team contract) and `tests/test_hashing.py` (29 tests) all pass, with none skipped. They check the FIPS 180-4 value for "abc" and the empty input, files of 64 KiB − 1, 64 KiB, 64 KiB + 1 and about 200 KiB against `hashlib`, a one-byte change in a two-chunk file, the RFC 4231 HMAC values, RFC 5869 test cases 1, 2 (82-byte output) and 3 (empty salt and info), and our HKDF against the `cryptography` library for lengths from 1 to 8160 bytes. They also check that wrong keys, truncated tags and lengths outside 1–8160 are rejected.

**Measurements.** `python scripts/bench_hashing.py`, run six times on our idle test computer:

- CPU: 11th Gen Intel Core i7-1195G7 @ 2.90 GHz
- Python 3.14.0 on Windows 11, OpenSSL 3.0.18

| Input | SHA-256 | MD5 |
|---|---|---|
| 1 MB | 1891 MB/s | 951 MB/s |
| 50 MB | 1731 MB/s | 902 MB/s |

Each figure is the best of five timings within one run. The table shows the run with the highest total speed; the six runs differed by at most 17%. The spread most likely comes from the laptop CPU changing its clock speed with temperature and load, so repeated runs vary. SHA-256 was about twice as fast as MD5, even though it does more work per block. The likely cause is the Intel SHA Extensions, CPU instructions that "are designed to accelerate SHA-1 and SHA-256 processing" [7]; MD5 has no such instructions. The CPU reports the `sha` feature flag (read with the `py-cpuinfo` package, which runs the CPUID instruction). To test whether this flag explains the speed, we told OpenSSL not to use them (`OPENSSL_ia32cap=":~0x20000000"`, which clears the SHA bit, CPUID leaf 7, EBX bit 29 [7]) and alternated three normal and three restricted runs. For each setting the table shows the run with the highest total speed; runs with the same setting differed by at most 11%:

| Input | SHA-256 normal | SHA-256 without SHA instructions | MD5 normal | MD5 without SHA instructions |
|---|---|---|---|---|
| 1 MB | 1891 MB/s | 558 MB/s | 951 MB/s | 992 MB/s |
| 50 MB | 1731 MB/s | 490 MB/s | 902 MB/s | 896 MB/s |

Disabling the SHA instructions cut SHA-256 speed by a factor of about 3.5 and left MD5 unchanged. Without hardware support, SHA-256 is slower than MD5.

**Avalanche effect.** For 1000 trials the script took a random 64-byte input, flipped one random bit, and counted how many of the 256 output bits of SHA-256 changed. Three runs gave means of 49.99%, 50.02% and 49.93%, and single trials ranged from 38.67% to 61.72%. The ideal is 50%. For 256 independent bits the standard deviation is 8 bits, or 3.1%, so most single trials fall between about 40% and 60%, and a few of 1000 fall slightly outside.

## Conclusion

The module computes SHA-256, HMAC-SHA256 and HKDF-SHA256 correctly: it matches the published test vectors of FIPS 180-4, RFC 4231 and RFC 5869 and an independent library. All comparisons use constant-time functions. The avalanche measurement shows that a one-bit change alters half the output bits on average, as expected of a good hash. On a recent Intel CPU, SHA-256 is faster than MD5, so choosing the secure function costs nothing in speed.

A hash proves integrity only when the expected value is trusted. That is why the suite uses HMAC on the channel and signatures over SHA-256 digests in messages. Limits: the constant-time guarantee covers our comparisons, not OpenSSL's internals; `sha256_file` reads a file that could change while it is being read; and a hash can say that a file changed, not who changed it. Speed results come from one laptop whose speed varied between sessions.

## References

[1] National Institute of Standards and Technology, "Secure Hash Standard (SHS)," FIPS PUB 180-4, Aug. 2015. doi: 10.6028/NIST.FIPS.180-4.

[2] H. Krawczyk, M. Bellare, and R. Canetti, "HMAC: Keyed-Hashing for Message Authentication," RFC 2104, Feb. 1997. [Online]. Available: https://www.rfc-editor.org/rfc/rfc2104

[3] H. Krawczyk and P. Eronen, "HMAC-based Extract-and-Expand Key Derivation Function (HKDF)," RFC 5869, May 2010. [Online]. Available: https://www.rfc-editor.org/rfc/rfc5869

[4] S. Turner and L. Chen, "Updated Security Considerations for the MD5 Message-Digest and the HMAC-MD5 Algorithms," RFC 6151, Mar. 2011. [Online]. Available: https://www.rfc-editor.org/rfc/rfc6151

[5] X. Wang and H. Yu, "How to Break MD5 and Other Hash Functions," in *Advances in Cryptology – EUROCRYPT 2005*, Lecture Notes in Computer Science, vol. 3494. Berlin, Germany: Springer, 2005, pp. 19–35. doi: 10.1007/11426639_2.

[6] M. Stevens, A. Sotirov, J. Appelbaum, A. Lenstra, D. Molnar, D. A. Osvik, and B. de Weger, "Creating a rogue CA certificate," project page, 2008. [Online]. Available: https://marc-stevens.nl/research/hashclash/rogue-ca/

[7] S. Gulley, V. Gopal, K. Yap, W. Feghali, J. Guilford, and G. Wolrich, "New Instructions Supporting the Secure Hash Algorithm on Intel Architecture Processors," Intel Corporation, Jul. 2013. [Online]. Available: https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sha-extensions.html
