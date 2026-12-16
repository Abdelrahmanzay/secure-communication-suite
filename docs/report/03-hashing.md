# 3. Hashing

Jana Wael (23P0200)

## Background

A cryptographic hash function maps a message of any length to a short, fixed-size digest. FIPS 180-4 defines SHA-256 and states the purpose of such digests: "The digests are used to detect whether messages have been changed since the digests were generated" [1]. SHA-256 processes the message in 512-bit blocks and produces a 256-bit digest [1]; a change of even one input bit should give an unrelated digest.

A hash has no key, so anyone can compute it. HMAC (RFC 2104) adds a secret key: HMAC(K, m) = H((K ⊕ opad) ‖ H((K ⊕ ipad) ‖ m)) [2]. HKDF (RFC 5869) builds key derivation from HMAC in two steps: Extract turns the input secret into a pseudorandom key PRK = HMAC(salt, IKM), and Expand produces blocks T(i) = HMAC(PRK, T(i−1) ‖ info ‖ i), up to 255 of them [3].

MD5 was the common choice before SHA-2. In 2005 Wang and Yu published an efficient attack that finds MD5 collisions, two different messages with the same digest, in about 15 minutes to an hour on an IBM P690, and printed two real collision pairs [5]. RFC 6151 later reported collisions "in about one minute on a standard notebook PC" and a claim of "10 seconds or less on a 2.6Ghz Pentium4", and concluded that "MD5 is no longer acceptable where collision resistance is required such as digital signatures" [4]. In 2008 Stevens, Sotirov and others used a chosen-prefix MD5 collision to create "a rogue Certification Authority (CA) certificate trusted by all common web browsers" [6].

| Property | MD5 | SHA-256 |
|---|---|---|
| Digest size | 128 bits | 256 bits [1] |
| Collision resistance | Broken: collisions in seconds on a PC [4] | No practical collision known; 128-bit security |
| Status | Not acceptable for signatures; HMAC-MD5 not for new protocols [4] | Approved standard [1] |

## Objective

The module must give the rest of the suite, under fixed function names: the SHA-256 of data and of files of any size (`sha256`, `sha256_file`), a check of a file against a published hash (`verify_file`), keyed tags (`hmac_sha256`, `verify_hmac`), and key derivation (`hkdf`). Every comparison of a hash or tag must take constant time, so response time does not reveal how much of a guess was right.

## Method

**Implementation.** `scs/crypto/hashing.py` uses Python's `hashlib` and `hmac`, which call OpenSSL, because a standard, tested implementation is less likely to contain mistakes than our own SHA-256. `sha256_file` feeds the file to one hash object in 64 KiB chunks, which gives the same digest as hashing it whole. `verify_file` and `verify_hmac` compare with `hmac.compare_digest`, which takes the same time wherever the first difference is. HKDF is written from RFC 5869 on top of our `hmac_sha256`: an empty salt becomes 32 zero bytes [3], and the length must be 1 to 8160 bytes (255 × 32), because the block counter is one byte. The secure channel calls `hkdf(shared, transcript, b"scs session keys v1", 128)` and splits the result into four 32-byte keys.

**How does the hashing module ensure data integrity?** At three levels, because a plain hash protects against accidents but not against an attacker.

1. *Plain hash, against accidental change.* `verify_file` detects a damaged download or disk, but only if the expected hash comes from a trusted place. An attacker who can change the file can also replace the published hash, since anyone can compute SHA-256.
2. *HMAC, against an attacker without the key.* Only a holder of the secret key can compute a valid tag, so changing the data and the tag together no longer works. Our secure channel sends an HMAC over the SHA-256 of the whole handshake, with keys from HKDF, so each side proves it saw the same handshake. Both sides hold the key, so either could have made the tag.
3. *Signatures, for anyone and with proof of origin.* The message header contains the SHA-256 of the body, and the sender signs the header with RSA-PSS. A changed body no longer matches the signed digest, and only the sender's private key can sign a new one. Here collision resistance matters: the signature covers only the digest, so with MD5 an attacker could prepare two bodies with the same digest and move the signature from one to the other, as in the rogue CA attack [6]. SHA-256 prevents this.

## Results

**Tests.** The 4 contract tests and our 29 tests pass, none skipped. They check the FIPS 180-4 value for "abc", the empty input, files just below, at and above one chunk, a one-byte change, RFC 4231 HMAC values, RFC 5869 test cases 1 to 3 (including an empty salt), HKDF against the `cryptography` library for lengths 1 to 8160, and rejection of wrong keys, short tags and bad lengths.

**Speed.** `python scripts/bench_hashing.py` on an idle 11th Gen Intel Core i7-1195G7 @ 2.90 GHz, Python 3.14.0, Windows 11, OpenSSL 3.0.18. Each figure is the best of five timings within one run; the table shows the run with the highest total speed.

| Input | SHA-256 | SHA-256 without SHA instructions | MD5 | MD5 without SHA instructions |
|---|---|---|---|---|
| 1 MB | 1891 MB/s | 558 MB/s | 951 MB/s | 992 MB/s |
| 50 MB | 1731 MB/s | 490 MB/s | 902 MB/s | 896 MB/s |

The six normal runs differed by at most 17% and the three restricted runs by at most 4%. The spread most likely comes from the laptop CPU changing its clock speed with temperature and load. SHA-256 was about twice as fast as MD5, although it does more work per block. The likely cause is the Intel SHA Extensions, which "are designed to accelerate SHA-1 and SHA-256 processing" [7]; MD5 has none. The CPU reports the `sha` flag (read with `py-cpuinfo`). To test the cause, we told OpenSSL not to use these instructions (`OPENSSL_ia32cap=":~0x20000000"` clears CPUID leaf 7, EBX bit 29 [7]): SHA-256 became about 3.5 times slower and MD5 did not change, so without hardware support SHA-256 is slower than MD5.

**Avalanche effect.** In 1000 trials the script flipped one random bit of a random 64-byte input and counted the changed SHA-256 output bits. Three runs gave means of 49.99%, 50.02% and 49.93% (ideal 50%), and single trials ranged from 38.67% to 61.72%. For 256 independent bits the standard deviation is 8 bits (3.1%), so most trials fall between about 40% and 60%.

## Conclusion

The module matches the published test vectors of FIPS 180-4, RFC 4231 and RFC 5869 and an independent library, and all comparisons take constant time. A one-bit change alters half the output bits on average, as expected of a good hash, and on this CPU SHA-256 is faster than MD5, so the secure choice costs no speed. A hash proves integrity only when the expected value is trusted, which is why the suite adds HMAC on the channel and signatures over SHA-256 digests in messages. Limits: the constant-time guarantee covers our comparisons, not OpenSSL's internals; a file can change while `sha256_file` reads it; a hash shows that data changed, not who changed it; and speeds come from one laptop.

## References

[1] National Institute of Standards and Technology, "Secure Hash Standard (SHS)," FIPS PUB 180-4, Aug. 2015. doi: 10.6028/NIST.FIPS.180-4.

[2] H. Krawczyk, M. Bellare, and R. Canetti, "HMAC: Keyed-Hashing for Message Authentication," RFC 2104, Feb. 1997. [Online]. Available: https://www.rfc-editor.org/rfc/rfc2104

[3] H. Krawczyk and P. Eronen, "HMAC-based Extract-and-Expand Key Derivation Function (HKDF)," RFC 5869, May 2010. [Online]. Available: https://www.rfc-editor.org/rfc/rfc5869

[4] S. Turner and L. Chen, "Updated Security Considerations for the MD5 Message-Digest and the HMAC-MD5 Algorithms," RFC 6151, Mar. 2011. [Online]. Available: https://www.rfc-editor.org/rfc/rfc6151

[5] X. Wang and H. Yu, "How to Break MD5 and Other Hash Functions," in *Advances in Cryptology – EUROCRYPT 2005*, Lecture Notes in Computer Science, vol. 3494. Berlin, Germany: Springer, 2005, pp. 19–35. doi: 10.1007/11426639_2.

[6] M. Stevens, A. Sotirov, J. Appelbaum, A. Lenstra, D. Molnar, D. A. Osvik, and B. de Weger, "Creating a rogue CA certificate," project page, 2008. [Online]. Available: https://marc-stevens.nl/research/hashclash/rogue-ca/

[7] S. Gulley, V. Gopal, K. Yap, W. Feghali, J. Guilford, and G. Wolrich, "New Instructions Supporting the Secure Hash Algorithm on Intel Architecture Processors," Intel Corporation, Jul. 2013. [Online]. Available: https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sha-extensions.html
