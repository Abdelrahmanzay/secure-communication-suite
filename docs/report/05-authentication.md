# 5. Authentication: passwords and certificates

Mariam Shemies (23P0178)

## Background

Authentication answers the question "who is on the other side?". Our suite asks it in both directions: the server must know which user is logging in, and the user must know that the server is the real one.

**Passwords.** A server stores a hash instead of the password, because its database can be stolen. SHA-256 is too fast for this, since a thief can also test guesses fast [1]. A random salt per user forces a separate attack on each account [1]. PBKDF2 slows guessing down by repetition. scrypt also needs a lot of memory, which reduces the advantage of custom hardware [2]. OWASP prefers Argon2id and recommends scrypt when Argon2id is not available [1]. Python's `hashlib` includes scrypt but not Argon2id.

A strong hash does not stop guessing on the login page. NIST requires a limit on failed attempts in a row, at most 100 for one account [3]. OWASP warns that different error messages or response times reveal which usernames exist [4].

**Certificates.** A user can also prove that they hold a private key. An X.509 certificate tells the verifier whose key it is: a certificate authority (CA) signs the name and the public key together [5]. NIST classifies passwords as neither replay-resistant nor phishing-resistant. Signing a value that belongs to one connection can give both properties [3].

## Objective

The module must store passwords only as salted scrypt hashes (S5), check password logins (F8), lock an account for 60 seconds after five wrong passwords in a row (S6), and do the same work for unknown usernames. It must also issue and check the certificates used for certificate login (F9) and for recognising a fake server (S2).

## Method

**What authentication mechanisms are implemented in the authentication module?**

There are two: passwords (`scs/auth/passwords.py`) and X.509 certificates (`scs/auth/certificates.py`).

*Passwords.* Each account has a random 16-byte salt, a scrypt hash, a failure counter and a lock time, saved in a JSON file. We use scrypt with N = 2^17, r = 8 and p = 1, which is one of the settings OWASP recommends [1]. One guess fills N x 128 x r bytes, which is 128 MB. Python refuses to use that much by default, so the code raises its limit (`maxmem`) to 256 MB.

*Certificates.* The CA certificate is self-signed and valid for ten years. User and server certificates are signed by the CA with RSA and SHA-256 and are valid for one year. The Common Name holds the name, and the Organizational Unit holds the role, `user` or `server`. The BasicConstraints field says whether a key may sign other certificates [5]. It is true only for the CA.

**How does the authentication module verify user identities?**

*Password login.* If the account is locked, `verify` refuses without looking at the password, so it never confirms a correct guess. Otherwise it computes scrypt with the stored salt and compares the hashes in constant time. An unknown username gets a random salt and a hash that no password matches, so the slow step still happens, as OWASP advises [4]. A correct password resets the counter and the fifth wrong one locks the account. Both values are saved, so a restart does not remove them.

*Certificate login.* Client and server share the handshake hash, which is different for every connection. The client signs this hash and the username with its private key. The server checks the user's certificate with `verify_certificate`, then checks the signature with the public key it returns.

*Checking a certificate.* `verify_certificate` checks the CA's signature, the issuer name and the dates, as in RFC 5280, Section 6.1.3 [5], and then the name and role. It also checks that the issuer is a CA. Without that, a user could sign a certificate for another name with their own key. The role stops a user who registers under the server's name from acting as the server. Clients run the same checks on the server's certificate before they send a password.

| | Password login | Certificate login |
|---|---|---|
| Server receives | The password, inside the encrypted channel | A signature, never the key |
| Stolen server database | Hashes can be guessed offline | Only public certificates |
| Online guessing | Slowed down by the lock | Not practical against an RSA key |
| Recorded login sent again | Stopped only by the channel | Stopped by the signature itself |
| User needs | Their memory | The key store file and its password |

The password protects against someone who knows only the username. The certificate also protects against online guessing and a stolen server database. The two are not independent: the login password also opens the key store that holds the private key.

## Results

All 6 contract tests and all 14 tests in `tests/test_auth.py` pass, with none skipped. Ours show that equal passwords get different hashes, that the lock and the counter survive a restart, and that a correct login resets the counter. A certificate signed with a user's key is refused, and so is one with a changed byte in the name, public key or signature.

`scripts/bench_auth.py` measures one login and 50 runs of each other operation. Both `verify` rows use a wrong password, because that is the case an attacker can compare.

Computer: Intel Core i5-8210Y at 1.60 GHz, macOS 14.7.1, Python 3.12.2, `cryptography` 48.0.1.

| Operation | Average (ms) | Std. dev. (ms) |
|---|---:|---:|
| One correct login (single run) | 495.577 | |
| `verify`, existing username | 486.387 | 73.137 |
| `verify`, unknown username | 488.913 | 51.866 |
| Issue a certificate (RSA-3072) | 186.142 | 52.124 |
| Verify a certificate (RSA-3072) | 0.403 | 0.168 |

The two `verify` averages differ by 2.526 ms, which is far less than either standard deviation, so this measurement shows no clear timing difference between existing and unknown usernames. A password check takes about half a second, which is acceptable for a login but is paid again for every guess. Checking a certificate is about 460 times faster than issuing one. The 0.403 ms does not include the client's signature in a certificate login.

## Conclusion

Passwords are easy to use and are stored so that a stolen database does not reveal them directly. Certificate login sends no secret, and the same code lets a client recognise a fake server. The limits are:

- Every password check needs 128 MB of memory, also for an unknown username, and the server checks one password at a time. Many login attempts at once therefore make other users wait.
- The value of N is not saved with each account. If it is raised again, existing users can no longer log in with their password.
- We accept 8-character passwords. NIST asks for 15 when the password is the only factor, and for a check against a list of common passwords [3].
- The lock still allows 7200 guesses a day, and anyone can lock another user out by typing wrong passwords. Certificate login still works during a lock.
- Usernames are not fully hidden. Only an existing account can become locked, and registration says when a name is taken.
- Certificates cannot be revoked, and our CA certificate leaves out the key usage field that RFC 5280 requires [5].

## References

[1] OWASP Foundation, "Password Storage Cheat Sheet." [Online]. Available: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html

[2] C. Percival and S. Josefsson, "The scrypt Password-Based Key Derivation Function," RFC 7914, Aug. 2016. [Online]. Available: https://www.rfc-editor.org/rfc/rfc7914.html

[3] National Institute of Standards and Technology, "Digital Identity Guidelines: Authentication and Authenticator Management," NIST SP 800-63B-4, 2025, Secs. 3.1.1.2, 3.2.2, 3.2.5, 3.2.7. [Online]. Available: https://pages.nist.gov/800-63-4/sp800-63b.html

[4] OWASP Foundation, "Authentication Cheat Sheet." [Online]. Available: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html

[5] D. Cooper et al., "Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile," RFC 5280, May 2008, Secs. 4.2.1.3, 4.2.1.9, 6.1.3. [Online]. Available: https://www.rfc-editor.org/rfc/rfc5280.html
