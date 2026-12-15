# Project plan

Due Friday 18 December 2026. One member submits the report (Word and PDF) and the code (zip).

## Schedule

| Date | Phase in the specification | Work | Done when |
|---|---|---|---|
| Tue 15 Dec | 1. Design and planning | Plan, requirements, design, interfaces, repository | Documents and contract tests are on `main` |
| Wed 16 Dec | 2. Cryptographic modules | Block cipher, public key, hashing | Their contract tests pass on `main` |
| Wed 16 Dec | 3. Key management and authentication | Key store, passwords, certificates | Their contract tests pass on `main` |
| Thu 17 Dec, afternoon | 4. Integration and testing | Desktop window, integration tests, measurements, report sections | All tests pass, every report section is in `docs/report` |
| Thu 17 Dec, evening | 4. Integration and testing | Final report and slides, rehearsal | Every member has read the full report |
| Fri 18 Dec | Submission | Last check from a fresh clone, upload | Submission confirmed |

## Responsibilities

| Member | Code | Report section |
|---|---|---|
| Ahmed ElSayed (23P0019) | Block cipher | Symmetric encryption |
| Hassan Hazem (23P0415) | Public key | Public key cryptography |
| Jana Wael (23P0200) | Hashing, desktop window | Hashing and integrity |
| Mostafa Amr (23P0206) | Key management | Key management |
| Mariam Shemies (23P0178) | Authentication | Authentication |
| Abdelrahman Zayed (23P0094) | Internet services security, integration | Secure channel, integration and results |

## Order of work

Hashing and block cipher depend on nothing. Public key uses the block cipher, and the key store uses both. Passwords and certificates are independent of the other modules. Everyone can start at once because the interfaces are fixed, but the first two should be merged first.

## Risks

| Risk | What we do |
|---|---|
| A module is late | Interfaces are fixed, so another member can take it over without changing the rest |
| Modules do not fit together | Contract tests run on every pull request |
| A change breaks something close to the deadline | No new features after Thursday afternoon, fixes only |
| A member cannot explain part of the system | Each pull request is reviewed by someone else, and we rehearse questions on Thursday |
