# How we work

1. Pull `main`, then create your branch: `git switch -c feature/block-cipher`.
2. Fill in your own module. The function names, arguments, return types and errors in each file are fixed because other modules call them. If one has to change, tell the team first.
3. Add your tests in `tests/test_<module>.py`. Leave `tests/test_contract_*.py` as they are; they check that the modules fit together.
4. Run `python -m pytest` before every push.
5. Commit in small steps and describe the change, for example `Reject AES keys with the wrong length`.
6. Open a pull request into `main`. One other member reads the code and approves it before the merge.

Never commit keys, passwords, key stores or anything from `server_data/` and `client_data/`.

| Branch | Owner | Reviewer |
|---|---|---|
| `feature/block-cipher` | Ahmed | Mostafa |
| `feature/public-key` | Hassan | Mariam |
| `feature/hashing` and `feature/gui` | Jana | Ahmed |
| `feature/key-management` | Mostafa | Hassan |
| `feature/authentication` | Mariam | Abdelrahman |
| `feature/network` | Abdelrahman | Hassan |
