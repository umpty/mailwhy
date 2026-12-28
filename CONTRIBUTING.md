# Contributing

This project follows the [umpty handbook](https://github.com/umpty/handbook). Read `process.md` there before the first change.

```sh
make check
```

runs the lint, tests and audit of CI. `make fmt` formats. A change is ready when `make check` passes.

## Requirements

- Rust through [rustup](https://rustup.rs); the toolchain is pinned in `rust-toolchain.toml`
- make
- `make setup` installs the remaining tools

## Comparison

```sh
docker build --file compare/Dockerfile --tag mailwhy-compare .
docker run --rm --network none mailwhy-compare --cases 5000 --seed 1
docker run --rm --network none --entrypoint /tools/bin/python mailwhy-compare suite.py /suite/test/rfc7208-tests.yml
```

The first makes messages with every kind of fault and compares the results with mail-auth, mailauth, pyspf and dkimpy. It puts lines of a stranger below those of the receiver and looks whether they are believed. It also loads every proposed record in NSD and asks two of the others again. The second runs the test suite of the SPF standard. A worker does both every week, see `.github/workflows/compare.yml`.

`compare/fixtures.py` makes the signed messages in `tests/messages`. The keys are thrown away, so a new set replaces all of them:

```sh
docker run --rm --network none --entrypoint sh mailwhy-compare -c 'mkdir /out && /tools/bin/python fixtures.py /out && tar c -C /out .' | tar x -C tests/messages
```
