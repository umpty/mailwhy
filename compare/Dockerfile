FROM rust:1.100-trixie AS library
WORKDIR /build
COPY compare/mail-auth .
RUN cargo build --release --locked

FROM rust:1.100-trixie AS program
WORKDIR /build
COPY . .
RUN cargo build --release --locked

FROM debian:trixie-slim
RUN apt-get update && apt-get install --yes --no-install-recommends ca-certificates nodejs npm nsd python3-venv \
  && npm install --global --ignore-scripts mailauth@8.2.3 \
  && python3 -m venv /tools \
  && /tools/bin/pip install --quiet authres cryptography dkimpy==1.1.8 dnslib==0.9.26 pynacl pyspf==2.0.14 pyyaml
ADD --checksum=sha256:57a7ef01bda090173aafb6af0106251686ed73f03db4e911fcd34c57fc347186 \
  https://files.pythonhosted.org/packages/d4/dc/5b3838ff90474e21fe0914920c53430f73402e07d6598ea228e61b74963e/pyspf-2.0.14.tar.gz /suite/
RUN tar --extract --gzip --directory /suite --strip-components 1 --file /suite/pyspf-2.0.14.tar.gz
COPY --from=library /build/target/release/mailwhy-compare /usr/local/bin/
COPY --from=program /build/target/release/mailwhy /usr/local/bin/
COPY compare/*.py compare/*.mjs /compare/
ENV PYTHONUNBUFFERED=1
WORKDIR /compare
ENTRYPOINT ["/tools/bin/python", "run.py"]
