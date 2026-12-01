# Test fixtures

Real S/MIME messages generated with OpenSSL on 2026-12-01, signed with
throwaway self-signed **leaf** certificates (BasicConstraints CA:FALSE,
email SANs) for two fictional senders:

- `alice-detached.eml` — multipart/signed, Alice (cert valid 1 year)
- `alice-opaque.eml` — opaque signed (`smime.p7m`) with outer RFC 822
  headers, as real mail clients emit it, Alice
- `alice-chain.eml` — Alice's signature with Bob's cert embedded as an
  extra (chain) certificate; only Alice's may be harvested
- `alice-renewed.eml` — Alice again, a different certificate with a
  later expiry (the "renewal")
- `bob-detached.eml` — multipart/signed, Bob
- `mismatched-from.eml` — signed with Alice's certificate but `From:`
  Mallory; must harvest nothing
- `unsigned.eml` — plain unsigned mail
- `alice-cert.pem`, `alice-renewed-cert.pem`, `bob-cert.pem` — the
  public certificates, for reference

The corresponding private keys were used once to produce these files and
were **never committed** — they stayed in the scratch directory that
generated the fixtures and are not needed to run the tests.
