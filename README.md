# cert-farmer
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/andrewdhorowitz-dev/opensource-cert-farmer/badge)](https://scorecard.dev/viewer/?uri=github.com/andrewdhorowitz-dev/opensource-cert-farmer) [![CI](https://github.com/andrewdhorowitz-dev/opensource-cert-farmer/actions/workflows/ci.yml/badge.svg)](https://github.com/andrewdhorowitz-dev/opensource-cert-farmer/actions/workflows/ci.yml) [![License](https://img.shields.io/github/license/andrewdhorowitz-dev/opensource-cert-farmer)](LICENSE) [![Scorecard](https://github.com/andrewdhorowitz-dev/opensource-cert-farmer/actions/workflows/scorecard.yml/badge.svg)](https://github.com/andrewdhorowitz-dev/opensource-cert-farmer/actions/workflows/scorecard.yml)

[![FOSSA Status](https://app.fossa.com/api/projects/git%2Bgithub.com%2Fandrewhorowitz-dev%2Fopensource-cert-farmer.svg?type=shield)](https://app.fossa.com/projects/git%2Bgithub.com%2Fandrewhorowitz-dev%2Fopensource-cert-farmer?ref=badge_shield)


Harvest S/MIME signer certificates from mail you have received, and keep
them in a **cert book** (email address → certificate) ready to export for
[QuillSend](https://github.com/andrewhorowitz-dev/apps-quillsend) — or any
other tool that needs a recipient's public certificate to encrypt mail.

People send signed mail all the time, and every S/MIME-signed message
carries the signer's public certificate. cert-farmer collects those
certificates for you: no manual downloads, no certificate-hunting through
attachments.

## Install

```bash
pip install .                # core (directory source)
pip install ".[gmail]"       # + Gmail API source
```

## Use

```bash
# Harvest from a folder of .eml files
cert-farmer harvest --source dir --path ./mail

# Harvest from Gmail (OAuth client + token files live outside the repo)
cert-farmer harvest --source gmail --credentials client.json --token token.json

# See what's in the book
cert-farmer list

# Export one PEM per address, in QuillSend's import format
cert-farmer export --out quillsend-certs.json

# Forget someone
cert-farmer remove alice@example.com
```

The cert book is a single JSON file (default `~/.cert-farmer/book.json`).
A harvest is idempotent: re-running refreshes `last_seen` on certificates
already known and appends genuinely new ones (renewals, re-keys).

## How it works

- **Sources are pluggable.** A source yields raw messages; the extractor
  and cert book don't care where they came from. Implemented: Gmail API
  and local `.eml` directories. Designed, as an interface + stub: the
  [Catchment Mirror](https://github.com/andrewhorowitz-dev/opensource-catchment-mirror)
  mail cache reader API.
- **Extraction** parses each message (stdlib `email`), pulls the PKCS#7
  signature blobs (detached `smime.p7s` and opaque `smime.p7m`), and reads
  the embedded certificates with `cryptography`.
- **A certificate is filed under an address only if the certificate itself
  names that address** (email SAN matching the message's `From`), and only
  if it isn't a CA certificate riding along in the chain.
- **Validity** (expiry, against chain-of-one basics) is recorded per cert;
  expired certs stay visible in `list` but are excluded from export unless
  `--include-expired` is passed.

Full design: [docs/spec.md](docs/spec.md).

## Privacy

Harvested certificates are **public keys** that senders attached to mail
you received. cert-farmer never handles a private key, never stores a
message subject or body — only certificate metadata and source message
IDs — and never uploads anything. The book is a local file under your
control; `cert-farmer remove` deletes an address outright.

## Dependencies & licenses

| Piece | Role | License | Cost / limits |
|---|---|---|---|
| `cryptography` (pyca) | CMS/PKCS#7 certificate extraction + all X.509 parsing/validation | Apache-2.0 OR BSD-3-Clause | Free, no limits. |
| Python stdlib `email` | MIME parsing | PSF | Free. |
| `google-api-python-client` + `google-auth` (+ `google-auth-oauthlib`) | Gmail source (optional extra) | Apache-2.0 | Free; Gmail API quota applies (default 1B units/day per project; a `format=raw` fetch is 5 units). cert-farmer caps and backs off rather than storming the API. |

Surveyed and not adopted: `asn1crypto` (MIT) parses CMS well but is in
maintenance mode and unnecessary — `cryptography` covers the whole parse.
Exit cost if `cryptography` were ever dropped: the extractor's CMS call is
one function; swapping in `asn1crypto` there is a small, contained change.


[![FOSSA Status](https://app.fossa.com/api/projects/git%2Bgithub.com%2Fandrewhorowitz-dev%2Fopensource-cert-farmer.svg?type=large)](https://app.fossa.com/projects/git%2Bgithub.com%2Fandrewhorowitz-dev%2Fopensource-cert-farmer?ref=badge_large)

## License

MIT (see LICENSE). Public release of this repository is a separate,
pending decision by the owner; the code is written to be publishable.