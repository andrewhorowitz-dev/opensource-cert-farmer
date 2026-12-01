# cert-farmer — spec

**Status:** MVP (v0.1.0), 2026-11-30. Directed by Andrew Horowitz as a companion
to QuillSend (his S/MIME mail app).

## Problem

QuillSend can encrypt mail to a recipient only if it has that recipient's
S/MIME certificate. Certificates are awkward to collect by hand — but people
send signed mail all the time, and every S/MIME-signed message carries the
signer's public certificate. cert-farmer harvests those certificates from
mail the user has received and keeps them in a **cert book**
(email address → certificate), ready to export for QuillSend.

## Non-goals

- No private keys are ever handled, generated, or stored. Harvested material
  is public certificates only.
- No message bodies are stored. A harvest records, per sighting, only the
  source name and the source message ID.
- No sending, no mail modification. Sources are read-only.
- Full PKI path validation to a trusted root is out of scope for the MVP
  (see "Validation" — chain-of-one basics only).

## Sources (pluggable inputs)

A source yields `SourceMessage(message_id, raw_rfc822_bytes, source_name)`
records. The extractor and the cert book never know which source produced a
message, so sources can be added without touching either.

| Source | Status | Notes |
|---|---|---|
| `gmail` | Implemented (MVP) | Gmail API, `format=raw`. Optional dependency extra (`cert-farmer[gmail]`). Read-only scope `gmail.readonly`. |
| `dir` | Implemented (MVP) | Reads `*.eml` files from a directory. For manual imports and tests. |
| `cm-cache` | Interface + stub | Catchment Mirror reader API (spec §11 there). See below. |

### Gmail source

- Lists messages matching a configurable search query (default
  `has:attachment (filename:p7s OR filename:p7m OR filename:smime.p7s)`) and
  fetches each as raw RFC 822. The query is only a pre-filter; the extractor
  decides what is actually signed, so a user may pass a broader `--query`
  (at API-cost) without changing correctness.
- Paginated; `--max-messages` cap (default 100) so a harvest is bounded.
- Retries transient API errors (429 / rate-limit 403 / 5xx) with exponential
  backoff, max 3 attempts, then gives up on that message rather than hammering
  the API. (Written after the 2026-11-30 Gmail connector rate-limit incident:
  a harvest must degrade, never storm.)
- Credentials: OAuth 2.0 user flow (`google-auth-oauthlib`), client-secrets
  and token files live **outside** the repo, at paths given on the command
  line. Nothing credential-shaped is ever written to the cert book or logs.

### Catchment Mirror cache source (stub)

The long-term source: the Catchment Mirror collector already caches the
user's mail (3-day retention) behind a reader API
(`POST /read` → items whose `payload` is the full Gmail message resource).
The stub implements the source interface and raises `NotImplementedError`
with a pointer here, because the collector's sync was not live when this MVP
was built. Implementation plan, when the cache is live:

1. Page `POST /read` per account.
2. Reconstruct each message's MIME tree from the Gmail resource
   (`payload.parts[].body.data`, base64url) into RFC 822 bytes.
3. Yield `SourceMessage`s into the unchanged extractor.

The 3-day cache window means the CM source sees recent signers promptly,
while the Gmail source remains the way to backfill older mail.

## Extraction

Input: one message's RFC 822 bytes. Output: zero or more harvested certs.

1. Parse with the Python standard-library `email` package.
2. Determine the sender address: the top-level `From` header; for
   `multipart/signed` messages whose headers live in the first part, that
   part's `From`. (Both shapes occur in the wild.) Opaque-signed messages
   rely on their outer headers, as produced by real mail clients; a
   header-less `.p7m` blob has no attributable sender and is skipped.
3. Collect PKCS#7 blobs:
   - any part of type `application/pkcs7-signature` or
     `application/x-pkcs7-signature` (detached signature), and
   - a part or whole message of type `application/pkcs7-mime` /
     `application/x-pkcs7-mime` with `smime-type=signed-data` (opaque
     signed, usually `smime.p7m`). Enveloped-data (`smime-type=enveloped-data`)
     is skipped — it is encrypted content, not a signature.
4. Parse each blob with `cryptography`'s `load_der_pkcs7_certificates`
   (the CMS container parse — see "Library survey" in the build report /
   README). Unparseable blobs are skipped and counted, never fatal.
5. **Signer selection:** an embedded certificate is a signer candidate iff
   - one of its email addresses (SubjectAlternativeName `RFC822Name` values,
     falling back to the subject `emailAddress` attribute) matches the
     sender address (case-insensitive), **and**
   - it is not a CA certificate (BasicConstraints `CA=true` excludes it —
     chains embedded alongside the signer must not be filed as the signer).

## Validation (chain-of-one basics)

For each signer candidate, record a validity status against the current
time:

- `valid` — `not_valid_before <= now <= not_valid_after`.
- `expired` / `not-yet-valid` — recorded in the book with that status, shown
  by `list`, and excluded from export unless `--include-expired` is given.

Not in MVP: CMS signature verification and chain building to a trusted root.
The SAN/From match is the identity gate: a certificate enters the book under
an address only if the certificate itself names that address. A forged
message can therefore only ever file a sender's *genuine public certificate*
under their address — which is exactly the artifact encryption needs — and
can never substitute an attacker key. (Tracked as a GitHub issue for a
future hardening pass: verify the CMS signature against the filed cert.)

## Cert book

One JSON file (default `~/.cert-farmer/book.json`, `--book` overrides).
Written atomically (temp file + rename), mode `0600` on creation.

```json
{
  "version": 1,
  "certificates": {
    "alice@example.com": [
      {
        "fingerprint_sha256": "…",
        "pem": "-----BEGIN CERTIFICATE-----\n…",
        "subject": "CN=Alice Sender,1.2.840.113549.1.9.1=alice@example.com",
        "issuer": "…",
        "serial_hex": "1D93…",
        "not_before": "2026-12-01T04:44:19Z",
        "not_after": "2027-12-01T04:44:19Z",
        "emails": ["alice@example.com"],
        "first_seen": "2026-11-30T…Z",
        "last_seen": "2026-11-30T…Z",
        "source": "gmail",
        "source_message_id": "18c…"
      }
    ]
  }
}
```

### Dedupe / refresh rules

- Identity of a certificate is its SHA-256 fingerprint. Re-sighting the
  same fingerprint under the same address updates `last_seen` (and the
  last source / message ID) and changes nothing else — a harvest is
  idempotent.
- A *different* certificate for an existing address (renewal, re-key) is
  appended; the book keeps history rather than overwriting.
- Export chooses, per address, the non-expired certificate with the latest
  `not_after` (ties: latest `last_seen`).
- `cert-farmer remove <address>` deletes an address and all its entries —
  the book is user-managed, and deletion must be as easy as collection.

## CLI

```text
cert-farmer harvest --source gmail [--query Q] [--max-messages N]
                    --credentials client.json --token token.json [--book PATH]
cert-farmer harvest --source dir --path DIR [--book PATH]
cert-farmer harvest --source cm-cache --account ID [--book PATH]   (stub)
cert-farmer list [--book PATH]
cert-farmer export [--book PATH] --out quillsend-certs.json [--include-expired]
cert-farmer remove ADDRESS [--book PATH]
```

`harvest` prints a summary: messages scanned, signed messages found,
certificates added / refreshed / skipped, with skip reasons counted.
Exit code 0 on success (including "nothing found"); non-zero only for
usage or I/O errors.

### Export format (QuillSend)

```json
{
  "format": "quillsend-cert-book/v1",
  "exported_at": "…Z",
  "certificates": { "alice@example.com": "-----BEGIN CERTIFICATE-----\n…" }
}
```

One PEM per address — the certificate QuillSend should encrypt to.

## Privacy

- Harvested certificates are **public keys** that senders themselves
  attached to mail the user received. No private keys exist anywhere in
  this system.
- The book stores certificate metadata and source message IDs — never
  subjects, bodies, or other headers.
- Email addresses in the book are personal data in the plain sense; the
  book is a local file under the user's control, and `remove` provides
  deletion. Nothing is uploaded anywhere by this tool.

## Library survey (summary)

Full survey with licenses and limits is in the build report and README.
Decision: **`cryptography`** (pyca) for both the CMS certificate extraction
and all X.509 work; Python stdlib `email` for MIME; `google-api-python-client`
+ `google-auth` (optional extra) for the Gmail source. `asn1crypto` was
evaluated and works, but is in maintenance mode and is unnecessary once
`cryptography` covers the CMS parse.
