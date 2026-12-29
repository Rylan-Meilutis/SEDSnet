# Security Policy

## Supported Versions

Security fixes are provided for the current `4.x` release line. Older major
versions are not supported unless a separate maintenance branch is announced.

| Version | Supported |
|---------|-----------|
| 4.x.x   | Yes       |
| < 4.0.0 | No        |

## Security Features in v4.x

Security is part of the v4.x networking stack. End-to-end payload cryptography
is always built in, and data types can declare whether it is optional,
preferred, or required. Routers can run in `Disabled`,
`RequiredOnly`, `Preferred`, or `ForceAll` E2E modes. Required encrypted data is
rejected when cryptography support is unavailable instead of silently falling
back to plaintext.

Encrypted payloads authenticate the frame header as associated data (all of
it but the hop-by-hop reliable header that relays rewrite), so payload or
header tampering fails during unpack/open. Frames are sealed once, by their
origin, with a nonce that never repeats; relays forward them unchanged. A
receiver never consumes plaintext of a type that requires sealing, nor (in
`Preferred` mode) plaintext of a preferred-sealed type from a source it has
opened sealed frames from. Duplicate suppression is undone for a frame that
fails to open, and never drops a frame on the strength of window state an
unauthenticated frame can move. Cryptography providers can be registered from C, Rust, OS crypto
wrappers, hardware crypto, secure elements, or a software fallback key for host
and test deployments.

v4.x also includes compact managed credential helpers for deployments where a
master/root authority issues board credentials and approves session or group
keys. Their tag is HMAC-SHA256 under the root key: a group MAC, not a
signature. Every node holding the root key to verify credentials can also
issue them. Key trust is still a deployment responsibility: boards need a trusted key
source such as factory-provisioned PSKs, a provisioned root public key, or a
master/root join flow. Without an authenticated key source, an active attacker
can substitute keys before packet authentication starts.

Implementation details are documented in:

- [Usage-Rust](docs/wiki/Usage-Rust.md#network-variables-and-e2e-payloads)
- [Usage-C-Cpp](docs/wiki/Usage-C-Cpp.md#optional-cryptography-provider)
- [Usage-Python](docs/wiki/Usage-Python.md#network-variables-and-e2e-policy)
- [Technical-Wire-Format](docs/wiki/Technical-Wire-Format.md)

## Reporting a Vulnerability

Email rylan@rylanswebsite.com to report a vulnerability.

Please include:

- affected version or commit
- a short description of the issue
- reproduction steps or proof of concept, if available
- expected impact

Do not open a public issue for suspected vulnerabilities until the issue has
been reviewed.
