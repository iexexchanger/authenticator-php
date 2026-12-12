# Interoperability fixtures

Source revision [125bace08ee1](https://github.com/iexexchanger/authenticator/tree/125bace08ee1d7fda1de2cec8ce0af217c33aee9/crates/iex-otp). All credentials are public RFC samples or synthetic values.

- `otp.ndjson` contains 64 rows from `cargo run --quiet --locked -p iex-otp --example interoperability`. HOTP includes [RFC 4226, Appendix D](https://www.rfc-editor.org/rfc/rfc4226#appendix-D), TOTP includes [RFC 6238, Appendix B](https://www.rfc-editor.org/rfc/rfc6238#appendix-B).
- `mixed-v1.tsv`, `letters-v1.tsv` and `actions.tsv` are the original files under `crates/iex-otp/tests/data/`. Their row numbers identify the individual cases. All three use the 32-byte SHA-256 reference key. The action fixtures use service `demo` and expiry 160.
- The collision at counters 910737 and 910738 comes from `tests/verification.rs`. The QN08 cases use [RFC 6287, Appendix C](https://www.rfc-editor.org/rfc/rfc6287#appendix-C).

Run the suite from this folder's parent package without a Rust checkout. When refreshing fixtures, record the revision and compare the complete files before replacing any expected values.
