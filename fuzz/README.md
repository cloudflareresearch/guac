# Fuzzing

With `cargo-fuzz` and nightly Rust installed:

```sh
cargo +nightly fuzz run grant -- -max_len=131073
cargo +nightly fuzz run http -- -dict=fuzz/http.dict
```

`grant` exercises untrusted VOLE-IHAT / VOLE-ACT protocol codecs (`EndorsementRequest`,
`RedemptionChallenge`, `CredentialRequest`, `CredentialPresentation`,
`CredentialChallenge`, `RecoveryHandle`, `CredentialUpdate`), `Anchor::issue`,
`Moderator::issue`, `Verifier::parse`, and local storage record/envelope decoders.
Includes one byte above the network size cap.

`http` feeds `Mole-Spend-Challenge`, `Mole-Spend-Receipt`, `Mole-Update`,
`decode_base64url`, and `Content-Type` field values to their parsers, and checks
that whatever parses prints back to the same value.

Run a short smoke check with `-runs=100`.
