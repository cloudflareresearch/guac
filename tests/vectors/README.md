# Vectors

`transcripts.json` contains captured MOLE v2 (VOLE-IHAT `0x7014` and VOLE-ACT
`0x7015`) exchanges and synthetic test secrets. Bytes are hex; credit amounts
and times are decimal strings. The presentation challenge is authenticated
under `moderator_secret` and binds `operation-1` in the window containing 100.
The `*_raw` fields contain `vole-mole` ACT secret state/credential encodings
for consumers that do not implement guac's `GUAC\x03` local storage envelope.
`spend_challenge_header` holds the complete `Mole-Spend-Challenge` header
value; `issuance_request`, `presentation_challenge`, `presentation`, and
`update` hold binary wire bytes. An empty `update` is a recorded `NoUpdate`
(`UpdatePolicy::Consume`).

Generate new transcripts explicitly:

```sh
cargo run --example generate_vectors
```

Outputs change because upstream operations use OS randomness. The corpus records
the draft and `vole-mole-rs` revision. Tests consume checked-in transcripts
rather than regenerating expected results.

`tests/encoding.rs` also checks hand-written encodings independently of generation.
