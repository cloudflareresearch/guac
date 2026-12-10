# AGENTS.md

Rust implementation of MOLE (Moderation of unLinkable Endorsements): Client,
Anchor, Verifier and Moderator roles over VOLE-IHAT and VOLE-ACT
(`vole-mole-rs`), browser bindings (wasm-bindgen), and the `guac` CLI.
Experimental. Downstream users pin this crate by Git revision.

## Layout

- `src/`: library. `protocol.rs` message codecs, `config.rs` Anchor/Moderator
  configurations, `client.rs` / `anchor.rs` / `moderator.rs` roles (1-RTT
  stateless `Anchor::issue`, late-bound multishow `Endorsement::present`,
  2-stage public `Verifier` / `VerifiedPresentation`, `Moderator::refund`, and
  delayed `hold` / `finalize_held`), `storage.rs` Moderator `Store` (24-byte
  nullifiers; no `GrantStore`) and local secret-state envelopes, `http.rs`
  HTTP carriage (`Mole-Spend-Challenge`, `Mole-Spend-Receipt`, `Mole-Update`,
  typed media types),
  `browser.rs` wasm-bindgen API (`browser` feature).
- `cli/`: `guac-cli` (binary `guac`). `cli/tests/flow.rs` drives real curl
  against an in-process Anchor and Moderator.
- `tests/`: transcripts, encodings, epoch rotation; `tests/browser.ts` checks the
  Wasm bindings (wasm-pack `web` target) in Node, including that no client-only
  secret is left in Wasm memory. `tests/vectors/transcripts.json` is checked in.
  `tests/credential_lifecycle.rs` exercises generated end-to-end flows with proptest.
- `fuzz/`: standalone cargo-fuzz targets for protocol messages and HTTP fields; run instructions in `fuzz/README.md`.
- `examples/`: `flow` (full exchange), `generate_vectors`.
- `scripts/emsdk.ts`: pinned Emscripten for `wasm32-unknown-emscripten`.
- `tests/package.json` / `tests/tsconfig.json`: dev-only TypeScript type
  checking (and zod for the vector schema) for `tests/` and `scripts/`;
  nothing is published to npm. Node runs the `.ts` files directly; write
  erasable-only TypeScript (no enums, namespaces or parameter properties).

## Commands

```sh
cargo fmt --all --check
cargo clippy --workspace --all-features --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo check --target wasm32-unknown-unknown --features browser --locked
wasm-pack build --target web --out-dir target/browser-web --features browser --locked
npm ci --prefix tests && npm run --prefix tests typecheck   # after wasm-pack
node tests/browser.ts
cargo run --locked --example generate_vectors   # only when vectors must change
```

CI (`.github/workflows/ci.yml`) runs the same on pushes to `main` and on pull
requests. Dependabot (`.github/dependabot.yml`) opens weekly grouped updates for
Cargo (root and `fuzz/`), npm and GitHub Actions; `vole-mole-rs` bumps come
separately because they need regenerated vectors.

## Constraints

- `#![forbid(unsafe_code)]` stays. No `.unwrap()` outside tests and doctests;
  use `?` or `.expect("why it holds")`.
- Errors are typed (`thiserror`). Callers must be able to tell malformed,
  invalid, expired, replayed and consumed apart; never collapse them into a
  string. Exception: `Verifier` recomputes presentation challenges from the
  time window, so a stale challenge surfaces as `Error::Credential`, and
  `Moderator` recomputes `RedemptionChallenge` from the time window, so a
  stale redemption challenge surfaces as `Error::Endorsement`.
- Fail closed: any parse, verification or storage failure rejects. A
  `Recovered` presentation never authorizes the protected operation.
- Credentials and pending states are single-use: not `Clone`, consumed by
  successful use. `Endorsement` is late-bound and multi-use (`Endorsement::present`
  advances a per-Moderator show counter up to `presentation_limit`, persisted
  atomically before sending). Hold secret bytes and 32-byte key seeds in
  `Zeroizing`. Keep these properties when adding types.
- Anchors are stateless 1-RTT (`Anchor::issue`, no `GrantStore`). Moderator
  `Store` must be shared by all servers using the same key/context, with atomic
  insert-if-absent for 24-byte nullifiers and conditional `settle_presentation`
  for delayed `/finalize`.
- Bring your own I/O: no HTTP client, clock, RNG policy or storage backend in
  the library. Times are Unix seconds passed in by the caller.
- Crypto: only SHA-256, HMAC-SHA-256 and the OS CSPRNG via `getrandom`. Never hand-roll primitives; protocol crypto comes
  from the pinned `vole-mole-rs` revision. Bumping it is its own
  change: regenerate vectors.
- Do not claim FIPS compliance or swap cryptographic backends without review.
- Wire formats follow the MOLE drafts. Raise deviations upstream.
- Untrusted bytes enter through `protocol.rs` and `http.rs` codecs. Parsers
  are fuzzed; add a `cargo-fuzz` target before widening them.
- Tests consume checked-in vectors; never regenerate expected results to make a
  test pass. `tests/encoding.rs` holds hand-written encodings.
- Keep `Cargo.lock` committed and builds `--locked`. New dependencies need a
  reason; prefer what is already in the tree.
- Re-export dependency crates whose types appear in the public Rust API.
- The `browser` feature must keep building for `wasm32-unknown-unknown`, and the
  library for `wasm32-unknown-emscripten`, which Cloudflare Workers need.
  Don't add dependencies that break either target.
- Public API changes are breaking for downstream users pinning a `rev`; call
  them out in the change description.
- No secrets, tokens or real keys in the repo. `transcripts.json` holds
  synthetic test secrets only.
- AI-generated changes need human review before merge. Keep this file current.
