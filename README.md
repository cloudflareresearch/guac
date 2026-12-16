# 🥑 guac --- a MOLE implementation

Rust implementation of MOLE (Moderation of unLinkable Endorsements) [architecture](https://datatracker.ietf.org/doc/draft-jms-mole-architecture/), [protocol](https://datatracker.ietf.org/doc/draft-jms-mole-transport/), and [HTTP transport](https://datatracker.ietf.org/doc/draft-jms-mole-http-transport/) over `vole-mole-rs` (`FAEST-EM-128F-UOV-IP`).

Anchors vouch for a Client with 1-RTT, late-bound, multishow VOLE-IHAT endorsements. Moderators turn them into VOLE-ACT credit tokens, which Clients spend without being linked across requests.

> [!WARNING]
> Experimental. APIs and wire formats will change as the specifications evolve.
> VOLE-IHAT / VOLE-ACT is incompatible with earlier EC-IHAT / EC-ACT revisions.
> Upgrade Clients, Anchors, and Moderators together, generate new 32-byte key
> seeds, publish updated configurations, and reissue endorsements and credentials.

## Features

- Client, Anchor, Verifier, and Moderator roles
- 1-RTT stateless Anchor issuance (no server-side grant store), late-bound multishow endorsements, and 1-RTT non-interactive Moderator issuance
- 2-stage public verification (`Verifier` / `VerifiedPresentation`) with immediate (`Moderator::process`) or delayed (`Moderator::hold` / `Moderator::finalize_held`) settlement
- Credentials spend credits, receive refunds/top-ups, and recover lost updates
- HTTP carriage (`Mole-Spend-Challenge`, `Mole-Spend-Receipt`, `Mole-Update`, and typed request/response media types)
- Bring your own I/O: guac handles bytes, you pick the HTTP client, storage and clock
- Browser client through wasm-bindgen (`browser` feature)

## Installation

```toml
[dependencies]
guac = { git = "https://github.com/cloudflareresearch/guac", rev = "<commit>" }
```

Set `rev` to a commit hash. The API is unstable, so don't track a branch.

## Usage

A Moderator issues a credential with 8 credits to a Client that needs no endorsement. The Client spends 2, and gets 1 back.

```rust
use guac::{
    EndorsementPolicy, Moderator, PresentationOutcome, UpdatePolicy, storage::MemoryStore,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let moderator = Moderator::generate(
        "https://moderator.example/",
        b"demo-1".to_vec(), // credential context
        8,                  // initial balance
        EndorsementPolicy::NotRequired,
        60,                 // update retention, seconds
    )?;
    let store = MemoryStore::default();

    // Issuance: 8 credits.
    let (request, pending) = moderator.configuration().request_credential()?;
    let outcome = moderator.issue(&store, &request, 0)?;
    let credential = pending.finalize(outcome.response())?;

    // Presentation: spend 2, bound to the protected request.
    let challenge = moderator.challenge(2, 0, b"POST /op", 0)?;
    let pending = credential.present(&challenge)?;
    let result = moderator.process(
        &store,
        pending.presentation(),
        2,
        0,
        b"POST /op",
        UpdatePolicy::Refund(1),
        0,
    )?;
    if let PresentationOutcome::Accepted(_) = &result {
        // Perform the protected operation. `Recovered` never authorizes it.
    }
    let update = result.update().expect("immediate settlement");
    let _outcome = pending.finalize(update)?;
    Ok(())
}
```

[examples/flow.rs](examples/flow.rs) adds an Anchor and update recovery: `cargo run --example flow`.

### CLI

Install from the checkout with `cargo install --path cli --locked`. With an Anchor, Moderator and protected endpoint running:

```sh
guac anchor add my-anchor https://anchor.example/config
guac moderator add my-site https://moderator.example/config
guac endorsement request --anchor my-anchor
# Use the endorsement ID printed above (reusable up to each Moderator's presentation-limit).
guac credential issue --moderator my-site --endorsement <endorsement-id> --as my-site-credential
guac curl --credential my-site-credential -- -X POST https://api.example/counter
```

The CLI saves client state locally in `$GUAC_HOME/guac-v2.sqlite3` (preserving any pre-migration `guac.sqlite3` untouched; re-add Anchors/Moderators and reissue endorsements and credentials after upgrading). You can run `guac --help` to learn more.

## Embedding guac

The library leaves storage to you. We provide `MemoryStore` for testing and examples.

### Running an Anchor or Moderator

Anchors are stateless: `Anchor::issue` processes 1-RTT endorsement requests with no server-side grant store (the host authenticates clients and enforces issuance rate limits).

Moderators implement [`Store`](src/storage.rs), which must be durable and shared by all servers using the same keys and context. `Store` requires atomic insert-if-absent for 24-byte endorsement and credential nullifiers, plus conditional `settle_presentation` for delayed `/finalize` settlement. Public verification (`Verifier` / `VerifiedPresentation`) can run without the UOV secret key, handing off to `Moderator::refund` or `Moderator::finalize_held` to sign refunds.

`Anchor::to_secret_bytes` and `Moderator::to_secret_bytes` export 32-byte key seeds, which `from_secret` restores.

### Persisting a client

Credentials are single-use: before sending a presentation, save `PendingPresentation` in the same transaction that removes the `Credential`. Endorsements are multi-use across and within Moderators (up to `presentation_limit` per Moderator origin): `Endorsement::present` advances the local show counter, so persist the updated `Endorsement` bytes atomically with `PendingIssuance` before sending. Secret exports are zeroizing buffers; encrypt them at rest where appropriate.

```rust,ignore
let pending = credential.present(&challenge)?; // credential is now spent

// One transaction: delete the old credential row, insert the pending row.
db.replace("credential", "pending", &pending.to_storage_bytes())?;

let response = send(pending.presentation()); // only after the write
let outcome = pending.finalize(response.update())?;

if let CredentialOutcome::Replaced(credential) = outcome {
    db.replace("pending", "credential", &credential.to_storage_bytes())?;
}
```

## Security

This code has not been audited.

## License

[Apache-2.0](./LICENSE).
