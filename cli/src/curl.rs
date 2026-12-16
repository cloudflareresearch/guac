//! `guac curl`: one HTTP transfer through the system curl, paying with a
//! credential when the server answers with a `Mole-Spend-Challenge` header.
//!
//! Guac owns the exchange: it fetches the challenge with the request itself,
//! presents the credential to the Moderator's `/present` endpoint, saves the
//! exact request beside the pending presentation before sending, forwards the
//! resulting `Mole-Spend-Receipt` to the Origin, and settles any delayed
//! `/finalize` update before releasing the body. Only a documented subset of
//! curl options is accepted, so Guac controls headers, redirects, retries and
//! output.

use std::{
    ffi::OsString,
    fs,
    io::{Read, Write},
    path::PathBuf,
    process::ExitCode,
};

use anyhow::{Context, Result, bail};
use guac::{
    CredentialOutcome, PendingPresentation,
    http::{SpendChallenge, SpendReceipt},
    protocol::CredentialUpdate,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use crate::{
    ExchangeError, Output, discard_pending, held, hex_id,
    http::{self, Run, Scratch},
    is_terminal_rejection,
    remote::b64,
    store::{self, Credential, Pending, PendingRow, PresentationStage, Put, Store, Take},
    unwrap_exchange,
};

/// Request bodies and header files are snapshotted; this bounds each.
const MAX_SNAPSHOT: u64 = 16 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Spec {
    Flag,
    Value,
    /// `@file` and `@-` are read once and replayed from a snapshot.
    File,
    /// `@file` allowed; inline values are checked for `Authorization`.
    Header,
    Output,
    /// A file curl reads at send time; made absolute for retries elsewhere.
    Path,
}

/// The supported curl subset. Anything else is rejected before any request.
const OPTIONS: &[(Option<char>, &str, Spec)] = &[
    (Some('X'), "request", Spec::Value),
    (Some('H'), "header", Spec::Header),
    (Some('d'), "data", Spec::File),
    (None, "data-binary", Spec::File),
    (None, "data-raw", Spec::Value),
    (None, "json", Spec::File),
    (Some('o'), "output", Spec::Output),
    (Some('A'), "user-agent", Spec::Value),
    (Some('e'), "referer", Spec::Value),
    (Some('m'), "max-time", Spec::Value),
    (None, "connect-timeout", Spec::Value),
    (None, "cacert", Spec::Path),
    (None, "compressed", Spec::Flag),
    (Some('s'), "silent", Spec::Flag),
    (Some('S'), "show-error", Spec::Flag),
    (Some('f'), "fail", Spec::Flag),
    (None, "fail-with-body", Spec::Flag),
    (Some('i'), "include", Spec::Flag),
    (Some('I'), "head", Spec::Flag),
    (None, "http1.1", Spec::Flag),
    (None, "http2", Spec::Flag),
];

pub const SUPPORTED: &str = "-X -H -d --data-binary --data-raw --json -o -A -e -m --connect-timeout --cacert --compressed -s -S -f --fail-with-body -i -I --http1.1 --http2";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Arg {
    Text(String),
    /// `@` followed by the path of snapshot `index`.
    Snapshot(usize),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Snapshot(#[serde(with = "b64")] Vec<u8>);

/// The exact request, replayable unchanged after an interruption.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SavedRequest {
    url: Url,
    args: Vec<Arg>,
    snapshots: Vec<Snapshot>,
    /// `None`: standard output.
    output: Option<PathBuf>,
}

fn read_source(source: &str, stdin_used: &mut bool) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    if source == "-" {
        if std::mem::replace(stdin_used, true) {
            bail!("standard input can be read only once");
        }
        std::io::stdin()
            .take(MAX_SNAPSHOT + 1)
            .read_to_end(&mut bytes)?;
    } else {
        fs::File::open(source)
            .with_context(|| format!("cannot read {source}"))?
            .take(MAX_SNAPSHOT + 1)
            .read_to_end(&mut bytes)?;
    }
    if bytes.len() as u64 > MAX_SNAPSHOT {
        bail!("{source} is larger than {MAX_SNAPSHOT} bytes");
    }
    Ok(bytes)
}

fn no_reserved_headers(lines: &str) -> Result<()> {
    for line in lines.lines() {
        if let Some((name, _)) = line.split_once([':', ';']) {
            let trimmed = name.trim();
            if trimmed.eq_ignore_ascii_case("authorization") {
                bail!("guac curl reserves Authorization; remove your Authorization header");
            }
            if trimmed.eq_ignore_ascii_case("mole-spend-receipt") {
                bail!(
                    "guac curl sets Mole-Spend-Receipt itself; remove your Mole-Spend-Receipt header"
                );
            }
        }
    }
    Ok(())
}

impl SavedRequest {
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// Parses and validates curl arguments, snapshotting `@file` inputs.
    pub fn parse(raw: &[OsString]) -> Result<Self> {
        let raw = raw
            .iter()
            .map(|a| {
                a.to_str()
                    .map(str::to_owned)
                    .context("curl arguments must be UTF-8")
            })
            .collect::<Result<Vec<_>>>()?;
        let (mut args, mut snapshots, mut output) = (Vec::new(), Vec::new(), None);
        let mut url = None;
        let mut stdin_used = false;
        let mut output_seen = false;
        let mut queue = raw.into_iter();
        while let Some(arg) = queue.next() {
            let (spec, name, attached) = if let Some(long) = arg.strip_prefix("--") {
                let (_, name, spec) =
                    OPTIONS
                        .iter()
                        .find(|(_, n, _)| *n == long)
                        .with_context(|| {
                            format!("unsupported curl option --{long}\nsupported: {SUPPORTED}")
                        })?;
                (*spec, format!("--{name}"), None)
            } else if let Some(cluster) = arg.strip_prefix('-').filter(|c| !c.is_empty()) {
                // Short options may be bundled (`-sSf`); a value option takes the rest.
                let mut chars = cluster.char_indices();
                let mut found = None;
                for (i, c) in chars.by_ref() {
                    let (_, _, spec) = OPTIONS
                        .iter()
                        .find(|(s, _, _)| *s == Some(c))
                        .with_context(|| {
                            format!("unsupported curl option -{c}\nsupported: {SUPPORTED}")
                        })?;
                    if *spec == Spec::Flag {
                        args.push(Arg::Text(format!("-{c}")));
                    } else {
                        let rest = &cluster[i + c.len_utf8()..];
                        found = Some((
                            *spec,
                            format!("-{c}"),
                            (!rest.is_empty()).then(|| rest.to_owned()),
                        ));
                        break;
                    }
                }
                match found {
                    Some(found) => found,
                    None => continue,
                }
            } else {
                if url.replace(arg).is_some() {
                    bail!("guac curl sends exactly one URL");
                }
                continue;
            };
            if spec == Spec::Flag {
                args.push(Arg::Text(name));
                continue;
            }
            let value = match attached {
                Some(value) => value,
                None => queue
                    .next()
                    .with_context(|| format!("{name} needs a value"))?,
            };
            match spec {
                Spec::Output => {
                    if std::mem::replace(&mut output_seen, true) {
                        bail!("only one --output is supported");
                    }
                    // Absolute, so `guac pending retry` from elsewhere writes the same file.
                    output = match value.as_str() {
                        "-" => None,
                        path => Some(std::path::absolute(path)?),
                    };
                }
                Spec::Path => {
                    args.push(Arg::Text(name));
                    args.push(Arg::Text(
                        std::path::absolute(&value)?
                            .to_str()
                            .context("absolute CA path must be UTF-8")?
                            .to_owned(),
                    ));
                }
                Spec::File | Spec::Header if value.starts_with('@') => {
                    let bytes = read_source(&value[1..], &mut stdin_used)?;
                    if spec == Spec::Header {
                        no_reserved_headers(&String::from_utf8_lossy(&bytes))?;
                    }
                    args.push(Arg::Text(name));
                    args.push(Arg::Snapshot(snapshots.len()));
                    snapshots.push(Snapshot(bytes));
                }
                _ => {
                    if spec == Spec::Header {
                        no_reserved_headers(&value)?;
                    }
                    args.push(Arg::Text(name));
                    args.push(Arg::Text(value));
                }
            }
        }
        let url = url.context("guac curl needs a URL")?;
        let url = Url::parse(&url).with_context(|| format!("invalid URL {url}"))?;
        http::check_url(&url)?;
        Ok(Self {
            url,
            args,
            snapshots,
            output,
        })
    }

    /// curl arguments; `spend_receipt` travels in a private header file.
    fn argv(
        &self,
        scratch: &Scratch,
        tag: &str,
        spend_receipt: Option<&str>,
    ) -> Result<Vec<OsString>> {
        let mut argv: Vec<OsString> = vec![
            "--no-progress-meter".into(),
            // `[1-3]` and `{a,b}` in a URL must not fan out into many requests.
            "--globoff".into(),
            "--proto".into(),
            http::protocols(&self.url).into(),
        ];
        for arg in &self.args {
            argv.push(match arg {
                Arg::Text(text) => text.into(),
                Arg::Snapshot(index) => {
                    let snapshot = self
                        .snapshots
                        .get(*index)
                        .context("corrupt saved request")?;
                    let mut at = OsString::from("@");
                    at.push(scratch.write(&format!("{tag}.{index}"), &snapshot.0)?);
                    at
                }
            });
        }
        if let Some(spend_receipt) = spend_receipt {
            argv.push("-H".into());
            let mut at = OsString::from("@");
            at.push(scratch.write(
                &format!("{tag}.spend_receipt"),
                format!("Mole-Spend-Receipt: {spend_receipt}\n").as_bytes(),
            )?);
            argv.push(at);
        }
        argv.push(self.url.as_str().into());
        Ok(argv)
    }

    /// Releases a response body where the user asked for it.
    fn deliver(&self, run: &Run) -> Result<()> {
        match &self.output {
            Some(path) => {
                fs::copy(&run.body, path)
                    .with_context(|| format!("cannot write {}", path.display()))?;
            }
            None => {
                let mut stdout = std::io::stdout().lock();
                std::io::copy(&mut fs::File::open(&run.body)?, &mut stdout)?;
                stdout.flush()?;
            }
        }
        Ok(())
    }
}

fn exit(code: i32) -> ExitCode {
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

fn replay_stderr(run: &Run) {
    let _ = std::io::stderr().write_all(&run.stderr);
}

pub fn run(
    store: &mut Store,
    credential: &str,
    max_cost: Option<u64>,
    args: &[OsString],
    out: &Output,
) -> Result<ExitCode> {
    let credential = store.credential(credential)?;
    let request = SavedRequest::parse(args)?;
    let scratch = Scratch::new()?;
    let first = http::curl(
        &scratch,
        "challenge",
        &request.argv(&scratch, "challenge", None)?,
    )?;
    let spend_challenge = match first.head.as_ref().filter(|h| h.status == 401) {
        Some(head) => head.spend_challenge(Some(request.url()))?,
        None => None,
    };
    let Some(sc) = spend_challenge else {
        // Not a MOLE spend challenge: this was the response. Never send it twice.
        replay_stderr(&first);
        if first.head.is_some() {
            request.deliver(&first)?;
        }
        return Ok(exit(first.exit));
    };
    let cost = sc.spend();
    if let Some(max) = max_cost
        && cost > max
    {
        bail!("server asks for {cost} credits, above --max-cost {max}; nothing was spent");
    }
    if cost > credential.balance {
        bail!(
            "credential `{}` has {} credits; this request costs {cost}\nhint: run `guac credential issue` for a fresh credential",
            credential.name,
            credential.balance
        );
    }
    if credential.balance.checked_add(sc.max_top_up()).is_none() {
        bail!(
            "credential `{}` lacks balance headroom for max-top-up {}; nothing was spent",
            credential.name,
            sc.max_top_up()
        );
    }
    let config = credential.directory.config()?;
    let cred_challenge = sc.to_credential_challenge(&config).map_err(|e| match e {
        guac::Error::Mismatch => anyhow::anyhow!(
            "this server does not accept credential `{}` (different Moderator origin); nothing was spent",
            credential.name
        ),
        error => anyhow::anyhow!("cannot build challenge: {error}; nothing was spent"),
    })?;
    let token = guac::Credential::from_storage_bytes(&credential.secret, &config)?;
    let pending = token.present(&cred_challenge).map_err(|e| match e.error {
        guac::Error::Mismatch => anyhow::anyhow!(
            "this server does not accept credential `{}` (different Moderator context); nothing was spent",
            credential.name
        ),
        error => anyhow::anyhow!("cannot present credential: {error}; nothing was spent"),
    })?;
    let row = PendingRow {
        id: hex_id("op")?,
        record: Pending::Presentation {
            credential: credential.name.clone(),
            moderator: credential.moderator.clone(),
            directory: credential.directory.clone(),
            cost,
            spend_challenge_header: sc.to_string(),
            stage: PresentationStage::Present,
            request: Box::new(request),
        },
        secret: pending.to_storage_bytes(),
        created_at: store::now(),
    };
    store
        .transition(
            Some(Take::Credential(&credential)),
            Some(Put::Pending(&row)),
        )
        .context("cannot save the pending presentation; nothing was sent")?;
    out.progress(&format!(
        "Spending {cost} credit(s) from `{}`…",
        credential.name
    ));
    send(store, row, out)
}

enum SettlementStep {
    /// Moderator settled immediately and returned the spend receipt; credential
    /// update is already saved in local storage.
    Immediate { receipt: Vec<u8> },
    /// Moderator recovered an already-accepted presentation (HTTP 409).
    Recovered,
    /// Moderator held the presentation; need to send the Origin request then `/finalize`.
    Origin { receipt: Vec<u8> },
    /// Origin already completed; need to POST `body` directly to `/finalize`.
    Finalize { body: Vec<u8> },
}

fn present_to_moderator(
    store: &mut Store,
    row: &mut PendingRow,
    out: &Output,
) -> std::result::Result<SettlementStep, ExchangeError> {
    let Pending::Presentation {
        directory,
        spend_challenge_header,
        stage,
        request,
        ..
    } = &row.record
    else {
        return Err(ExchangeError::Held(anyhow::anyhow!(
            "`{}` is not a presentation",
            row.id
        )));
    };
    match stage {
        PresentationStage::Origin { receipt } => {
            return Ok(SettlementStep::Origin {
                receipt: receipt.clone(),
            });
        }
        PresentationStage::Finalize { body } => {
            return Ok(SettlementStep::Finalize { body: body.clone() });
        }
        PresentationStage::Present => {}
    }
    let config = directory.config().map_err(ExchangeError::Held)?;
    let pending = PendingPresentation::from_storage_bytes(&row.secret, &config)
        .map_err(|e| ExchangeError::Held(e.into()))?;
    let sc = SpendChallenge::parse(spend_challenge_header, Some(request.url()))
        .map_err(|e| ExchangeError::Held(e.into()))?;
    let payload = serde_json::to_vec(&json!({
        "origin": request.url().origin().ascii_serialization(),
        "spend": sc.spend(),
        "max_top_up": sc.max_top_up(),
        "spend_context": http::encode(sc.spend_context()),
        "presentation": http::encode(&pending.presentation().to_bytes()),
    }))
    .map_err(|e| ExchangeError::Held(e.into()))?;
    let response = http::request(
        "POST",
        &directory.present_uri,
        directory.access,
        &[
            format!("Content-Type: {}", guac::http::PRESENTATION_AND_UPDATE),
            format!("Accept: {}", guac::http::RECEIPT_AND_UPDATE),
        ],
        Some(&payload),
    )
    .map_err(ExchangeError::Held)?;
    if is_terminal_rejection(response.head.status) {
        return Err(discard_pending(
            store,
            &row.id,
            anyhow::anyhow!(
                "Moderator rejected presentation (HTTP {}): {}",
                response.head.status,
                String::from_utf8_lossy(&response.body).trim()
            ),
        ));
    }
    if !matches!(response.head.status, 200 | 409) {
        return Err(ExchangeError::Held(anyhow::anyhow!(
            "Moderator refused presentation (HTTP {}): {}",
            response.head.status,
            String::from_utf8_lossy(&response.body).trim()
        )));
    }
    guac::http::check_content_type(
        response.head.first("content-type").unwrap_or(""),
        guac::http::RECEIPT_AND_UPDATE,
    )
    .context("Moderator /present answered with the wrong media type")
    .map_err(ExchangeError::Held)?;
    let value: Value = serde_json::from_slice(&response.body)
        .context("Moderator /present did not return JSON")
        .map_err(ExchangeError::Held)?;
    let update = value
        .get("update")
        .and_then(Value::as_str)
        .map(|s| {
            let bytes = http::decode(s).context("malformed `update` in Moderator response")?;
            Ok::<_, anyhow::Error>(CredentialUpdate::from_bytes(&bytes)?)
        })
        .transpose()
        .map_err(ExchangeError::Held)?;
    if response.head.status == 409 {
        let update = update
            .context("Moderator returned HTTP 409 without a credential update")
            .map_err(ExchangeError::Held)?;
        store_update(store, row, &update, out).map_err(ExchangeError::Held)?;
        return Ok(SettlementStep::Recovered);
    }
    let receipt = value
        .get("receipt")
        .and_then(Value::as_str)
        .and_then(http::decode)
        .filter(|b| !b.is_empty())
        .context("Moderator /present omitted a valid `receipt`")
        .map_err(ExchangeError::Held)?;
    if let Some(update) = update {
        // Save the updated credential immediately so credits are never stranded
        // if the subsequent Origin request drops.
        store_update(store, row, &update, out).map_err(ExchangeError::Held)?;
        Ok(SettlementStep::Immediate { receipt })
    } else {
        save_stage(
            store,
            row,
            PresentationStage::Origin {
                receipt: receipt.clone(),
            },
        )?;
        Ok(SettlementStep::Origin { receipt })
    }
}

fn save_stage(
    store: &mut Store,
    row: &mut PendingRow,
    next: PresentationStage,
) -> std::result::Result<(), ExchangeError> {
    let mut updated = row.record.clone();
    if let Pending::Presentation { stage, .. } = &mut updated {
        *stage = next;
    }
    store
        .update_pending_record(&row.id, &row.record, &updated)
        .map_err(ExchangeError::Held)?;
    row.record = updated;
    Ok(())
}

/// Sends a saved presentation request and settles the credential update.
pub fn send(store: &mut Store, mut row: PendingRow, out: &Output) -> Result<ExitCode> {
    let Pending::Presentation { request, .. } = &row.record else {
        bail!("`{}` is not a presentation", row.id);
    };
    let request = request.clone();
    let scratch = Scratch::new()?;
    let step = present_to_moderator(store, &mut row, out);
    let step = unwrap_exchange(&row.id, step)?;
    match step {
        SettlementStep::Recovered => {
            out.notice("Recovered the credential update of an already-accepted request. The operation was not repeated; its original response is unavailable.");
            Ok(ExitCode::SUCCESS)
        }
        SettlementStep::Immediate { receipt } => {
            let header = SpendReceipt::new(receipt)?.to_string();
            let run = http::curl(
                &scratch,
                "request",
                &request.argv(&scratch, "request", Some(&header))?,
            )?;
            replay_stderr(&run);
            if run.head.is_some() {
                request.deliver(&run).context(
                    "the credential update was saved, but the response could not be delivered",
                )?;
            } else {
                out.notice(
                    "The credential update was already saved, but the Origin request did not return a response.",
                );
            }
            Ok(exit(run.exit))
        }
        SettlementStep::Origin { receipt } => {
            let run = run_origin_and_finalize(store, &mut row, &scratch, &receipt, out);
            let run = unwrap_exchange(&row.id, run)?;
            request.deliver(&run).context(
                "the credential update was saved, but the response could not be delivered",
            )?;
            Ok(exit(run.exit))
        }
        SettlementStep::Finalize { body } => {
            unwrap_exchange(&row.id, post_finalize(store, &row, &body, out))?;
            out.notice("Settled the credential update of an already-completed request. The operation was not repeated; its original response is unavailable.");
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn run_origin_and_finalize(
    store: &mut Store,
    row: &mut PendingRow,
    scratch: &Scratch,
    receipt: &[u8],
    out: &Output,
) -> std::result::Result<Run, ExchangeError> {
    let Pending::Presentation { request, .. } = &row.record else {
        return Err(ExchangeError::Held(anyhow::anyhow!(
            "`{}` is not a presentation",
            row.id
        )));
    };
    let header = SpendReceipt::new(receipt.to_vec())
        .map_err(|e| ExchangeError::Held(e.into()))?
        .to_string();
    let argv = request
        .argv(scratch, "request", Some(&header))
        .map_err(ExchangeError::Held)?;
    let run = http::curl(scratch, "request", &argv).map_err(ExchangeError::Held)?;
    replay_stderr(&run);
    let Some(head) = &run.head else {
        return Err(ExchangeError::Held(anyhow::anyhow!(
            "no response from the server"
        )));
    };
    let refund_context = match head.mole_update().map_err(ExchangeError::Held)? {
        Some(update_hdr) => {
            if update_hdr.receipt() != receipt {
                return Err(ExchangeError::Held(anyhow::anyhow!(
                    "Mole-Update receipt does not match presented receipt"
                )));
            }
            Some(update_hdr.refund_context().to_vec())
        }
        None => None,
    };
    let mut body = json!({ "receipt": http::encode(receipt) });
    if let Some(ctx) = refund_context {
        body["refund_context"] = json!(http::encode(&ctx));
    }
    let body_bytes = serde_json::to_vec(&body).map_err(|e| ExchangeError::Held(e.into()))?;
    // Persist the exact /finalize body (including refund_context) before sending,
    // so retries never re-send the Origin request or lose the refund context.
    save_stage(
        store,
        row,
        PresentationStage::Finalize {
            body: body_bytes.clone(),
        },
    )?;
    post_finalize(store, row, &body_bytes, out)?;
    Ok(run)
}

fn post_finalize(
    store: &mut Store,
    row: &PendingRow,
    body_bytes: &[u8],
    out: &Output,
) -> std::result::Result<(), ExchangeError> {
    let Pending::Presentation { directory, .. } = &row.record else {
        return Err(ExchangeError::Held(anyhow::anyhow!(
            "`{}` is not a presentation",
            row.id
        )));
    };
    let finalize_uri = directory
        .finalize_uri
        .as_ref()
        .context("Moderator did not publish a finalize URI for delayed settlement")
        .map_err(ExchangeError::Held)?;
    let response = http::request(
        "POST",
        finalize_uri,
        directory.access,
        &[
            format!("Content-Type: {}", guac::http::FINALIZE),
            format!("Accept: {}", guac::http::UPDATE),
        ],
        Some(body_bytes),
    )
    .map_err(ExchangeError::Held)?;
    if is_terminal_rejection(response.head.status) {
        return Err(discard_pending(
            store,
            &row.id,
            anyhow::anyhow!(
                "Moderator /finalize rejected presentation (HTTP {}): {}",
                response.head.status,
                String::from_utf8_lossy(&response.body).trim()
            ),
        ));
    }
    if response.head.status != 200 {
        return Err(ExchangeError::Held(anyhow::anyhow!(
            "Moderator /finalize failed (HTTP {}): {}",
            response.head.status,
            String::from_utf8_lossy(&response.body).trim()
        )));
    }
    guac::http::check_content_type(
        response.head.first("content-type").unwrap_or(""),
        guac::http::UPDATE,
    )
    .context("Moderator /finalize answered with the wrong media type")
    .map_err(ExchangeError::Held)?;
    let update =
        CredentialUpdate::from_bytes(&response.body).map_err(|e| ExchangeError::Held(e.into()))?;
    store_update(store, row, &update, out).map_err(ExchangeError::Held)?;
    Ok(())
}

/// Recovers the recorded update without repeating the protected Origin request.
pub fn recover(store: &mut Store, id: &str, out: &Output) -> Result<()> {
    let row = store.pending(id)?;
    let Pending::Presentation { directory, .. } = &row.record else {
        bail!("`{id}` is not a presentation; only presentations can be recovered");
    };
    let pending = PendingPresentation::from_storage_bytes(&row.secret, &directory.config()?)?;
    let recovery_uri = directory
        .finalize_uri
        .as_ref()
        .context("Moderator does not advertise a finalize_url for recovery")?;
    let body = serde_json::to_vec(&json!({
        "recovery": http::encode(&pending.recovery_handle().to_bytes()),
    }))?;
    let response = http::request(
        "POST",
        recovery_uri,
        directory.access,
        &[
            format!("Content-Type: {}", guac::http::FINALIZE),
            format!("Accept: {}", guac::http::UPDATE),
        ],
        Some(&body),
    )
    .map_err(|e| held(id, e))?;
    match response.head.status {
        200 => {
            guac::http::check_content_type(
                response.head.first("content-type").unwrap_or(""),
                guac::http::UPDATE,
            )
            .context("Moderator recovery answered with the wrong media type")
            .map_err(|e| held(id, e))?;
            let update =
                CredentialUpdate::from_bytes(&response.body).map_err(|e| held(id, e.into()))?;
            store_update(store, &row, &update, out).map_err(|e| held(id, e))
        }
        404 => Err(held(
            id,
            anyhow::anyhow!(
                "the Moderator has no recoverable result: the request was not accepted, is still held, or recovery expired"
            ),
        )),
        status => Err(held(
            id,
            anyhow::anyhow!("unexpected recovery response (HTTP {status})"),
        )),
    }
}

/// Settles the pending presentation with `update`.
fn store_update(
    store: &mut Store,
    row: &PendingRow,
    update: &CredentialUpdate,
    out: &Output,
) -> Result<()> {
    let Pending::Presentation {
        credential,
        moderator,
        directory,
        ..
    } = &row.record
    else {
        bail!("`{}` is not a presentation", row.id);
    };
    let pending = PendingPresentation::from_storage_bytes(&row.secret, &directory.config()?)?;
    match pending.finalize(update) {
        Ok(CredentialOutcome::Replaced(token)) => {
            let next = Credential {
                name: credential.clone(),
                moderator: moderator.clone(),
                directory: directory.clone(),
                secret: token.to_storage_bytes(),
                balance: token.balance(),
                created_at: store::now(),
            };
            store.transition(Some(Take::Pending(&row.id)), Some(Put::Credential(&next)))?;
            out.progress(&format!("`{credential}` has {} credits left", next.balance));
        }
        Ok(CredentialOutcome::Consumed) => {
            store.transition(Some(Take::Pending(&row.id)), None)?;
            out.notice(&format!(
                "The server ended credential `{credential}`; no credits left"
            ));
        }
        Err(e) => bail!("invalid credential update: {}", e.error),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<SavedRequest> {
        SavedRequest::parse(&args.iter().map(OsString::from).collect::<Vec<_>>())
    }

    #[test]
    fn accepts_the_subset_and_rejects_the_rest() {
        let request = parse(&[
            "-sSfXPOST",
            "-H",
            "Content-Type: application/json",
            "--data-raw",
            "{}",
            "-o",
            "out",
            "https://a.example/x",
        ])
        .unwrap();
        assert_eq!(
            request.output,
            Some(std::env::current_dir().unwrap().join("out"))
        );
        assert!(
            parse(&["-o", "-", "https://a.example/"])
                .unwrap()
                .output
                .is_none()
        );
        for bad in [
            &["-L", "https://a.example/"][..],
            &["--location", "https://a.example/"],
            &["--retry", "3", "https://a.example/"],
            &["-v", "https://a.example/"],
            &["https://a.example/", "https://b.example/"],
            &["-H", "authorization: Basic x", "https://a.example/"],
            &[
                "-H",
                "Mole-Spend-Receipt: receipt=:AA==:",
                "https://a.example/",
            ],
            &["http://a.example/"],
            &["--request=POST", "https://a.example/"],
            &["-o", "a", "-o", "b", "https://a.example/"],
            &[],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn snapshots_files_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("body");
        fs::write(&path, b"first").unwrap();
        let request = parse(&[
            "--data-binary",
            &format!("@{}", path.display()),
            "https://a.example/",
        ])
        .unwrap();
        fs::write(&path, b"changed").unwrap();
        assert_eq!(request.snapshots[0].0, b"first");
    }
}
