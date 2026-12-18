//! End to end: the `guac` binary and system curl against an in-process Anchor
//! and Moderator speaking the MOLE v2 HTTP carriage.

use std::{
    collections::{HashMap, HashSet},
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    num::NonZeroU16,
    path::Path,
    process::{Command, Output, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use guac::{
    Anchor, AnchorSet, EndorsementPolicy, Moderator, PresentationOutcome, UpdatePolicy,
    http::{self as mole, MoleUpdate, SpendChallenge, SpendReceipt},
    protocol::{
        CredentialPresentation, CredentialRequest, EndorsementRequest, NO_ENDORSEMENT,
        RecoveryHandle, VOLE_IHAT,
    },
    storage::MemoryStore,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

const COST: u64 = 2;

struct Server {
    origin: String,
    anchor: Anchor,
    retiring_moderator: Moderator,
    moderator: Moderator,
    store: MemoryStore,
    /// Authorization code -> (S256 challenge, redirect URI).
    codes: Mutex<HashMap<String, (String, String)>>,
    /// One-time spend receipts accepted by `/counter`.
    valid_receipts: Mutex<HashSet<Vec<u8>>>,
    /// Held spend receipts -> RecoveryHandle for `/moderator/finalize`.
    held_receipts: Mutex<HashMap<Vec<u8>, RecoveryHandle>>,
    approval: bool,
    delayed: AtomicBool,
    counter: AtomicU64,
    plain_hits: AtomicU64,
    lose_next: AtomicBool,
    fail_next_finalize_before_commit: AtomicBool,
    rate_limit_next_present: AtomicBool,
    reject_next_present: AtomicBool,
    slow: AtomicBool,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct Request {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn read_request(stream: &mut TcpStream) -> Option<Request> {
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let mut parts = line.split_whitespace();
    let (method, path) = (parts.next()?.to_owned(), parts.next()?.to_owned());
    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).ok()?;
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':')?;
        headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
    }
    let length = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0; length];
    reader.read_exact(&mut body).ok()?;
    Some(Request {
        method,
        path,
        headers,
        body,
    })
}

fn param(header: &str, name: &str) -> Option<String> {
    header.split(',').find_map(|part| {
        let (k, v) = part.trim().split_once('=')?;
        let k = k.rsplit(' ').next()?;
        (k.eq_ignore_ascii_case(name)).then(|| v.trim_matches('"').to_owned())
    })
}

type Reply = (u16, Vec<(String, String)>, Vec<u8>);

fn reply(status: u16, headers: &[(&str, String)], body: impl Into<Vec<u8>>) -> Reply {
    (
        status,
        headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect(),
        body.into(),
    )
}

fn rand_bytes(n: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; n];
    getrandom::fill(&mut bytes).unwrap();
    bytes
}

impl Server {
    fn handle(&self, request: Request) -> Option<Reply> {
        let path = request.path.split('?').next().unwrap_or_default();
        Some(match (request.method.as_str(), path) {
            ("GET", "/anchor/config") => {
                let config = self.anchor.configuration();
                let mut value = json!({
                    "grant_url": "/anchor/grant",
                    "type": 0x7014,
                    "public_key": B64.encode(config.public_key()),
                    "issuance_context": B64.encode(config.issuance_context()),
                    "unknown-member": true,
                });
                if self.approval {
                    value["authorization_uri"] = "/approve?anchor=test".into();
                }
                reply(200, &[], value.to_string())
            }
            ("POST", "/anchor/grant") => {
                mole::check_content_type(
                    request.headers.get("content-type")?,
                    mole::ENDORSEMENT_REQUEST,
                )
                .ok()?;
                if self.approval {
                    let header = request.headers.get("guac-authorization")?;
                    let code = param(header, "code")?;
                    let verifier = param(header, "verifier")?;
                    let (challenge, redirect) = self.codes.lock().unwrap().remove(&code)?;
                    if B64.encode(Sha256::digest(verifier.as_bytes())) != challenge
                        || param(header, "redirect-uri")? != redirect
                    {
                        return Some(reply(403, &[], "bad authorization"));
                    }
                }
                let message = EndorsementRequest::from_bytes(&request.body).ok()?;
                let response = self.anchor.issue(&message).ok()?;
                reply(
                    200,
                    &[("Content-Type", mole::ENDORSEMENT_RESPONSE.into())],
                    response.to_bytes(),
                )
            }
            ("GET", "/moderator/config") => {
                let retiring = self.retiring_moderator.configuration();
                let c = self.moderator.configuration();
                let anchor = self.anchor.configuration();
                reply(
                    200,
                    &[("Content-Type", mole::MODERATOR_CONFIGURATION.into())],
                    json!({
                        "issue_url": c.endpoint().as_str(),
                        "present_url": format!("{}/moderator/present", self.origin),
                        "finalize_url": format!("{}/moderator/finalize", self.origin),
                        "credential_keys": [
                            { "credential_type": 0x7015, "ciphersuite": "unknown" },
                            {
                                "credential_type": 0x7015,
                                "ciphersuite": "FAEST-EM-128F-UOV-IP",
                                "public_key": B64.encode(retiring.public_key()),
                                "credential_context": B64.encode(retiring.credential_context()),
                                "initial_balance": retiring.initial_balance(),
                                "result_retention": 60,
                                "issuance": false
                            },
                            {
                                "credential_type": 0x7015,
                                "ciphersuite": "FAEST-EM-128F-UOV-IP",
                                "public_key": B64.encode(c.public_key()),
                                "credential_context": B64.encode(c.credential_context()),
                                "initial_balance": c.initial_balance(),
                                "result_retention": 60,
                                "issuance": true
                            },
                        ],
                        "endorsements": [
                            { "type": 99 },
                            {
                                "type": 0x7014,
                                "issuance_context": B64.encode(anchor.issuance_context()),
                                "presentation_limit": 2,
                                "anchors": [
                                    {
                                        "public_key": B64.encode(anchor.public_key()),
                                        "grant_url": format!("{}/anchor/grant", self.origin),
                                    }
                                ]
                            },
                        ],
                    })
                    .to_string(),
                )
            }
            ("POST", "/moderator/issue") => {
                mole::check_content_type(
                    request.headers.get("content-type")?,
                    mole::ISSUANCE_REQUEST,
                )
                .ok()?;
                let value: Value = serde_json::from_slice(&request.body).ok()?;
                let token = B64.decode(value.get("token")?.as_str()?).ok()?;
                let issuance = B64.decode(value.get("issuance_request")?.as_str()?).ok()?;
                let endorsement_type = if token.is_empty() {
                    NO_ENDORSEMENT
                } else {
                    VOLE_IHAT
                };
                let cred_req =
                    CredentialRequest::from_parts(endorsement_type, &token, &issuance).ok()?;
                match self.moderator.issue(&self.store, &cred_req, now()) {
                    Ok(outcome) => reply(
                        200,
                        &[
                            ("Content-Type", mole::ISSUANCE_RESPONSE.into()),
                            ("Cache-Control", "no-store".into()),
                        ],
                        outcome.into_response().to_bytes(),
                    ),
                    Err(e) => reply(422, &[], format!("{e}")),
                }
            }
            ("POST", "/moderator/present") => {
                mole::check_content_type(
                    request.headers.get("content-type")?,
                    mole::PRESENTATION_AND_UPDATE,
                )
                .ok()?;
                if self.rate_limit_next_present.swap(false, Ordering::SeqCst) {
                    return Some(reply(429, &[], "rate limited"));
                }
                if self.reject_next_present.swap(false, Ordering::SeqCst) {
                    return Some(reply(422, &[], "rejected presentation"));
                }
                let value: Value = serde_json::from_slice(&request.body).ok()?;
                let spend = value.get("spend")?.as_u64()?;
                let max_top_up = value.get("max_top_up")?.as_u64()?;
                let pres_bytes = B64.decode(value.get("presentation")?.as_str()?).ok()?;
                let presentation = CredentialPresentation::from_bytes(&pres_bytes).ok()?;
                let binding = format!("POST {}/counter", self.origin);
                if self.slow.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(1500));
                }
                if self.delayed.load(Ordering::SeqCst) {
                    let (nullifier, _) = self
                        .moderator
                        .configuration()
                        .parse_presentation(&presentation)
                        .ok()?;
                    let handle = RecoveryHandle::new(
                        self.moderator.configuration().key_id(),
                        nullifier,
                        Sha256::digest(&pres_bytes).into(),
                    );
                    let outcome = self.moderator.hold(
                        &self.store,
                        &presentation,
                        spend,
                        max_top_up,
                        binding.as_bytes(),
                        now(),
                    );
                    match outcome {
                        Ok(PresentationOutcome::Accepted(None)) => {
                            let receipt = rand_bytes(16);
                            self.valid_receipts.lock().unwrap().insert(receipt.clone());
                            self.held_receipts
                                .lock()
                                .unwrap()
                                .insert(receipt.clone(), handle);
                            reply(
                                200,
                                &[("Content-Type", mole::RECEIPT_AND_UPDATE.into())],
                                json!({ "receipt": B64.encode(&receipt) }).to_string(),
                            )
                        }
                        Ok(PresentationOutcome::Recovered(Some(update))) => reply(
                            409,
                            &[("Content-Type", mole::RECEIPT_AND_UPDATE.into())],
                            json!({ "update": B64.encode(update.to_bytes()) }).to_string(),
                        ),
                        Ok(PresentationOutcome::Recovered(None)) => reply(
                            409,
                            &[("Content-Type", mole::RECEIPT_AND_UPDATE.into())],
                            json!({}).to_string(),
                        ),
                        _ => reply(422, &[], "invalid presentation"),
                    }
                } else {
                    let outcome = self.moderator.process(
                        &self.store,
                        &presentation,
                        spend,
                        max_top_up,
                        binding.as_bytes(),
                        UpdatePolicy::Refund(1),
                        now(),
                    );
                    match outcome {
                        Ok(PresentationOutcome::Accepted(Some(update))) => {
                            if self.lose_next.swap(false, Ordering::SeqCst) {
                                return None; // Committed in store, response lost.
                            }
                            let receipt = rand_bytes(16);
                            self.valid_receipts.lock().unwrap().insert(receipt.clone());
                            reply(
                                200,
                                &[("Content-Type", mole::RECEIPT_AND_UPDATE.into())],
                                json!({
                                    "receipt": B64.encode(&receipt),
                                    "update": B64.encode(update.to_bytes()),
                                })
                                .to_string(),
                            )
                        }
                        Ok(PresentationOutcome::Recovered(Some(update))) => reply(
                            409,
                            &[("Content-Type", mole::RECEIPT_AND_UPDATE.into())],
                            json!({ "update": B64.encode(update.to_bytes()) }).to_string(),
                        ),
                        _ => reply(422, &[], "invalid presentation"),
                    }
                }
            }
            ("POST", "/moderator/finalize") => {
                mole::check_content_type(request.headers.get("content-type")?, mole::FINALIZE)
                    .ok()?;
                let value: Value = serde_json::from_slice(&request.body).ok()?;
                if let Some(recovery_b64) = value.get("recovery").and_then(Value::as_str) {
                    let handle_bytes = B64.decode(recovery_b64).ok()?;
                    let handle = RecoveryHandle::from_bytes(&handle_bytes).ok()?;
                    return Some(match self.moderator.recover(&self.store, &handle, now()) {
                        Ok(Some(update)) => reply(
                            200,
                            &[
                                ("Content-Type", mole::UPDATE.into()),
                                ("Cache-Control", "no-store".into()),
                            ],
                            update.to_bytes(),
                        ),
                        _ => reply(404, &[], ""),
                    });
                }
                let receipt = B64.decode(value.get("receipt")?.as_str()?).ok()?;
                let refund_context = value
                    .get("refund_context")
                    .and_then(Value::as_str)
                    .and_then(|s| B64.decode(s).ok());
                let handle = *self.held_receipts.lock().unwrap().get(&receipt)?;
                let refund = if refund_context.as_deref() == Some(b"refund=1") {
                    1
                } else {
                    0
                };
                if self
                    .fail_next_finalize_before_commit
                    .swap(false, Ordering::SeqCst)
                {
                    return Some(reply(503, &[], "temporary finalize failure"));
                }
                let update = self
                    .moderator
                    .finalize_held(&self.store, &handle, UpdatePolicy::Refund(refund), now())
                    .ok()?;
                if self.lose_next.swap(false, Ordering::SeqCst) {
                    return None; // Settled in store, response lost.
                }
                reply(
                    200,
                    &[
                        ("Content-Type", mole::UPDATE.into()),
                        ("Cache-Control", "no-store".into()),
                    ],
                    update.to_bytes(),
                )
            }
            ("POST", "/counter") => {
                let binding = format!("POST {}/counter", self.origin);
                let fresh = || {
                    let cc = self
                        .moderator
                        .challenge(COST, 0, binding.as_bytes(), now())
                        .unwrap();
                    let sc = SpendChallenge::new(
                        self.moderator.configuration().endpoint().clone(),
                        Url::parse(&format!("{}/counter", self.origin)).unwrap(),
                        cc.spend(),
                        cc.max_top_up(),
                        cc.spend_context().to_vec(),
                    )
                    .unwrap();
                    reply(
                        401,
                        &[
                            ("WWW-Authenticate", "Mole 0".into()),
                            ("Mole-Spend-Challenge", sc.to_string()),
                        ],
                        "{\"error\":\"pay\"}",
                    )
                };
                let Some(raw) = request.headers.get("mole-spend-receipt") else {
                    return Some(fresh());
                };
                let Ok(sr) = SpendReceipt::parse(raw) else {
                    return Some(fresh());
                };
                if !self.valid_receipts.lock().unwrap().remove(sr.receipt()) {
                    return Some(fresh());
                }
                assert_eq!(
                    request.body, b"payload",
                    "the saved body must be replayed unchanged"
                );
                let count = self.counter.fetch_add(1, Ordering::SeqCst) + 1;
                let mut headers = vec![("Cache-Control", "no-store".into())];
                if self.delayed.load(Ordering::SeqCst) {
                    let update_hdr =
                        MoleUpdate::new(sr.receipt().to_vec(), b"refund=1".to_vec()).unwrap();
                    headers.push(("Mole-Update", update_hdr.to_string()));
                }
                reply(200, &headers, format!("{{\"counter\":{count}}}"))
            }
            ("GET", "/plain") => {
                self.plain_hits.fetch_add(1, Ordering::SeqCst);
                reply(200, &[], "hello")
            }
            _ => reply(404, &[], "not found"),
        })
    }
}

fn serve(approval: bool) -> Arc<Server> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let anchor = Anchor::generate(*b"epoch 2026-10-06                ").unwrap();
    let set = AnchorSet::new(
        &[anchor.configuration().clone()],
        NonZeroU16::new(2).unwrap(),
    )
    .unwrap();
    let retiring_moderator = Moderator::generate(
        &format!("{origin}/moderator/issue"),
        b"retiring".to_vec(),
        8,
        EndorsementPolicy::Required(set.clone()),
        60,
    )
    .unwrap();
    let moderator = Moderator::generate(
        &format!("{origin}/moderator/issue"),
        b"test".to_vec(),
        8,
        EndorsementPolicy::Required(set),
        60,
    )
    .unwrap();
    let server = Arc::new(Server {
        origin,
        anchor,
        retiring_moderator,
        moderator,
        store: MemoryStore::default(),
        codes: Mutex::default(),
        valid_receipts: Mutex::default(),
        held_receipts: Mutex::default(),
        approval,
        delayed: AtomicBool::new(false),
        counter: AtomicU64::new(0),
        plain_hits: AtomicU64::new(0),
        lose_next: AtomicBool::new(false),
        fail_next_finalize_before_commit: AtomicBool::new(false),
        rate_limit_next_present: AtomicBool::new(false),
        reject_next_present: AtomicBool::new(false),
        slow: AtomicBool::new(false),
    });
    let shared = Arc::clone(&server);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let server = Arc::clone(&shared);
            std::thread::spawn(move || {
                let Some(request) = read_request(&mut stream) else {
                    return;
                };
                let Some((status, headers, body)) = server.handle(request) else {
                    return;
                };
                let mut head = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
                for (k, v) in headers {
                    head.push_str(&format!("{k}: {v}\r\n"));
                }
                head.push_str("\r\n");
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&body);
            });
        }
    });
    server
}

fn guac(home: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_guac"));
    command
        .env("GUAC_HOME", home)
        .args(args)
        .stdin(Stdio::null());
    command
}

fn ok(home: &Path, args: &[&str]) -> String {
    let output = guac(home, args).output().unwrap();
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn run(home: &Path, args: &[&str]) -> Output {
    guac(home, args).output().unwrap()
}

#[cfg(unix)]
#[test]
fn non_utf8_state_path_keeps_database_private() {
    use std::os::unix::{ffi::OsStrExt, fs::PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join(std::ffi::OsStr::from_bytes(b"state-\xff"));
    std::fs::create_dir(&home).unwrap();
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o755)).unwrap();
    let legacy = home.join("guac.sqlite3");
    std::fs::write(&legacy, b"legacy-db").unwrap();
    let database = home.join("guac-v2.sqlite3");
    std::fs::write(&database, []).unwrap();
    std::fs::set_permissions(&database, std::fs::Permissions::from_mode(0o644)).unwrap();
    ok(&home, &["status"]);
    assert_eq!(
        std::fs::metadata(database).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(std::fs::read(legacy).unwrap(), b"legacy-db");
}

fn balance(home: &Path, name: &str) -> u64 {
    let value: Value =
        serde_json::from_str(&ok(home, &["--json", "credential", "show", name])).unwrap();
    value["balance"].as_u64().unwrap()
}

/// Requests an endorsement, playing the browser for approval-gated Anchors.
fn endorse(home: &Path, server: &Server) -> String {
    let mut child = guac(
        home,
        &["endorsement", "request", "--anchor", "a", "--no-browser"],
    )
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();
    if server.approval {
        let mut stderr = BufReader::new(child.stderr.take().unwrap());
        let url = loop {
            let mut line = String::new();
            assert_ne!(
                stderr.read_line(&mut line).unwrap(),
                0,
                "no approval URL printed"
            );
            if let Some(url) = line
                .trim()
                .strip_prefix(&format!("{}/approve?", server.origin))
            {
                break url.to_owned();
            }
        };
        let query: HashMap<String, String> = url::form_urlencoded::parse(url.as_bytes())
            .into_owned()
            .collect();
        assert_eq!(query["code_challenge_method"], "S256");
        assert_eq!(query["anchor"], "test");
        let redirect = query["redirect_uri"].clone();
        // A request with the wrong state is ignored, not fatal.
        let wrong = Command::new("curl")
            .args([
                "-s",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                &format!("{redirect}?code=x&state=wrong"),
            ])
            .output()
            .unwrap();
        assert_eq!(wrong.stdout, b"400");
        server.codes.lock().unwrap().insert(
            "approved-code".into(),
            (query["code_challenge"].clone(), redirect.clone()),
        );
        let done = Command::new("curl")
            .args([
                "-s",
                &format!("{redirect}?code=approved-code&state={}", query["state"]),
            ])
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&done.stdout).contains("Approved"));
        std::thread::spawn(move || std::io::copy(&mut stderr, &mut std::io::sink()));
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

#[test]
fn endorse_issue_spend_recover() {
    let server = serve(true);
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let origin = &server.origin;
    ok(
        home,
        &["anchor", "add", "a", &format!("{origin}/anchor/config")],
    );
    ok(
        home,
        &[
            "moderator",
            "add",
            "m",
            &format!("{origin}/moderator/config"),
        ],
    );
    assert!(
        !run(
            home,
            &["anchor", "add", "a", &format!("{origin}/anchor/config")]
        )
        .status
        .success()
    );

    // Required endorsement is enforced before any redemption.
    let missing = run(home, &["credential", "issue", "--moderator", "m"]);
    assert!(String::from_utf8_lossy(&missing.stderr).contains("requires an Anchor endorsement"));

    let id = endorse(home, &server);
    assert!(id.starts_with("end_"), "{id}");
    assert_eq!(
        ok(
            home,
            &[
                "credential",
                "issue",
                "--moderator",
                "m",
                "--endorsement",
                &id,
                "--as",
                "c"
            ]
        )
        .trim(),
        "c: 8 credits"
    );

    // Multi-use endorsement stays saved and can issue a second credential (presentation_limit = 2).
    assert!(
        run(home, &["endorsement", "show", &id]).status.success(),
        "multi-use endorsement stays stored after issuance"
    );
    assert_eq!(
        ok(
            home,
            &[
                "credential",
                "issue",
                "--moderator",
                "m",
                "--endorsement",
                &id,
                "--as",
                "c2"
            ]
        )
        .trim(),
        "c2: 8 credits"
    );
    // Exhausted after presentation_limit = 2.
    let exhausted = run(
        home,
        &[
            "credential",
            "issue",
            "--moderator",
            "m",
            "--endorsement",
            &id,
            "--as",
            "c3",
        ],
    );
    assert!(!exhausted.status.success());
    assert!(String::from_utf8_lossy(&exhausted.stderr).contains("no remaining presentations"));

    let body = home.join("body");
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let cwd = home.join(std::ffi::OsStr::from_bytes(b"cwd-\xff"));
        std::fs::create_dir(&cwd).unwrap();
        let output = guac(
            home,
            &[
                "curl",
                "--credential",
                "c",
                "--",
                "--cacert",
                "ca.pem",
                origin,
            ],
        )
        .current_dir(cwd)
        .output()
        .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("absolute CA path must be UTF-8"));
    }
    std::fs::write(&body, "payload").unwrap();
    let data = format!("@{}", body.display());
    let counter = format!("{origin}/counter");
    let spend = [
        "curl",
        "-c",
        "c",
        "--",
        "-X",
        "POST",
        "--data-binary",
        &data,
        &counter,
    ];
    // `--fail` still lets Guac read the 401 challenge headers.
    assert_eq!(
        ok(
            home,
            &[
                "curl",
                "-c",
                "c",
                "--",
                "-sSf",
                "-X",
                "POST",
                "--data-binary",
                &data,
                &counter
            ]
        ),
        "{\"counter\":1}"
    );
    assert_eq!(balance(home, "c"), 7);

    // Over budget: nothing is spent.
    let refused = run(
        home,
        &[
            "curl",
            "-c",
            "c",
            "--max-cost",
            "1",
            "--",
            "-X",
            "POST",
            "--data-binary",
            &data,
            &counter,
        ],
    );
    assert!(!refused.status.success());
    assert_eq!(balance(home, "c"), 7);

    // Unprotected responses are delivered once and spend nothing.
    assert_eq!(
        ok(home, &["curl", "-c", "c", "--", &format!("{origin}/plain")]),
        "hello"
    );
    assert_eq!(server.plain_hits.load(Ordering::SeqCst), 1);
    assert_eq!(balance(home, "c"), 7);

    // Lost `/present` response: credits stay pending; `pending retry` recovers via 409.
    server.lose_next.store(true, Ordering::SeqCst);
    let lost = run(home, &spend);
    assert_eq!(
        lost.status.code(),
        Some(75),
        "{}",
        String::from_utf8_lossy(&lost.stderr)
    );
    std::fs::write(&body, "changed after the fact").unwrap();
    let pending: Value = serde_json::from_str(&ok(home, &["--json", "pending", "list"])).unwrap();
    let op = pending[0]["id"].as_str().unwrap().to_owned();
    assert_eq!(pending[0]["kind"], "presentation");
    assert!(
        !run(home, &["credential", "show", "c"]).status.success(),
        "pending credential is not usable"
    );
    let retried = run(home, &["pending", "retry", &op]);
    assert!(
        retried.status.success(),
        "{}",
        String::from_utf8_lossy(&retried.stderr)
    );
    assert!(String::from_utf8_lossy(&retried.stderr).contains("original response is unavailable"));
    assert_eq!(server.counter.load(Ordering::SeqCst), 1);
    assert_eq!(balance(home, "c"), 6);
    std::fs::write(&body, "payload").unwrap();

    // Lost `/present` response, lookup-only recovery (`pending recover`): no request is resent.
    server.lose_next.store(true, Ordering::SeqCst);
    assert_eq!(run(home, &spend).status.code(), Some(75));
    let pending: Value = serde_json::from_str(&ok(home, &["--json", "pending", "list"])).unwrap();
    let op = pending[0]["id"].as_str().unwrap().to_owned();
    ok(home, &["pending", "recover", &op]);
    assert_eq!(server.counter.load(Ordering::SeqCst), 1);
    assert_eq!(balance(home, "c"), 5);

    // Two processes cannot spend one credential.
    server.slow.store(true, Ordering::SeqCst);
    let children: Vec<_> = (0..2)
        .map(|_| {
            guac(home, &spend)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    let results: Vec<Output> = children
        .into_iter()
        .map(|c| c.wait_with_output().unwrap())
        .collect();
    server.slow.store(false, Ordering::SeqCst);
    assert_eq!(
        results.iter().filter(|o| o.status.success()).count(),
        1,
        "{results:?}"
    );
    assert_eq!(server.counter.load(Ordering::SeqCst), 2);
    assert_eq!(balance(home, "c"), 4);

    // Delayed settlement: `/present` holds -> Origin returns `close_context` -> `/finalize` refunds 1.
    server.delayed.store(true, Ordering::SeqCst);
    assert_eq!(ok(home, &spend), "{\"counter\":3}");
    assert_eq!(balance(home, "c"), 3);

    // Delayed settlement with lost `/finalize` response -> recover via `pending recover`.
    server.lose_next.store(true, Ordering::SeqCst);
    assert_eq!(run(home, &spend).status.code(), Some(75));
    assert_eq!(server.counter.load(Ordering::SeqCst), 4);
    let pending: Value = serde_json::from_str(&ok(home, &["--json", "pending", "list"])).unwrap();
    let op = pending[0]["id"].as_str().unwrap().to_owned();
    ok(home, &["pending", "recover", &op]);
    assert_eq!(balance(home, "c"), 2);

    // Delayed settlement failing BEFORE `/finalize` commits: `pending retry` resends the
    // saved `/finalize` body (preserving refund_context) without re-hitting `/counter`.
    server
        .fail_next_finalize_before_commit
        .store(true, Ordering::SeqCst);
    assert_eq!(run(home, &spend).status.code(), Some(75));
    assert_eq!(server.counter.load(Ordering::SeqCst), 5);
    let pending: Value = serde_json::from_str(&ok(home, &["--json", "pending", "list"])).unwrap();
    let op = pending[0]["id"].as_str().unwrap().to_owned();
    let retried = run(home, &["pending", "retry", &op]);
    assert!(
        retried.status.success(),
        "{}",
        String::from_utf8_lossy(&retried.stderr)
    );
    assert_eq!(server.counter.load(Ordering::SeqCst), 5);
    assert_eq!(balance(home, "c"), 1);

    // Insufficient balance is rejected before spending.
    let insufficient = run(home, &spend);
    assert!(!insufficient.status.success());
    assert!(
        String::from_utf8_lossy(&insufficient.stderr)
            .contains("has 1 credits; this request costs 2")
    );
    assert_eq!(balance(home, "c"), 1);

    // Transient HTTP 429 on `/present` keeps the credential pending (exit 75), so retry succeeds.
    server.delayed.store(false, Ordering::SeqCst);
    server.rate_limit_next_present.store(true, Ordering::SeqCst);
    let spend_c2 = [
        "curl",
        "-c",
        "c2",
        "--",
        "-X",
        "POST",
        "--data-binary",
        &data,
        &counter,
    ];
    let limited = run(home, &spend_c2);
    assert_eq!(
        limited.status.code(),
        Some(75),
        "{}",
        String::from_utf8_lossy(&limited.stderr)
    );
    let pending: Value = serde_json::from_str(&ok(home, &["--json", "pending", "list"])).unwrap();
    let op = pending[0]["id"].as_str().unwrap().to_owned();
    assert_eq!(ok(home, &["pending", "retry", &op]), "{\"counter\":6}");
    assert_eq!(balance(home, "c2"), 7);

    // `endorsement show` prints compact key_id in human output and full key in JSON.
    let human_show = ok(home, &["endorsement", "show", &id]);
    assert!(human_show.contains("anchor key id:"));
    assert!(
        human_show.len() < 256,
        "human output too large: {}",
        human_show.len()
    );
    let json_show: Value =
        serde_json::from_str(&ok(home, &["--json", "endorsement", "show", &id])).unwrap();
    assert!(json_show["anchor_key_id"].as_str().is_some());
    assert!(json_show["anchor_key"].as_str().unwrap().len() > 60_000);

    // 422 rejection from `/present` discards the presented credential (exit 1, not 75).
    server.reject_next_present.store(true, Ordering::SeqCst);
    let rejected = run(home, &spend_c2);
    assert_eq!(
        rejected.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&rejected.stderr)
    );
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("422"));
    assert!(!run(home, &["credential", "show", "c2"]).status.success());

    let status: Value = serde_json::from_str(&ok(home, &["--json", "status"])).unwrap();
    assert_eq!(status["pending"].as_array().unwrap().len(), 0);
}

#[test]
fn approval_needs_input() {
    let server = serve(true);
    let home = tempfile::tempdir().unwrap();
    ok(
        home.path(),
        &[
            "anchor",
            "add",
            "a",
            &format!("{}/anchor/config", server.origin),
        ],
    );
    let output = run(
        home.path(),
        &["--no-input", "endorsement", "request", "--anchor", "a"],
    );
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("requires approval in a browser"));
}

#[test]
fn plain_anchor_and_removal() {
    let server = serve(false);
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    ok(
        home,
        &[
            "anchor",
            "add",
            "a",
            &format!("{}/anchor/config", server.origin),
        ],
    );
    let id = endorse(home, &server);
    assert!(
        !run(home, &["endorsement", "remove", &id]).status.success(),
        "non-interactive removal needs --force"
    );
    ok(home, &["endorsement", "remove", "--force", &id]);
    assert_eq!(ok(home, &["endorsement", "list"]), "");
}
