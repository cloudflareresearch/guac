use guac::{
    AnchorConfig, EndorsementPolicy, Error, ModeratorConfig, PendingEndorsement, PendingIssuance,
    http::{
        ENDORSEMENT_REQUEST, ENDORSEMENT_RESPONSE, FINALIZE, ISSUANCE_REQUEST, ISSUANCE_RESPONSE,
        MODERATOR_CONFIGURATION, MoleUpdate, PRESENTATION_AND_UPDATE, RECEIPT_AND_UPDATE,
        SpendChallenge, SpendReceipt, UPDATE, check_content_type, decode_base64url,
        encode_base64url,
    },
    protocol::{
        CredentialChallenge, CredentialPresentation, CredentialRequest, CredentialUpdate,
        MAX_MESSAGE_BYTES, NO_ENDORSEMENT, RecoveryHandle, RedemptionChallenge, VOLE_IHAT,
    },
    storage::{IssuanceRecord, PresentationRecord, Settlement},
    url::Url,
    vole_mole,
};

#[test]
fn redemption_challenge_encoding_and_rejections() {
    // NO_ENDORSEMENT (0x0001) || 32-byte redemption_context.
    let mut none_bytes = vec![0x00, 0x01];
    none_bytes.extend_from_slice(&[0xaa; 32]);
    let none = RedemptionChallenge::from_bytes(&none_bytes).unwrap();
    assert_eq!(none.endorsement_type(), NO_ENDORSEMENT);
    assert_eq!(none.payload(), &[0xaa; 32]);
    assert_eq!(none.to_bytes(), none_bytes);
    assert_eq!(
        RedemptionChallenge::from_parts(NO_ENDORSEMENT, &[0xaa; 32]).unwrap(),
        none
    );

    // VOLE_IHAT (0x7014) || 32-byte redemption_context.
    let mut ihat_bytes = vec![0x70, 0x14];
    ihat_bytes.extend_from_slice(&[0xbb; 32]);
    let ihat = RedemptionChallenge::from_bytes(&ihat_bytes).unwrap();
    assert_eq!(ihat.endorsement_type(), VOLE_IHAT);
    assert_eq!(ihat.payload(), &[0xbb; 32]);
    assert_eq!(ihat.to_bytes(), ihat_bytes);

    // Reserved type 0 and unsupported type.
    assert!(matches!(
        RedemptionChallenge::from_parts(0, &[0; 32]),
        Err(Error::Malformed)
    ));
    assert!(matches!(
        RedemptionChallenge::from_parts(0x0002, &[0; 32]),
        Err(Error::Unsupported(0x0002))
    ));
    let mut unsupported = vec![0x00, 0x02];
    unsupported.extend_from_slice(&[0; 32]);
    assert!(matches!(
        RedemptionChallenge::from_bytes(&unsupported),
        Err(Error::Unsupported(0x0002))
    ));

    // Wrong payload / wire lengths (must be exactly 34 bytes).
    assert!(matches!(
        RedemptionChallenge::from_parts(VOLE_IHAT, &[0; 31]),
        Err(Error::Malformed)
    ));
    assert!(matches!(
        RedemptionChallenge::from_parts(VOLE_IHAT, &[0; 33]),
        Err(Error::Malformed)
    ));
    for bad in [
        &[][..],
        &ihat_bytes[..33],
        &[ihat_bytes.as_slice(), &[0]].concat(),
    ] {
        assert!(matches!(
            RedemptionChallenge::from_bytes(bad),
            Err(Error::Malformed)
        ));
    }
}

#[test]
fn credential_request_canonical_encoding_and_rejections() {
    // NO_ENDORSEMENT (0x0001) with empty redemption and issuance [1, 2].
    let bytes = hex::decode("000100020102").unwrap();
    let req = CredentialRequest::from_bytes(&bytes).unwrap();
    assert_eq!(req.endorsement_type(), NO_ENDORSEMENT);
    assert!(req.redemption().is_empty());
    assert_eq!(req.issuance(), &[1, 2]);
    assert_eq!(req.to_bytes(), bytes);

    // VOLE_IHAT (0x7014) with redemption [0xaa] and issuance [0xbb, 0xcc].
    let ihat_bytes = hex::decode("701401aa02bbcc").unwrap();
    let ihat_req = CredentialRequest::from_bytes(&ihat_bytes).unwrap();
    assert_eq!(ihat_req.endorsement_type(), VOLE_IHAT);
    assert_eq!(ihat_req.redemption(), &[0xaa]);
    assert_eq!(ihat_req.issuance(), &[0xbb, 0xcc]);
    assert_eq!(ihat_req.to_bytes(), ihat_bytes);

    // Reserved type 0 and unsupported type.
    assert!(matches!(
        CredentialRequest::from_parts(0, &[], &[1]),
        Err(Error::Malformed)
    ));
    assert!(matches!(
        CredentialRequest::from_parts(0x0002, &[1], &[1]),
        Err(Error::Unsupported(0x0002))
    ));

    // Mismatched empty / non-empty redemption.
    assert!(matches!(
        CredentialRequest::from_parts(NO_ENDORSEMENT, &[1], &[1]),
        Err(Error::Malformed)
    ));
    assert!(matches!(
        CredentialRequest::from_parts(VOLE_IHAT, &[], &[1]),
        Err(Error::Malformed)
    ));

    // Non-canonical varint length (2-byte encoding 0x4000 for 0), trailing byte, truncated.
    for bad in [
        hex::decode("00014000020102").unwrap(),
        hex::decode("00010040020102").unwrap(),
        hex::decode("000100020102ff").unwrap(),
        hex::decode("0001000201").unwrap(),
        vec![],
    ] {
        assert!(matches!(
            CredentialRequest::from_bytes(&bad),
            Err(Error::Malformed)
        ));
    }

    // Oversized payloads.
    let too_big = vec![0u8; MAX_MESSAGE_BYTES + 1];
    assert!(matches!(
        CredentialRequest::from_parts(NO_ENDORSEMENT, &[], &too_big),
        Err(Error::Malformed)
    ));
    assert!(matches!(
        CredentialRequest::from_bytes(&too_big),
        Err(Error::Malformed)
    ));
}

#[test]
fn challenge_update_presentation_and_recovery_handle_encodings() {
    // spend=2, max_top_up=1, context="e", empty spend_context.
    let bytes = hex::decode("00000000000000020000000000000001016500").unwrap();
    let challenge = CredentialChallenge::from_bytes(&bytes).unwrap();
    assert_eq!((challenge.spend(), challenge.max_top_up()), (2, 1));
    assert_eq!(challenge.context(), b"e");
    assert!(challenge.spend_context().is_empty());
    assert_eq!(challenge.to_bytes(), bytes);

    for bad in [
        &[][..],
        &[0; 17][..],
        &[0; 19][..],
        // Non-canonical varint for empty spend_context.
        &hex::decode("0000000000000002000000000000000101654000").unwrap(),
    ] {
        assert!(matches!(
            CredentialChallenge::from_bytes(bad),
            Err(Error::Malformed)
        ));
    }

    // Empty update is explicit consumption (NoUpdate).
    let consumed = CredentialUpdate::from_bytes(&[]).unwrap();
    assert!(consumed.is_consumed());
    assert!(consumed.to_bytes().is_empty());
    let refunded = CredentialUpdate::from_bytes(&[1, 2, 3]).unwrap();
    assert!(!refunded.is_consumed());
    assert_eq!(refunded.to_bytes(), [1, 2, 3]);
    assert!(matches!(
        CredentialUpdate::from_bytes(&vec![0; MAX_MESSAGE_BYTES + 1]),
        Err(Error::Malformed)
    ));

    // CredentialPresentation key_id routing prefix.
    let mut body = vec![7; 32];
    body.push(1);
    let presentation = CredentialPresentation::from_bytes(&body).unwrap();
    assert_eq!(presentation.key_id(), Some([7; 32]));
    assert_eq!(
        CredentialPresentation::from_bytes(&[7; 31])
            .unwrap()
            .key_id(),
        None
    );

    // RecoveryHandle is fixed 88 bytes: key_id (32) || nullifier (24) || digest (32).
    let handle = RecoveryHandle::new([0x11; 32], [0x22; 24], [0x33; 32]);
    let encoded = handle.to_bytes();
    assert_eq!(encoded.len(), 88);
    assert_eq!(&encoded[..32], &[0x11; 32]);
    assert_eq!(&encoded[32..56], &[0x22; 24]);
    assert_eq!(&encoded[56..88], &[0x33; 32]);
    assert_eq!(RecoveryHandle::from_bytes(&encoded).unwrap(), handle);
    assert!(matches!(
        RecoveryHandle::from_bytes(&encoded[..87]),
        Err(Error::Malformed)
    ));
    let mut long = encoded.clone();
    long.push(0);
    assert!(matches!(
        RecoveryHandle::from_bytes(&long),
        Err(Error::Malformed)
    ));
}

#[test]
fn storage_record_encodings() {
    // PresentationRecord v3: version(3) || digest(32) || expires_at(8) || tag(0=Held|1=Update) || vector(payload).
    let mut held_bytes = vec![3];
    held_bytes.extend_from_slice(&[0xaa; 32]);
    held_bytes.extend_from_slice(&1234u64.to_be_bytes());
    held_bytes.push(0); // Held
    held_bytes.push(3); // len=3
    held_bytes.extend_from_slice(&[1, 2, 3]);

    let held = PresentationRecord::from_bytes(&held_bytes).unwrap();
    assert_eq!(held.expires_at(), 1234);
    assert!(held.update().is_none());
    assert!(matches!(held.settlement(), Settlement::Held(b) if b.as_slice() == [1, 2, 3]));
    assert_eq!(*held.to_bytes(), held_bytes);

    let mut update_bytes = vec![3];
    update_bytes.extend_from_slice(&[0xbb; 32]);
    update_bytes.extend_from_slice(&5678u64.to_be_bytes());
    update_bytes.push(1); // Update
    update_bytes.push(2); // len=2
    update_bytes.extend_from_slice(&[4, 5]);

    let updated = PresentationRecord::from_bytes(&update_bytes).unwrap();
    assert_eq!(updated.expires_at(), 5678);
    assert_eq!(updated.update().unwrap().to_bytes(), [4, 5]);
    assert_eq!(*updated.to_bytes(), update_bytes);

    // Reject wrong version, unknown tag, trailing bytes.
    let mut wrong_ver = update_bytes.clone();
    wrong_ver[0] = 2;
    assert!(matches!(
        PresentationRecord::from_bytes(&wrong_ver),
        Err(Error::Malformed)
    ));
    let mut bad_tag = update_bytes.clone();
    bad_tag[41] = 2;
    assert!(matches!(
        PresentationRecord::from_bytes(&bad_tag),
        Err(Error::Malformed)
    ));
    let mut trailing = update_bytes.clone();
    trailing.push(0);
    assert!(matches!(
        PresentationRecord::from_bytes(&trailing),
        Err(Error::Malformed)
    ));

    // IssuanceRecord v1: version(1) || digest(32) || expires_at(8) || vector(response).
    let mut ir_bytes = vec![1];
    ir_bytes.extend_from_slice(&[0xcc; 32]);
    ir_bytes.extend_from_slice(&9999u64.to_be_bytes());
    ir_bytes.push(2);
    ir_bytes.extend_from_slice(&[0xde, 0xad]);

    let ir = IssuanceRecord::from_bytes(&ir_bytes).unwrap();
    assert_eq!(ir.expires_at(), 9999);
    assert_eq!(ir.response().to_bytes(), [0xde, 0xad]);
    assert_eq!(ir.to_bytes(), ir_bytes);

    let mut bad_ir_ver = ir_bytes.clone();
    bad_ir_ver[0] = 2;
    assert!(matches!(
        IssuanceRecord::from_bytes(&bad_ir_ver),
        Err(Error::Malformed)
    ));
    let mut ir_trailing = ir_bytes.clone();
    ir_trailing.push(0);
    assert!(matches!(
        IssuanceRecord::from_bytes(&ir_trailing),
        Err(Error::Malformed)
    ));
}

#[test]
fn guac_v3_secret_envelope_validation() {
    let anchor_cfg = AnchorConfig::new(
        &[0x42; vole_mole::ihat::PUBLIC_KEY_BYTES],
        b"epoch-1".to_vec(),
    )
    .unwrap();
    let (_, pending_e) = anchor_cfg.request_endorsement().unwrap();
    let valid_e = pending_e.to_storage_bytes();
    assert_eq!(&valid_e[..5], b"GUAC\x03");
    assert_eq!(valid_e[5], 5);
    assert_eq!(u16::from_be_bytes([valid_e[6], valid_e[7]]), VOLE_IHAT);
    assert!(PendingEndorsement::from_storage_bytes(&valid_e, &anchor_cfg).is_ok());

    // Reject GUAC\x02 magic.
    let mut v2 = valid_e.to_vec();
    v2[4] = 2;
    assert!(matches!(
        PendingEndorsement::from_storage_bytes(&v2, &anchor_cfg),
        Err(Error::Malformed)
    ));

    // Reject wrong kind.
    let mut wrong_kind = valid_e.to_vec();
    wrong_kind[5] = 3;
    assert!(matches!(
        PendingEndorsement::from_storage_bytes(&wrong_kind, &anchor_cfg),
        Err(Error::Malformed)
    ));

    // Reject wrong protocol (e.g. VOLE_ACT 0x7015 on an IHAT envelope).
    let mut wrong_proto = valid_e.to_vec();
    wrong_proto[7] ^= 1;
    assert!(matches!(
        PendingEndorsement::from_storage_bytes(&wrong_proto, &anchor_cfg),
        Err(Error::Unsupported(0x7015))
    ));

    // Reject wrong fingerprint.
    let mut wrong_fp = valid_e.to_vec();
    wrong_fp[8] ^= 1;
    assert!(matches!(
        PendingEndorsement::from_storage_bytes(&wrong_fp, &anchor_cfg),
        Err(Error::Mismatch)
    ));

    // Also verify a VOLE_ACT envelope (kind 4: PendingIssuance).
    let mod_cfg = ModeratorConfig::new(
        "https://moderator.example/",
        &[0x24; vole_mole::act::PUBLIC_KEY_BYTES],
        b"ctx".to_vec(),
        EndorsementPolicy::NotRequired,
        60,
    )
    .unwrap();
    let rch = RedemptionChallenge::from_parts(NO_ENDORSEMENT, &[0; 32]).unwrap();
    let (_, pending_i) = mod_cfg.request_credential(&rch).unwrap();
    let valid_i = pending_i.to_storage_bytes();
    assert_eq!(&valid_i[..5], b"GUAC\x03");
    assert_eq!(valid_i[5], 4);
    assert_eq!(
        u16::from_be_bytes([valid_i[6], valid_i[7]]),
        guac::protocol::VOLE_ACT
    );
    assert!(PendingIssuance::from_storage_bytes(&valid_i, &mod_cfg).is_ok());

    let mut wrong_i_proto = valid_i.to_vec();
    wrong_i_proto[7] ^= 1;
    assert!(matches!(
        PendingIssuance::from_storage_bytes(&wrong_i_proto, &mod_cfg),
        Err(Error::Unsupported(0x7014))
    ));
}

#[test]
fn http_spend_challenge_receipt_update_and_base64url() {
    // Canonical base64url rejects padding and non-canonical trailing bits.
    assert_eq!(encode_base64url(&[0]), "AA");
    assert_eq!(decode_base64url("AA").unwrap(), [0]);
    for bad in ["AA==", "AB", "A", "+++"] {
        assert!(
            matches!(decode_base64url(bad), Err(Error::Malformed)),
            "{bad}"
        );
    }

    let mod_url = Url::parse("https://mod.example/mole").unwrap();
    let resp_url = Url::parse("https://origin.example/respond?id=1").unwrap();
    let challenge = SpendChallenge::new(mod_url, resp_url, 5, 10, b"ctx".to_vec()).unwrap();
    let header = challenge.to_string();
    assert!(header.contains("max_top_up=10"));
    assert!(header.contains("spend_context=:Y3R4:"));
    assert_eq!(SpendChallenge::parse(&header, None).unwrap(), challenge);

    // Accepts both `:base64:` and quoted `"b64url"`, plus `max-top-up` alias.
    let quoted_b64url = format!(
        "moderator_url=\"https://mod.example/mole\", response_url=\"https://origin.example/respond?id=1\", spend=5, max-top-up=10, spend_context=\"{}\"",
        encode_base64url(b"ctx")
    );
    assert_eq!(
        SpendChallenge::parse(&quoted_b64url, None).unwrap(),
        challenge
    );

    // Loopback HTTP is allowed; non-loopback HTTP and non-HTTP schemes are rejected.
    let loopback = "moderator_url=\"http://127.0.0.1:8080/m\", response_url=\"http://localhost/r\", spend=1, max_top_up=0, spend_context=:AA==:";
    assert!(SpendChallenge::parse(loopback, None).is_ok());

    for bad in [
        // Duplicate parameters (including max-top-up vs max_top_up).
        format!("{header}, SPEND=5"),
        format!("{header}, max-top-up=10"),
        // Non-HTTPS non-loopback URL.
        "moderator_url=\"http://mod.example/m\", response_url=\"https://o.example/r\", spend=1, max_top_up=0, spend_context=:AA==:".into(),
        "moderator_url=\"ftp://127.0.0.1/m\", response_url=\"https://o.example/r\", spend=1, max_top_up=0, spend_context=:AA==:".into(),
        // Unquoted token for bytes, non-canonical sf-binary, and non-canonical base64url.
        "moderator_url=\"https://mod.example/m\", response_url=\"https://o.example/r\", spend=1, max_top_up=0, spend_context=AA".into(),
        "moderator_url=\"https://mod.example/m\", response_url=\"https://o.example/r\", spend=1, max_top_up=0, spend_context=:AB==:".into(),
        "moderator_url=\"https://mod.example/m\", response_url=\"https://o.example/r\", spend=1, max_top_up=0, spend_context=\"AB\"".into(),
        "moderator_url=\"https://mod.example/m\", response_url=\"https://o.example/r\", spend=1, max_top_up=0, spend_context=\"AA==\"".into(),
        // u64 parse overflow.
        "moderator_url=\"https://mod.example/m\", response_url=\"https://o.example/r\", spend=18446744073709551616, max_top_up=0, spend_context=:AA==:".into(),
    ] {
        assert!(matches!(SpendChallenge::parse(&bad, None), Err(Error::Malformed)), "{bad}");
    }

    // spend + max_top_up u64 overflow returns Error::Amount.
    let overflow = "moderator_url=\"https://mod.example/m\", response_url=\"https://o.example/r\", spend=18446744073709551615, max_top_up=1, spend_context=:AA==:";
    assert!(matches!(
        SpendChallenge::parse(overflow, None),
        Err(Error::Amount)
    ));

    // SpendReceipt (`Mole-Spend-Receipt`) roundtrip and rejections.
    let receipt = SpendReceipt::new(vec![1, 2, 3]).unwrap();
    let header = receipt.to_string();
    assert_eq!(header, "receipt=:AQID:");
    assert_eq!(SpendReceipt::parse(&header).unwrap(), receipt);
    assert_eq!(SpendReceipt::parse("receipt=\"AQID\"").unwrap(), receipt);
    for bad in [
        "",
        "receipt=::",
        "receipt=\"\"",
        "receipt=AQID",
        "receipt=:AA==:, RECEIPT=:AA==:",
        "receipt=:AB==:",
        "receipt=\"AB\"",
        "other=:AA==:",
    ] {
        assert!(
            matches!(SpendReceipt::parse(bad), Err(Error::Malformed)),
            "{bad}"
        );
    }

    // MoleUpdate (`Mole-Update`) roundtrip with comma & semicolon and rejections.
    let update = MoleUpdate::new(vec![1, 2, 3], vec![4, 5]).unwrap();
    let header = update.to_string();
    assert_eq!(header, "receipt=:AQID:, refund_context=:BAU=:");
    assert_eq!(MoleUpdate::parse(&header).unwrap(), update);
    assert_eq!(
        MoleUpdate::parse("receipt=\"AQID\"; refund_context=\"BAU\"").unwrap(),
        update
    );
    assert_eq!(
        MoleUpdate::parse("receipt=:AQID:; refund_context=:BAU=:").unwrap(),
        update
    );
    for bad in [
        "",
        "receipt=:AQID:",
        "refund_context=:BAU=:",
        "receipt=::, refund_context=:BAU=:",
        "receipt=:AQID:, refund_context=::",
        "receipt=:AQID:, refund_context=:BAU=:, receipt=:AQID:",
        "receipt=AQID, refund_context=:BAU=:",
    ] {
        assert!(
            matches!(MoleUpdate::parse(bad), Err(Error::Malformed)),
            "{bad}"
        );
    }
}

#[test]
fn moderator_endpoint_requires_https_or_loopback_http() {
    let key = [0x11; vole_mole::act::PUBLIC_KEY_BYTES];
    let config = |endpoint| {
        ModeratorConfig::new(
            endpoint,
            &key,
            b"c".to_vec(),
            EndorsementPolicy::NotRequired,
            60,
        )
    };
    for ok in [
        "https://m.example/issue",
        "http://127.0.0.1:8787/issue",
        "http://localhost/issue",
        "http://[::1]/issue",
    ] {
        assert!(config(ok).is_ok(), "{ok}");
    }
    for bad in [
        "http://m.example/issue",
        "http://127.0.0.1.example/",
        "ftp://127.0.0.1/",
    ] {
        assert!(config(bad).is_err(), "{bad}");
    }
}

#[test]
fn content_type_parameters() {
    for expected in [
        ENDORSEMENT_REQUEST,
        ENDORSEMENT_RESPONSE,
        ISSUANCE_REQUEST,
        ISSUANCE_RESPONSE,
        PRESENTATION_AND_UPDATE,
        RECEIPT_AND_UPDATE,
        FINALIZE,
        UPDATE,
        MODERATOR_CONFIGURATION,
    ] {
        check_content_type(expected, expected).unwrap();
    }

    let check = |value| check_content_type(value, ENDORSEMENT_RESPONSE);
    check("Application/Mole-Endorsement-Response ; x=\"a;b\\\"\";TYPE=\"7014\"").unwrap();
    // A `type=` inside a quoted value is not a parameter.
    assert!(matches!(
        check("application/mole-endorsement-response; x=\"a;type=7014\""),
        Err(Error::Mismatch)
    ));
    assert!(matches!(
        check("application/mole-endorsement-response; type=7014; type=7014"),
        Err(Error::Mismatch)
    ));
    assert!(matches!(
        check("application/mole-endorsement-response; type=7015"),
        Err(Error::Mismatch)
    ));
    assert!(matches!(
        check("application/mole-endorsement-response; type=\"7014"),
        Err(Error::Malformed)
    ));
    assert!(matches!(
        check_content_type("application/mole-issuance-response", UPDATE),
        Err(Error::Mismatch)
    ));
}
