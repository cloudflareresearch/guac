#![no_main]

use guac::http::{
    ANCHOR_DIRECTORY, ENDORSEMENT_REQUEST, ENDORSEMENT_RESPONSE, FINALIZE, ISSUANCE_REQUEST,
    ISSUANCE_RESPONSE, MODERATOR_CONFIGURATION, MoleUpdate, PRESENTATION_AND_UPDATE, RECEIPT,
    RECEIPT_AND_UPDATE, SpendChallenge, SpendReceipt, UPDATE, check_content_type, decode_base64url,
    encode_base64url,
};
use libfuzzer_sys::fuzz_target;

// Header field values reach these parsers unauthenticated. What parses must
// print back to something that parses to the same value.
fuzz_target!(|bytes: &[u8]| {
    let Ok(field) = std::str::from_utf8(bytes) else {
        return;
    };

    if let Ok(challenge) = SpendChallenge::parse(field, None) {
        let printed = challenge.to_string();
        assert_eq!(SpendChallenge::parse(&printed, None).ok(), Some(challenge));
    }

    if let Ok(receipt) = SpendReceipt::parse(field) {
        let printed = receipt.to_string();
        assert_eq!(SpendReceipt::parse(&printed).ok(), Some(receipt));
    }

    if let Ok(update) = MoleUpdate::parse(field) {
        let printed = update.to_string();
        assert_eq!(MoleUpdate::parse(&printed).ok(), Some(update));
    }

    if let Ok(decoded) = decode_base64url(field) {
        assert_eq!(encode_base64url(&decoded), field);
    }

    for expected in [
        ANCHOR_DIRECTORY,
        ENDORSEMENT_REQUEST,
        ENDORSEMENT_RESPONSE,
        ISSUANCE_REQUEST,
        ISSUANCE_RESPONSE,
        PRESENTATION_AND_UPDATE,
        RECEIPT_AND_UPDATE,
        RECEIPT,
        FINALIZE,
        UPDATE,
        MODERATOR_CONFIGURATION,
    ] {
        let _ = check_content_type(field, expected);
    }
});
