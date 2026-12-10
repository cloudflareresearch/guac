#![no_main]

use guac::http::{
    CREDENTIAL_REQUEST, CREDENTIAL_RESPONSE, CREDENTIAL_UPDATE, ENDORSEMENT_REQUEST,
    ENDORSEMENT_RESPONSE, MODERATOR_CONFIGURATION, SpendChallenge, SpendProof, check_content_type,
    decode_base64url, encode_base64url,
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

    if let Ok(proof) = SpendProof::parse(field) {
        let printed = proof.to_string();
        assert_eq!(SpendProof::parse(&printed).ok(), Some(proof));
    }

    if let Ok(decoded) = decode_base64url(field) {
        assert_eq!(encode_base64url(&decoded), field);
    }

    for expected in [
        ENDORSEMENT_REQUEST,
        ENDORSEMENT_RESPONSE,
        CREDENTIAL_REQUEST,
        CREDENTIAL_RESPONSE,
        CREDENTIAL_UPDATE,
        MODERATOR_CONFIGURATION,
    ] {
        let _ = check_content_type(field, expected);
    }
});
