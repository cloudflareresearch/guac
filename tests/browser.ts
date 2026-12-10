import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { z } from 'zod';
import * as guac from '../target/browser-web/guac.js';
import type { Endorsement } from '../target/browser-web/guac.js';

const wasm = guac.initSync({ module: readFileSync(join(import.meta.dirname, '../target/browser-web/guac_bg.wasm')) });

const hex = z.string().regex(/^(?:[0-9a-f]{2})*$/);
const Case = z.object({
  anchors: z.array(z.object({ public_key: hex, epoch: hex })),
  presentation_limit: z.number().int(),
  endorsement_request: hex.nullable(),
  endorsement_response: hex.nullable(),
  pending_endorsement: hex.nullable(),
  endorsement_storage_initial: hex.nullable(),
  endorsement_storage_after_present: hex.nullable(),
  moderator_public: hex,
  endpoint: z.string(),
  credential_context: hex,
  retention_seconds: z.string().regex(/^\d+$/),
  redemption_challenge: hex,
  issuance_request: hex,
  issuance_state_raw: hex,
  issuance_state: hex,
  issuance_response: hex,
  credential_storage: hex,
  credential_raw: hex,
  spend_challenge_header: z.string(),
  presentation_challenge: hex,
  pending_presentation: hex,
  presentation_state_raw: hex,
  presentation: hex,
  update: hex,
  expected_balance: z.string().regex(/^\d+$/).nullable(),
});
const corpus = z.object({ cases: z.array(Case) })
  .parse(JSON.parse(readFileSync(join(import.meta.dirname, 'vectors/transcripts.json'), 'utf8')));
const b64 = (hex: string): string => Uint8Array.fromHex(hex).toBase64({ alphabet: 'base64url', omitPadding: true });

const endorsementResponseType = 'application/mole-endorsement-response; type=7014';
const issuanceResponseType = 'application/mole-issuance-response';
const credentialUpdateType = 'application/mole-update';

assert.equal(guac.endorsementRequestType(), 'application/mole-endorsement-request; type=7014');
assert.equal(guac.issuanceRequestType(), 'application/json');
assert.equal(guac.presentationRequestType(), 'application/mole-presentation-and-update');
assert.equal(guac.finalizeRequestType(), 'application/mole-finalize');

// Native transcripts own crypto combinations; Wasm owns JS value/ownership mapping.
const cases = [
  corpus.cases.find(test => test.anchors.length && test.expected_balance !== null),
  corpus.cases.find(test => !test.anchors.length && test.expected_balance === null),
];
for (const test of cases) {
  assert.ok(test);
  const args = [
    test.endpoint,
    Uint8Array.fromHex(test.moderator_public),
    Uint8Array.fromHex(test.credential_context),
    BigInt(test.retention_seconds),
  ] as const;
  const anchorKeys = test.anchors.length
    ? Uint8Array.fromHex(test.anchors.map(anchor => anchor.public_key).join(''))
    : new Uint8Array();
  const anchorEpoch = test.anchors.length ? Uint8Array.fromHex(test.anchors[0].epoch) : new Uint8Array();
  const config = test.anchors.length
    ? guac.ModeratorConfig.withEndorsements(...args, anchorKeys, anchorEpoch, test.presentation_limit)
    : guac.ModeratorConfig.withoutEndorsement(...args);

  if (test.anchors.length) {
    assert.throws(
      () => guac.ModeratorConfig.withEndorsements(...args, anchorKeys, anchorEpoch, 0),
      { code: 'configuration' },
    );
    assert.throws(
      () => guac.ModeratorConfig.withEndorsements(
        ...args,
        Uint8Array.fromHex(test.anchors[0].public_key.repeat(17)),
        new Uint8Array(65535),
        test.presentation_limit,
      ),
      { code: 'configuration', message: /Anchor configuration too large/ },
    );
  }

  assert.equal(config.endpoint, test.endpoint);
  assert.equal(config.origin, new URL(test.endpoint).origin);

  // PendingIssuance -> Credential
  const issuance = guac.PendingIssuance.fromStorageBytes(
    Uint8Array.fromHex(test.issuance_state),
    Uint8Array.fromHex(test.issuance_request),
    config,
  );
  assert.equal(issuance.request.toHex(), test.issuance_request);
  const parsedRequestJson = JSON.parse(issuance.requestJson) as { redemption: string; issuance_request: string };
  assert.equal(typeof parsedRequestJson.redemption, 'string');
  assert.ok(parsedRequestJson.issuance_request.length > 0);
  assert.throws(
    () => issuance.finalize(Uint8Array.fromHex(test.issuance_response), 'text/plain'),
    { code: 'mismatch' },
  );
  assert.equal(issuance.toStorageBytes().toHex(), test.issuance_state);
  const credential = issuance.finalize(Uint8Array.fromHex(test.issuance_response), issuanceResponseType);
  assert.throws(() => issuance.toStorageBytes(), { code: 'consumed' });
  issuance.free();
  assert.equal(credential.toStorageBytes().toHex(), test.credential_storage);
  assert.equal(credential.balance, 8n);
  const exported = credential.toStorageBytes();
  exported.fill(0);
  assert.equal(credential.toStorageBytes().toHex(), test.credential_storage);

  // Local rejections are typed and leave the credential unspent.
  assert.throws(
    () => credential.present(test.spend_challenge_header.replace('spend=2', 'spend=9')),
    { code: 'amount' },
  );
  assert.throws(
    () => credential.present(
      test.spend_challenge_header.replace('max_top_up=1', `max_top_up=${(1n << 64n) - 1n}`),
    ),
    { code: 'amount' },
  );
  assert.throws(
    () => credential.present(
      test.spend_challenge_header.replace('https://moderator.example/', 'https://other.example/'),
    ),
    { code: 'mismatch' },
  );
  assert.throws(() => credential.present('not a valid spend challenge'), { code: 'malformed' });
  assert.equal(credential.balance, 8n);

  // Valid presentation consumes credential and produces PendingPresentation.
  const fresh = credential.present(test.spend_challenge_header);
  assert.throws(() => credential.toStorageBytes(), { code: 'consumed' });
  credential.free();
  assert.equal(fresh.spend, 2n);
  assert.equal(fresh.maxTopUp, 1n);
  assert.equal(fresh.recoveryHandle.length, 88);
  assert.equal(
    fresh.presentationBase64Url,
    fresh.presentation.toBase64({ alphabet: 'base64url', omitPadding: true }),
  );
  const freshState = fresh.toStorageBytes();
  const restored = guac.PendingPresentation.fromStorageBytes(freshState, config);
  assert.equal(restored.presentation.toHex(), fresh.presentation.toHex());
  assert.equal(restored.presentationBase64Url, fresh.presentationBase64Url);
  restored.free();
  fresh.free();

  // PendingPresentation restore & finalize
  const pending = guac.PendingPresentation.fromStorageBytes(
    Uint8Array.fromHex(test.pending_presentation),
    config,
  );
  assert.equal(pending.presentation.toHex(), test.presentation);
  assert.equal(pending.presentationBase64Url, b64(test.presentation));
  assert.throws(() => pending.finalize(null), { code: 'missing' });
  assert.equal(pending.toStorageBytes().toHex(), test.pending_presentation);
  if (test.expected_balance !== null) {
    const invalid = Uint8Array.fromHex(test.update);
    invalid[invalid.length - 1] ^= 1;
    assert.throws(() => pending.finalize(invalid, credentialUpdateType));
    assert.equal(pending.toStorageBytes().toHex(), test.pending_presentation);
  }
  const outcome = pending.finalize(Uint8Array.fromHex(test.update), credentialUpdateType);
  if (test.expected_balance === null) {
    assert.deepEqual(outcome, { kind: 'consumed' });
  } else {
    assert.ok(outcome.kind === 'replaced');
    assert.equal(outcome.credential.balance, BigInt(test.expected_balance));
    outcome.credential.free();
  }
  assert.throws(
    () => pending.finalize(Uint8Array.fromHex(test.update), credentialUpdateType),
    { code: 'consumed' },
  );
  assert.throws(() => pending.toStorageBytes(), { code: 'consumed' });
  pending.free();

  // 1-RTT Endorsement flow (multishow & late-binding) or unendorsed requestCredential
  if (test.anchors.length) {
    const endorsementInitial = test.endorsement_storage_initial;
    const endorsementAfterPresent = test.endorsement_storage_after_present;
    const endorsementRequest = test.endorsement_request;
    const endorsementResponse = test.endorsement_response;
    const pendingEndorsement = test.pending_endorsement;
    assert.ok(endorsementInitial !== null);
    assert.ok(endorsementAfterPresent !== null);
    assert.ok(endorsementRequest !== null);
    assert.ok(endorsementResponse !== null);
    assert.ok(pendingEndorsement !== null);

    let found: Endorsement | undefined;
    const anchor = test.anchors.find(anchor => {
      const anchorConfig = new guac.AnchorConfig(
        Uint8Array.fromHex(anchor.public_key),
        Uint8Array.fromHex(anchor.epoch),
      );
      try {
        found = guac.Endorsement.fromStorageBytes(Uint8Array.fromHex(endorsementInitial), anchorConfig);
        return true;
      } catch {
        return false;
      } finally {
        anchorConfig.free();
      }
    });
    assert.ok(anchor);
    assert.ok(found);
    const endorsement = found;

    const anchorConfig = new guac.AnchorConfig(
      Uint8Array.fromHex(anchor.public_key),
      Uint8Array.fromHex(anchor.epoch),
    );
    const freshEndorsement = anchorConfig.requestEndorsement();
    assert.equal(freshEndorsement.request.length, endorsementRequest.length / 2);
    assert.throws(() => freshEndorsement.finalize(new Uint8Array(), 'text/plain'), { code: 'mismatch' });
    assert.ok(freshEndorsement.toStorageBytes().length > 0);
    freshEndorsement.free();

    const resumed = guac.PendingEndorsement.fromStorageBytes(
      Uint8Array.fromHex(pendingEndorsement),
      Uint8Array.fromHex(endorsementRequest),
      anchorConfig,
    );
    assert.throws(
      () => resumed.finalize(Uint8Array.fromHex(endorsementResponse), 'text/plain'),
      { code: 'mismatch' },
    );
    const issued = resumed.finalize(Uint8Array.fromHex(endorsementResponse), endorsementResponseType);
    assert.equal(issued.toStorageBytes().toHex(), endorsementInitial);
    assert.throws(() => resumed.toStorageBytes(), { code: 'consumed' });
    issued.free();
    resumed.free();
    anchorConfig.free();

    // Multishow & late-binding across Moderators
    const redemptionChallenge = Uint8Array.fromHex(test.redemption_challenge);
    assert.equal(endorsement.remainingPresentations(config), 2);
    const firstPresentation = endorsement.present(config, redemptionChallenge);
    assert.equal(endorsement.remainingPresentations(config), 1);
    assert.equal(endorsement.toStorageBytes().toHex(), endorsementAfterPresent);
    const retry = guac.PendingIssuance.fromStorageBytes(
      firstPresentation.toStorageBytes(),
      firstPresentation.request,
      config,
    );
    assert.equal(retry.request.toHex(), firstPresentation.request.toHex());
    assert.throws(
      () => guac.PendingIssuance.fromStorageBytes(
        firstPresentation.toStorageBytes(),
        Uint8Array.fromHex(test.issuance_request),
        config,
      ),
      { code: 'mismatch' },
    );
    retry.free();
    firstPresentation.free();

    const secondPresentation = endorsement.present(config, redemptionChallenge);
    assert.equal(endorsement.remainingPresentations(config), 0);
    secondPresentation.free();

    assert.throws(() => endorsement.present(config, redemptionChallenge), { code: 'replay' });

    const secondConfig = guac.ModeratorConfig.withEndorsements(
      'https://second-moderator.example/',
      Uint8Array.fromHex(test.moderator_public),
      Uint8Array.fromHex(test.credential_context),
      BigInt(test.retention_seconds),
      anchorKeys,
      anchorEpoch,
      test.presentation_limit,
    );
    assert.equal(endorsement.remainingPresentations(secondConfig), 2);
    secondConfig.free();
    endorsement.free();
  } else {
    const request = config.requestCredential(Uint8Array.fromHex(test.redemption_challenge));
    const retry = guac.PendingIssuance.fromStorageBytes(request.toStorageBytes(), request.request, config);
    assert.equal(retry.request.toHex(), request.request.toHex());
    assert.throws(
      () => guac.PendingIssuance.fromStorageBytes(
        request.toStorageBytes(),
        Uint8Array.fromHex(test.issuance_request),
        config,
      ),
      { code: 'mismatch' },
    );
    retry.free();
    request.free();
  }

  assert.throws(() => guac.Credential.fromStorageBytes(new Uint8Array(), config));

  // Imported secrets are wiped from Wasm memory once decoded.
  guac.Credential.fromStorageBytes(Uint8Array.fromHex(test.credential_storage), config).free();
  config.free();

  // No client-only secret may remain anywhere in Wasm memory once everything is freed.
  // Not checked: nf (the credential nullifier, revealed publicly in presentation),
  // s (sent by the issuer), and amounts/tags (low entropy).
  // VOLE-ACT layouts:
  //   credential_raw:         nf (24) || t (8) || r (16) || x (8) || s (119)
  //   issuance_state_raw:     nf (24) || r (16)
  //   presentation_state_raw: nf_next (24) || t_next (8) || r_next (16)
  // VOLE-IHAT pending_endorsement (GUAC\x03 envelope, 40-byte header + 1-byte length 32):
  //   payload:                nf_key (16) || r (16)
  const credentialRaw = Uint8Array.fromHex(test.credential_raw);
  const issuanceRaw = Uint8Array.fromHex(test.issuance_state_raw);
  const spendRaw = Uint8Array.fromHex(test.presentation_state_raw);
  const secrets: Record<string, Uint8Array> = {
    'credential r': credentialRaw.subarray(32, 48),
    'issuance r': issuanceRaw.subarray(24, 40),
    'spend nf_next': spendRaw.subarray(0, 24),
    'spend r_next': spendRaw.subarray(32, 48),
  };
  if (test.pending_endorsement !== null) {
    const pendingEndorsementBytes = Uint8Array.fromHex(test.pending_endorsement);
    assert.equal(pendingEndorsementBytes[40], 32);
    secrets['endorsement nf_key'] = pendingEndorsementBytes.subarray(41, 57);
    secrets['endorsement r'] = pendingEndorsementBytes.subarray(57, 73);
  }
  const memory = Buffer.from(wasm.memory.buffer);
  for (const [name, scalar] of Object.entries(secrets)) {
    for (let i = 0; i + 8 <= scalar.length; i++) {
      assert.ok(!memory.includes(scalar.subarray(i, i + 8)), `${name} bytes ${i}..${i + 8} left in Wasm memory`);
    }
  }
}

console.log(`${cases.length} browser Wasm ABI transcripts passed`);
