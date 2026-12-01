import assert from 'node:assert/strict';
import {
  createHash,
  generateKeyPairSync,
} from 'node:crypto';
import { before, test } from 'node:test';

import {
  canonicalContext,
  decryptReturnEnvelope,
  encryptReturnEnvelope,
  LOCK_ENVELOPE_LIMITS,
  LockEnvelopeError,
  parseCanonicalContext,
  returnProfileForContext,
  RETURN_PROFILES,
} from './node_lock_envelope.mjs';

const NOW = 1_793_160_000;
const PAYLOAD = Buffer.from('{"name":"fixture-lock","lockfileVersion":3}\n', 'utf8');
let recipient;
let otherRecipient;
let nonstandardExponentRecipient;
let context;
let frame;

function fingerprint(key) {
  return createHash('sha256').update(key.export({ format: 'der', type: 'spki' })).digest('hex');
}

function feedbackContext(profileName, recipientKey = recipient?.publicKey) {
  const profile = RETURN_PROFILES[profileName];
  return {
    request_id: '1'.repeat(64),
    nonce: '2'.repeat(64),
    recipient_fingerprint: fingerprint(recipientKey),
    concern: profile.concern,
    kind: profile.kind,
    repository_id: '123456',
    source_sha: 'a'.repeat(40),
    base_sha: 'b'.repeat(40),
    control_sha: 'c'.repeat(40),
    base_branch: 'main',
    reviewed_diff_sha256: 'd'.repeat(64),
    workflow_ref: profile.workflowRef ?? 'refs/heads/main',
    run_id: '987654321',
    producer_job: profile.producerJob,
    run_attempt: 1,
    expiry: NOW + 3600,
  };
}

function encrypted(contextValue = context, bytes = PAYLOAD) {
  return encryptReturnEnvelope({
    payloadBytes: bytes,
    recipientPublicKey: recipient.publicKey,
    context: contextValue,
    now: NOW,
  });
}

test('build diagnostics v2 authenticates the selection digest', () => {
  const context = { ...feedbackContext('core-build-diagnostic-return'),
    selection_sha256: '9'.repeat(64) };
  assert.deepEqual(parseCanonicalContext(canonicalContext(context)), context);
  const envelope = encryptReturnEnvelope({ payloadBytes: PAYLOAD,
    recipientPublicKey: recipient.publicKey, context, now: NOW });
  assert.deepEqual(decryptReturnEnvelope({ envelope,
    recipientPrivateKey: recipient.privateKey, expectedContext: context, now: NOW }), PAYLOAD);
  assert.throws(() => decryptReturnEnvelope({ envelope,
    recipientPrivateKey: recipient.privateKey,
    expectedContext: { ...context, selection_sha256: '8'.repeat(64) }, now: NOW }));
});

test('quick v2 authenticates the selection digest and refuses a different selection', () => {
  const selected = { ...feedbackContext('core-linux-quick-return'),
    selection_sha256: '9'.repeat(64) };
  const canonical = canonicalContext(selected);
  assert.ok(canonical.toString('ascii').startsWith('node-feedback-return-context-v2\n'));
  assert.deepEqual(parseCanonicalContext(canonical), selected);
  const envelope = encryptReturnEnvelope({ payloadBytes: PAYLOAD,
    recipientPublicKey: recipient.publicKey, context: selected, now: NOW });
  assert.deepEqual(decryptReturnEnvelope({ envelope,
    recipientPrivateKey: recipient.privateKey, expectedContext: selected, now: NOW }), PAYLOAD);
  assert.throws(() => decryptReturnEnvelope({ envelope,
    recipientPrivateKey: recipient.privateKey,
    expectedContext: { ...selected, selection_sha256: '8'.repeat(64) }, now: NOW }));
  assert.throws(() => canonicalContext({ ...feedbackContext('core-rust-format-return'),
    selection_sha256: '9'.repeat(64) }), LockEnvelopeError);
});

function decrypt(ciphertext = frame, contextValue = context, key = recipient.privateKey, now = NOW) {
  return decryptReturnEnvelope({
    envelope: ciphertext,
    recipientPrivateKey: key,
    expectedContext: contextValue,
    now,
  });
}

before(() => {
  recipient = generateKeyPairSync('rsa', { modulusLength: 3072, publicExponent: 65537 });
  otherRecipient = generateKeyPairSync('rsa', { modulusLength: 3072, publicExponent: 65537 });
  nonstandardExponentRecipient = generateKeyPairSync('rsa', { modulusLength: 3072, publicExponent: 3 });
  context = feedbackContext('core-rust-format-return');
  frame = encrypted();
});

test('round-trips only the caller-bound feedback bytes', () => {
  assert.deepEqual(decrypt(), PAYLOAD);
  assert.ok(frame.byteLength <= LOCK_ENVELOPE_LIMITS.frameBytes);
});

test('canonical context has the fixed field order and rejects duplicates', () => {
  const bytes = canonicalContext(context);
  assert.ok(bytes.toString('ascii').startsWith('node-feedback-return-context-v1\n'));
  const parsed = parseCanonicalContext(bytes);
  assert.deepEqual(parsed, context);
  const lines = bytes.toString('ascii').split('\n');
  const duplicate = [...lines.slice(0, 2), lines[2], lines[2], ...lines.slice(3)].join('\n');
  assert.throws(() => parseCanonicalContext(Buffer.from(
    duplicate, 'ascii',
  )), LockEnvelopeError);
  assert.throws(() => parseCanonicalContext(Buffer.from(
    bytes.toString('ascii').replace('request_id=', 'unknown=1\nrequest_id='), 'ascii',
  )), LockEnvelopeError);
  const reorderedLines = [...lines];
  [reorderedLines[2], reorderedLines[3]] = [reorderedLines[3], reorderedLines[2]];
  assert.throws(() => parseCanonicalContext(Buffer.from(
    reorderedLines.join('\n'), 'ascii',
  )), LockEnvelopeError);
});

test('closed feedback profiles bind kind, producer, canonical fields, and frame id', () => {
  for (const name of ['core-rust-format-return', 'core-build-diagnostic-return', 'core-linux-quick-return']) {
    const expected = feedbackContext(name);
    const profile = RETURN_PROFILES[name];
    const aad = canonicalContext(expected);
    assert.equal(returnProfileForContext(expected), profile);
    assert.ok(aad.toString('ascii').startsWith('node-feedback-return-context-v1\n'));
    assert.match(aad.toString('ascii'), /\nconcern=[^\n]+\nkind=[^\n]+\nrepository_id=/u);
    assert.deepEqual(parseCanonicalContext(aad), expected);
    const payload = Buffer.from(`synthetic ${profile.kind}\n`, 'utf8');
    const encrypted = encryptReturnEnvelope({
      payloadBytes: payload,
      recipientPublicKey: recipient.publicKey,
      context: expected,
      now: NOW,
    });
    assert.equal(encrypted[5], profile.id);
    assert.deepEqual(decryptReturnEnvelope({
      envelope: encrypted,
      recipientPrivateKey: recipient.privateKey,
      expectedContext: expected,
      now: NOW,
    }), payload);
  }
});

test('feedback profile rejects mismatched concern, kind, producer, and cross-profile frames', () => {
  const rust = feedbackContext('core-rust-format-return');
  const diagnostic = feedbackContext('core-build-diagnostic-return');
  for (const invalid of [
    { ...rust, kind: 'build_diagnostics' },
    { ...rust, concern: 'core-build-diagnostic-return' },
    { ...rust, producer_job: 'core-build-diagnostic-return' },
  ]) {
    assert.throws(() => canonicalContext(invalid), LockEnvelopeError);
  }
  const encrypted = encryptReturnEnvelope({
    payloadBytes: Buffer.from('synthetic patch\n'),
    recipientPublicKey: recipient.publicKey,
    context: rust,
    now: NOW,
  });
  assert.throws(() => decryptReturnEnvelope({
    envelope: encrypted,
    recipientPrivateKey: recipient.privateKey,
    expectedContext: diagnostic,
    now: NOW,
  }), LockEnvelopeError);
});

test('context is closed, canonical, bounded, and fixed to the producer concern', () => {
  assert.throws(() => canonicalContext({ ...context, unreviewed: 'x' }), LockEnvelopeError);
  assert.throws(() => canonicalContext({ ...context, concern: 'format-diff' }), LockEnvelopeError);
  assert.throws(() => canonicalContext({ ...context, producer_job: 'different-job' }), LockEnvelopeError);
  assert.throws(() => canonicalContext({ ...context, workflow_ref: 'refs/heads/feature' }), LockEnvelopeError);
  assert.throws(() => canonicalContext({ ...context, run_attempt: 2 }), LockEnvelopeError);
  assert.throws(() => canonicalContext({ ...context, base_branch: 'main\nrun_id=4' }), LockEnvelopeError);
  assert.throws(() => canonicalContext({ ...context, base_branch: 'feature/new' }), LockEnvelopeError);
  assert.throws(() => canonicalContext({ ...context, source_sha: 'a'.repeat(64) }), LockEnvelopeError);
  for (const field of ['repository_id', 'run_id']) {
    assert.doesNotThrow(() => canonicalContext({ ...context, [field]: '9007199254740991' }));
    assert.throws(() => canonicalContext({ ...context, [field]: '9007199254740992' }), LockEnvelopeError);
    assert.throws(() => canonicalContext({ ...context, [field]: '18446744073709551615' }), LockEnvelopeError);
  }
  for (const baseBranch of ['main', 'develop', 'uat']) {
    assert.doesNotThrow(() => canonicalContext({ ...context, base_branch: baseBranch }));
  }
  const polluted = Object.create(null);
  Object.assign(polluted, context);
  Object.defineProperty(polluted, '__proto__', { value: 'blocked', enumerable: true });
  assert.throws(() => canonicalContext(polluted), LockEnvelopeError);
});

test('expiry must be current and no more than one day ahead', () => {
  assert.throws(() => encrypted({ ...context, expiry: NOW }), LockEnvelopeError);
  assert.throws(() => encrypted({ ...context, expiry: NOW + 86_401 }), LockEnvelopeError);
  assert.throws(() => decrypt(frame, { ...context, expiry: NOW }, recipient.privateKey, NOW), LockEnvelopeError);
  assert.throws(() => decrypt(frame, { ...context, expiry: NOW + 10 }, recipient.privateKey, NOW + 10), LockEnvelopeError);
});

test('wrong key, fingerprint, or expected source context fails closed', () => {
  assert.throws(() => decrypt(frame, context, otherRecipient.privateKey), LockEnvelopeError);
  assert.throws(() => decrypt(frame, { ...context, recipient_fingerprint: fingerprint(otherRecipient.publicKey) }), LockEnvelopeError);
  assert.throws(() => decrypt(frame, { ...context, source_sha: 'e'.repeat(40) }), LockEnvelopeError);
  assert.throws(() => decrypt(frame, { ...context, base_sha: 'e'.repeat(40) }), LockEnvelopeError);
  assert.throws(() => decrypt(frame, { ...context, control_sha: 'e'.repeat(40) }), LockEnvelopeError);
  assert.throws(() => decrypt(frame, { ...context, nonce: 'e'.repeat(64) }), LockEnvelopeError);
  assert.throws(() => decrypt(frame, { ...context, request_id: 'e'.repeat(64) }), LockEnvelopeError);
  assert.throws(() => decrypt(frame, { ...context, run_id: '987654322' }), LockEnvelopeError);
});

test('key input must be a genuine RSA-3072 KeyObject with exponent 65537', () => {
  let getterTouched = false;
  const fakeKey = {
    get type() { getterTouched = true; throw new Error('fixture-canary'); },
    export() { getterTouched = true; throw new Error('fixture-canary'); },
  };
  assert.throws(() => encryptReturnEnvelope({
    payloadBytes: PAYLOAD,
    recipientPublicKey: fakeKey,
    context,
    now: NOW,
  }), (error) => error instanceof LockEnvelopeError && error.message === 'Lock envelope rejected');
  assert.equal(getterTouched, false);
  assert.throws(() => encryptReturnEnvelope({
    payloadBytes: PAYLOAD,
    recipientPublicKey: nonstandardExponentRecipient.publicKey,
    context,
    now: NOW,
  }), LockEnvelopeError);
});

test('rejects frame tampering, truncation, unsupported profiles, and trailing bytes', () => {
  const offsets = [0, 4, 5, 6, 38, 70, 454, 466, 470, frame.byteLength - 1];
  for (const offset of offsets) {
    const changed = Buffer.from(frame);
    changed[offset] ^= 1;
    assert.throws(() => decrypt(changed), LockEnvelopeError, `offset ${offset}`);
  }
  for (const length of [0, 5, 70, 454, frame.byteLength - 1]) {
    assert.throws(() => decrypt(frame.subarray(0, length)), LockEnvelopeError, `length ${length}`);
  }
  assert.throws(() => decrypt(Buffer.concat([frame, Buffer.from([0])])), LockEnvelopeError);
  const badLength = Buffer.from(frame);
  badLength.writeUInt32BE(0xffff_ffff, 466);
  assert.throws(() => decrypt(badLength), LockEnvelopeError);
});

test('rejects oversized plaintext and frame input before cryptographic processing', () => {
  const tooLarge = Buffer.alloc(LOCK_ENVELOPE_LIMITS.plaintextBytes + 1);
  assert.throws(() => encrypted(context, tooLarge), LockEnvelopeError);
  assert.throws(() => decrypt(Buffer.alloc(LOCK_ENVELOPE_LIMITS.frameBytes + 1)), LockEnvelopeError);
});

test('the Linux quick profile is the sixth closed profile and the only one bound to the untrusted ref', () => {
  const name = 'core-linux-quick-return';
  const profile = RETURN_PROFILES[name];
  assert.equal(profile.id, 6);
  assert.equal(profile.concern, name);
  assert.equal(profile.kind, 'linux_quick');
  assert.equal(profile.producerJob, 'core-linux-quick-return-producer');
  assert.equal(profile.artifactMember, 'linux-quick-return-v1.enc');
  assert.equal(profile.contextDomain, 'node-feedback-return-context-v1');
  assert.equal(profile.workflowRef, 'refs/heads/untrusted');
  const quick = { ...feedbackContext(name), workflow_ref: 'refs/heads/untrusted' };
  assert.equal(returnProfileForContext(quick), profile);
  const aad = canonicalContext(quick);
  assert.ok(aad.toString('ascii').includes('\nworkflow_ref=refs/heads/untrusted\n'));
  assert.deepEqual(parseCanonicalContext(aad), quick);
  assert.throws(() => canonicalContext({ ...quick, workflow_ref: 'refs/heads/main' }), LockEnvelopeError);
  assert.throws(() => canonicalContext({ ...quick, workflow_ref: 'refs/heads/feature' }), LockEnvelopeError);
  assert.throws(() => canonicalContext({ ...quick, run_attempt: 2 }), LockEnvelopeError);
  assert.throws(() => canonicalContext({ ...quick, producer_job: 'core-build-diagnostic-return' }), LockEnvelopeError);
  assert.throws(() => canonicalContext({ ...quick, kind: 'build_diagnostics' }), LockEnvelopeError);
  for (const other of Object.keys(RETURN_PROFILES)) {
    if (other === name) continue;
    const base = feedbackContext(other);
    assert.equal(RETURN_PROFILES[other].workflowRef, undefined, other);
    assert.ok(canonicalContext(base).byteLength > 0, other);
    assert.throws(
      () => canonicalContext({ ...base, workflow_ref: 'refs/heads/untrusted' }),
      LockEnvelopeError,
      other,
    );
  }
});

test('the Linux quick profile seals a maximal fixed-size payload that only its own context opens', () => {
  const quick = { ...feedbackContext('core-linux-quick-return'), workflow_ref: 'refs/heads/untrusted' };
  const payload = Buffer.alloc(LOCK_ENVELOPE_LIMITS.plaintextBytes, 0x20);
  const sealed = encryptReturnEnvelope({
    payloadBytes: payload,
    recipientPublicKey: recipient.publicKey,
    context: quick,
    now: NOW,
  });
  assert.equal(sealed[5], 6);
  assert.equal(sealed.byteLength, 4128768 + 486);
  assert.ok(sealed.byteLength <= LOCK_ENVELOPE_LIMITS.frameBytes);
  const open = (expectedContext, key = recipient.privateKey) => decryptReturnEnvelope({
    envelope: sealed,
    recipientPrivateKey: key,
    expectedContext,
    now: NOW,
  });
  assert.deepEqual(open(quick), payload);
  assert.throws(() => open({ ...quick, nonce: '3'.repeat(64) }), LockEnvelopeError);
  assert.throws(() => open({ ...quick, expiry: quick.expiry + 1 }), LockEnvelopeError);
  assert.throws(() => open({ ...quick, run_id: '987654322' }), LockEnvelopeError);
  assert.throws(() => open(feedbackContext('core-build-diagnostic-return')), LockEnvelopeError);
  assert.throws(() => open(quick, otherRecipient.privateKey), LockEnvelopeError);
  assert.throws(() => encryptReturnEnvelope({
    payloadBytes: Buffer.alloc(LOCK_ENVELOPE_LIMITS.plaintextBytes + 1),
    recipientPublicKey: recipient.publicKey,
    context: quick,
    now: NOW,
  }), LockEnvelopeError);
});
