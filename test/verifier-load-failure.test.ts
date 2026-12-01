import { expect, test, vi } from 'vitest';
import type { Verifier } from '../src/interfaces.js';
import { createDID, resolveDIDFromLog, updateDID } from '../src/method.js';
import { defaultVerifier, VerifierLoadError } from '../src/verifier.js';
import { countVerifiedWitnessApprovals } from '../src/witness.js';
import {
  createTestDIDDocument,
  createTestSigner,
  createTestVerifier,
  createWitnessProof,
  generateTestVerificationMethod,
} from './utils.js';

// As when a bundler's lazy chunk cannot be fetched.
vi.mock('../src/utils/ed25519.js', () => {
  throw new Error('chunk failed to load');
});

test('a default verifier that cannot load its curve code is an internal error, not an invalid DID', async () => {
  const key = await generateTestVerificationMethod();
  const verifier = createTestVerifier(key);
  const { log } = await createDID({
    address: 'example.com',
    signer: createTestSigner(key),
    verifier,
    updateKeys: [key.publicKeyMultibase!],
    didDocument: createTestDIDDocument(key),
  });

  await expect(defaultVerifier.verify(new Uint8Array(64), new Uint8Array(1), new Uint8Array(32))).rejects.toThrow(
    VerifierLoadError
  );
  const result = await resolveDIDFromLog(log);

  expect(result.didResolutionMetadata.error).toBe('internalError');
  expect((await resolveDIDFromLog(log, { verifier })).didResolutionMetadata.error).toBeUndefined();
});

test('a witness check passes the load failure up instead of rejecting the proof', async () => {
  const key = await generateTestVerificationMethod();
  const signer = createTestSigner(key);
  const witness = `did:key:${key.publicKeyMultibase}`;
  const versionId = '1-QmWitnessed';
  const proof = await createWitnessProof(
    async (document, template) => ({ proof: await signer.sign({ document, proof: template! }) }),
    versionId,
    `${witness}#${key.publicKeyMultibase}`
  );

  await expect(
    countVerifiedWitnessApprovals(
      [{ versionId, proof: [proof] }],
      { threshold: 1, witnesses: [{ id: witness }] },
      defaultVerifier
    )
  ).rejects.toThrow(VerifierLoadError);
});

test('a load failure on a later entry is not reported as an invalid DID for an earlier version', async () => {
  const key = await generateTestVerificationMethod();
  const signer = createTestSigner(key);
  const working = createTestVerifier(key);
  const created = await createDID({
    address: 'example.com',
    signer,
    verifier: working,
    updateKeys: [key.publicKeyMultibase!],
    didDocument: createTestDIDDocument(key),
  });
  const { log } = await updateDID({
    log: created.log,
    signer,
    verifier: working,
    updateKeys: [key.publicKeyMultibase!],
  });
  // Verifies the first entry, then loses its curve code.
  let calls = 0;
  const verifier: Verifier = {
    verify: (...args) => (calls++ === 0 ? working.verify(...args) : defaultVerifier.verify(...args)),
  };

  const result = await resolveDIDFromLog(log, { versionNumber: 1, verifier });

  expect(result.didDocument).toBeNull();
  expect(result.didResolutionMetadata.error).toBe('internalError');
});
