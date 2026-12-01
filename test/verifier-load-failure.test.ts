import { expect, test, vi } from 'vitest';
import { createDID, resolveDIDFromLog } from '../src/method.js';
import { defaultVerifier, VerifierLoadError } from '../src/verifier.js';
import {
  createTestDIDDocument,
  createTestSigner,
  createTestVerifier,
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
