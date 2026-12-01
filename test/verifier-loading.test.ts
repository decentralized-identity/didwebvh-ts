import { expect, test, vi } from 'vitest';
import { createDID, resolveDIDFromLog } from '../src/method.js';
import {
  createTestDIDDocument,
  createTestSigner,
  createTestVerifier,
  generateTestVerificationMethod,
} from './utils.js';

// Counts loads of the module that holds the default verifier's curve code.
const curves = vi.hoisted(() => ({ loads: 0 }));
vi.mock('../src/utils/ed25519.js', async (importOriginal) => {
  curves.loads += 1;
  return importOriginal();
});

test('the default verifier loads its curve code only when a caller relies on it', async () => {
  const key = await generateTestVerificationMethod();
  const verifier = createTestVerifier(key);
  const { log } = await createDID({
    address: 'example.com',
    signer: createTestSigner(key),
    verifier,
    updateKeys: [key.publicKeyMultibase!],
    didDocument: createTestDIDDocument(key),
  });
  const verify = vi.fn(verifier.verify.bind(verifier));

  const withOwnVerifier = await resolveDIDFromLog(log, { verifier: { verify } });

  expect(withOwnVerifier.didResolutionMetadata.error).toBeUndefined();
  expect(verify).toHaveBeenCalled();
  expect(curves.loads).toBe(0);

  const withDefault = await resolveDIDFromLog(log);

  expect(withDefault.didResolutionMetadata.error).toBeUndefined();
  expect(curves.loads).toBe(1);
});
