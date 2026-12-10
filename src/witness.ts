import type {
  DataIntegrityProof,
  Verifier,
  WitnessEntry,
  WitnessParameterResolution,
  WitnessProofFileEntry,
  WitnessProofRejection,
} from './interfaces.js';
import { concatBuffers } from './utils/buffer.js';
import { canonicalizeStrict } from './utils/canonicalize.js';
import { createHash } from './utils/crypto.js';
import { multibaseDecode } from './utils/multiformats.js';
import { parseDidKeyDid, parseDidKeyVerificationMethod } from './utils/verification-methods.js';
import { VerifierLoadError } from './verifier.js';

export function hasActiveWitnessRequirement(
  witness?: WitnessParameterResolution | null
): witness is WitnessParameterResolution {
  if (!witness?.witnesses || witness.witnesses.length === 0) {
    return false;
  }

  return (witness.threshold ?? 0) > 0;
}

export function validateWitnessParameter(witness: WitnessParameterResolution): void {
  if (!witness.witnesses || !Array.isArray(witness.witnesses) || witness.witnesses.length === 0) {
    throw new Error('Witness list cannot be empty');
  }

  const { threshold } = witness as { threshold: unknown };
  // did:webvh v1.0 requires a JSON integer; strings and fractions are rejected rather than coerced.
  if (threshold !== undefined && !Number.isInteger(threshold)) {
    throw new Error(`Witness threshold must be an integer: ${JSON.stringify(threshold)}`);
  }
  if (threshold === undefined || (threshold as number) < 1 || (threshold as number) > witness.witnesses.length) {
    throw new Error('Witness threshold must be between 1 and the number of witnesses');
  }

  const ids = new Set<string>();
  for (const w of witness.witnesses) {
    const parsedDid = (() => {
      try {
        return parseDidKeyDid(w.id);
      } catch {
        throw new Error('Witness DIDs must be did:key format');
      }
    })();

    // did:webvh v1.0 requires witness keys to be Ed25519 multikeys.
    const keyBytes = multibaseDecode(parsedDid.keyMultibase).bytes;
    if (keyBytes.length < 2 || keyBytes[0] !== 0xed || keyBytes[1] !== 0x01) {
      throw new Error(`Witness DID key type must be Ed25519 (multicodec 0xed01): ${w.id}`);
    }

    if (ids.has(parsedDid.did)) {
      throw new Error(`Duplicate witness id: ${w.id}`);
    }
    ids.add(parsedDid.did);
  }
}

export function countWitnessApprovals(proofs: DataIntegrityProof[], witnesses: WitnessEntry[]): number {
  const processed = new Set<string>();
  const witnessesByDid = new Map(
    witnesses.map((witness) => {
      const parsedDid = parseDidKeyDid(witness.id);
      return [parsedDid.did, witness];
    })
  );

  for (const proof of proofs) {
    const parsedVerificationMethod = parseDidKeyVerificationMethod(proof.verificationMethod);
    const witness = witnessesByDid.get(parsedVerificationMethod.did);
    if (witness) {
      if (proof.cryptosuite !== 'eddsa-jcs-2022') {
        throw new Error('Invalid witness proof cryptosuite');
      }
      processed.add(witness.id);
    }
  }

  return processed.size;
}

function prepareWitnessProof(proof: DataIntegrityProof) {
  let code: WitnessProofRejection['code'] = 'invalid-signature';
  try {
    if (proof.type !== 'DataIntegrityProof') {
      code = 'invalid-proof-type';
      throw new Error('Invalid witness proof type');
    }

    if (proof.proofPurpose !== 'assertionMethod') {
      code = 'invalid-proof-purpose';
      throw new Error('Invalid witness proof purpose');
    }

    if (proof.cryptosuite !== 'eddsa-jcs-2022') {
      code = 'invalid-cryptosuite';
      throw new Error('Invalid witness proof cryptosuite');
    }

    let parsedVerificationMethod: ReturnType<typeof parseDidKeyVerificationMethod>;
    try {
      parsedVerificationMethod = parseDidKeyVerificationMethod(proof.verificationMethod);
    } catch {
      code = 'invalid-verification-method';
      throw new Error(`Invalid verification method ${proof.verificationMethod}`);
    }

    return {
      valid: true as const,
      did: parsedVerificationMethod.did,
      publicKeyMultibase: parsedVerificationMethod.keyMultibase,
    };
  } catch (error) {
    if (error instanceof VerifierLoadError) throw error;
    return {
      valid: false as const,
      code,
      message: error instanceof Error ? error.message : String(error),
    };
  }
}

async function verifyPreparedWitnessProof(
  proofSet: WitnessProofFileEntry,
  proof: DataIntegrityProof,
  publicKeyMultibase: string | undefined,
  verifier: Verifier
) {
  let code: WitnessProofRejection['code'] = 'invalid-signature';
  try {
    if (!publicKeyMultibase) {
      code = 'invalid-verification-method';
      throw new Error(`Verification Method ${proof.verificationMethod} not found`);
    }

    let publicKey: Uint8Array;
    try {
      publicKey = multibaseDecode(publicKeyMultibase).bytes;
    } catch {
      code = 'invalid-public-key';
      throw new Error(`Invalid public key in verification method ${proof.verificationMethod}`);
    }
    if (publicKey.length !== 34) {
      code = 'invalid-public-key';
      throw new Error(`Invalid public key length ${publicKey.length} (should be 34 bytes)`);
    }

    const { proofValue, ...proofWithoutValue } = proof;
    let signature: Uint8Array;
    try {
      signature = multibaseDecode(proofValue).bytes;
    } catch {
      code = 'invalid-signature';
      throw new Error('Invalid witness proof signature encoding');
    }

    // Verify against the proof entry's own versionId; later proofs approve earlier entries cumulatively.
    const canonicalizedData = canonicalizeStrict({ versionId: proofSet.versionId });
    const canonicalizedProof = canonicalizeStrict(proofWithoutValue);
    const dataHash = await createHash(canonicalizedData);
    const proofHash = await createHash(canonicalizedProof);
    const input = concatBuffers(proofHash, dataHash);

    const verified = await verifier.verify(signature, input, publicKey.slice(2));
    if (!verified) {
      code = 'invalid-signature';
      throw new Error('Invalid witness proof signature');
    }
    return { verified: true as const };
  } catch (error) {
    if (error instanceof VerifierLoadError) throw error;
    return {
      verified: false as const,
      code,
      message: error instanceof Error ? error.message : String(error),
    };
  }
}

export async function countVerifiedWitnessApprovals(
  witnessProofs: WitnessProofFileEntry[],
  currentWitness: WitnessParameterResolution,
  verifier?: Verifier,
  verifiedWitnesses?: Set<string>
): Promise<{ approvals: number; rejectedProofs: WitnessProofRejection[] }> {
  if (!verifier) {
    throw new Error('Verifier implementation is required');
  }

  let approvals = 0;
  const rejectedProofs: WitnessProofRejection[] = [];
  const processedWitnesses = verifiedWitnesses ?? new Set<string>();
  const witnessesByDid = new Map(
    (currentWitness.witnesses ?? []).map((witness) => {
      const parsedDid = parseDidKeyDid(witness.id);
      return [parsedDid.did, witness];
    })
  );

  for (const proofSet of witnessProofs) {
    for (const [proofIndex, proof] of proofSet.proof.entries()) {
      let code: WitnessProofRejection['code'] = 'invalid-signature';
      try {
        const preparation = prepareWitnessProof(proof);
        if (!preparation.valid) {
          code = preparation.code;
          throw new Error(preparation.message);
        }

        const witness = witnessesByDid.get(preparation.did);
        if (!witness) {
          code = 'unknown-witness';
          throw new Error(`Witness is not in the active witness list: ${preparation.did}`);
        }
        if (processedWitnesses.has(witness.id)) {
          code = 'duplicate-witness';
          throw new Error(`Witness has already provided an approval: ${witness.id}`);
        }

        const verificationResult = await verifyPreparedWitnessProof(
          proofSet,
          proof,
          preparation.publicKeyMultibase,
          verifier
        );
        if (!verificationResult.verified) {
          code = verificationResult.code;
          throw new Error(verificationResult.message);
        }

        approvals++;
        processedWitnesses.add(witness.id);
      } catch (error) {
        if (error instanceof VerifierLoadError) throw error;
        const message = error instanceof Error ? error.message : String(error);
        rejectedProofs.push({
          proofVersionId: proofSet.versionId,
          proofIndex,
          verificationMethod: proof.verificationMethod,
          code,
          message,
        });
      }
    }
  }

  return { approvals, rejectedProofs };
}
