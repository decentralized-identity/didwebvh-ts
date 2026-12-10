import type { DIDResolutionResult } from 'did-resolver';
import { DEFAULT_TTL_SECONDS, METHOD, SCID_PLACEHOLDER } from './constants.js';
import { prepareDeactivationEntry, prepareGenesisEntry, prepareUpdateEntry } from './core/entries.js';
import { resolveLog, resolveLogWithWitnessResults, resolveWitnessCandidateRequirement } from './core/resolution.js';
import { computeWitnessRequirementChecks, toWitnessRequirement } from './core/witness-requirements.js';
import { createDataIntegrityProofTemplate, signDataIntegrityProof } from './cryptography.js';
import { generateParallelDidWeb } from './did-document.js';
import type {
  CreateDIDOptions,
  CreateDIDResult,
  DeactivateDIDOptions,
  DeactivateDIDResult,
  DIDLog,
  DIDLogEntry,
  DIDResolutionMeta,
  MigrateDIDOptions,
  ResolutionOptions,
  UpdateDIDOptions,
  UpdateDIDResult,
  VerifyWitnessProofsOptions,
  WitnessProofFileEntry,
  WitnessRequirement,
  WitnessSigningOptions,
  WitnessVerificationResult,
} from './interfaces.js';
import { hasNonAscii, normalizeDidAddress, parseCanonicalAddress, parseDidWebvhIdentifier } from './parser.js';
import { mapErrorToCode, toErrorResult, toResolutionResult, validateSingleVersionSelector } from './resolver-result.js';
import {
  createDate,
  createNextVersionTime,
  MAX_FUTURE_SKEW_MS,
  validateUtcIso8601NotInFuture,
} from './utils/iso8601-datetime.js';
import { normalizeUpdateKeys, parseDidKeyDid, parseDidKeyVerificationMethod } from './utils/verification-methods.js';
import { fetchLogFromIdentifier, requireDidDocumentId } from './utils.js';
import { defaultVerifier } from './verifier.js';
import { validateWitnessParameter } from './witness.js';

const buildMetaFromEntry = (entry: DIDLogEntry): DIDResolutionMeta => {
  return {
    versionId: entry.versionId,
    versionTime: entry.versionTime,
    created: entry.versionTime,
    updated: entry.versionTime,
    scid: entry.parameters.scid ?? '',
    ttl:
      entry.parameters.ttl !== undefined && entry.parameters.ttl !== null
        ? String(entry.parameters.ttl)
        : DEFAULT_TTL_SECONDS,
    updateKeys: entry.parameters.updateKeys ?? [],
    portable: entry.parameters.portable ?? false,
    nextKeyHashes: entry.parameters.nextKeyHashes ?? [],
    prerotation: (entry.parameters.nextKeyHashes?.length ?? 0) > 0,
    // A deprecated null witness clears witnessing, like {}.
    witness: entry.parameters.witness ?? {},
    watchers: entry.parameters.watchers ?? [],
    deactivated: entry.parameters.deactivated ?? false,
  };
};

const mergeMetaFromEntry = ({
  previousMeta,
  entry,
  nextKeyHashes,
  deactivated,
}: {
  previousMeta: DIDResolutionMeta;
  entry: DIDLogEntry;
  nextKeyHashes?: string[];
  deactivated?: boolean;
}): DIDResolutionMeta => {
  const resolvedNextKeyHashes = nextKeyHashes ?? previousMeta.nextKeyHashes;

  return {
    ...previousMeta,
    versionId: entry.versionId,
    versionTime: entry.versionTime,
    updated: entry.versionTime,
    updateKeys: entry.parameters.updateKeys ?? previousMeta.updateKeys,
    portable: entry.parameters.portable ?? previousMeta.portable,
    ttl:
      entry.parameters.ttl !== undefined && entry.parameters.ttl !== null
        ? String(entry.parameters.ttl)
        : previousMeta.ttl,
    nextKeyHashes: resolvedNextKeyHashes,
    prerotation: resolvedNextKeyHashes.length > 0,
    witness: entry.parameters.witness ?? previousMeta.witness,
    watchers: entry.parameters.watchers ?? previousMeta.watchers,
    deactivated: deactivated ?? entry.parameters.deactivated ?? previousMeta.deactivated,
  };
};

/**
 * Creates a new did:webvh DID and initial DID log.
 * updateKeys accepts Ed25519 multikeys or did:key identifiers (with an optional
 * matching fragment); entries and metadata always contain bare multikeys.
 *
 * @param options DID creation options.
 * @returns The created DID, resolved document, and DID log.
 */
export const createDID = async (options: CreateDIDOptions): Promise<CreateDIDResult> => {
  if (!options.updateKeys) {
    throw new Error('Update keys not supplied');
  }
  options = { ...options, updateKeys: normalizeUpdateKeys(options.updateKeys) };

  if (options.witness?.witnesses && options.witness.witnesses.length > 0) {
    validateWitnessParameter(options.witness);
  }

  const addressInput = options.address;
  if (!addressInput) {
    throw new Error('Address must be provided');
  }

  const normalizedAddress = normalizeDidAddress({
    address: addressInput,
    scid: SCID_PLACEHOLDER,
    paths: options.paths,
    context: 'createDID path segments',
  });
  if (options.created) {
    validateUtcIso8601NotInFuture(options.created, 'createDID created');
  }
  const createdDate = options.created ?? createDate();

  const { entry } = await prepareGenesisEntry({
    options,
    did: normalizedAddress.did,
    createdDate,
  });

  const didId = requireDidDocumentId(entry.state.id);
  const webDoc = options.alsoKnownAsWeb ? generateParallelDidWeb(didId, entry.state) : undefined;

  return {
    did: didId,
    doc: entry.state,
    meta: buildMetaFromEntry(entry),
    log: [entry],
    ...(webDoc ? { webDoc } : {}),
  };
};

/**
 * Resolves a DID by fetching and validating its DID log.
 *
 * @param did The DID to resolve.
 * @param options Optional resolver settings.
 * @returns The resolved DID result with resolution metadata.
 */
export const resolveDID = async (did: string, options: ResolutionOptions = {}): Promise<DIDResolutionResult> => {
  const verifier = options.verifier ?? defaultVerifier;
  const selectorError = validateSingleVersionSelector(options);
  if (selectorError) {
    return toErrorResult(selectorError.code, selectorError.detail, { problemType: selectorError.problemType });
  }

  try {
    // Validate the requested identifier before asking the caller to locate a controlled log.
    const { scid } = parseDidWebvhIdentifier(did, 'DID');
    const controlledLog = options.resolveControlledDid ? await options.resolveControlledDid(did) : undefined;
    const log = controlledLog ?? (await fetchLogFromIdentifier(did, options.fetch));
    const result = await resolveLog(log, { ...options, verifier, scid, requestedDid: did });
    return toResolutionResult(result);
  } catch (e) {
    const message = e instanceof Error ? e.message : String(e);
    return toErrorResult(mapErrorToCode(e), message);
  }
};

/**
 * Resolves a DID from an in-memory DID log.
 *
 * @param log In-memory DID log entries.
 * @param options Optional resolver settings.
 * @returns The resolved DID result with resolution metadata.
 */
export const resolveDIDFromLog = async (log: DIDLog, options: ResolutionOptions = {}): Promise<DIDResolutionResult> => {
  const verifier = options.verifier ?? defaultVerifier;
  const selectorError = validateSingleVersionSelector(options);
  if (selectorError) {
    return toErrorResult(selectorError.code, selectorError.detail, { problemType: selectorError.problemType });
  }
  try {
    const result = await resolveLog(log, { ...options, verifier });
    return toResolutionResult(result);
  } catch (e) {
    const message = e instanceof Error ? e.message : String(e);
    return toErrorResult(mapErrorToCode(e), message);
  }
};

/**
 * Migrates a portable DID with a percent-encoded U-label domain to its A-label form
 * by appending a signed update that retains the SCID and log history.
 *
 * @param options DID update options with a U-label `address` at the DID's current location.
 * @returns The migrated DID, resolved document, and updated DID log.
 */
export const migrateDID = async (options: MigrateDIDOptions): Promise<UpdateDIDResult> => {
  if (options.updateKeys !== undefined) {
    options = { ...options, updateKeys: normalizeUpdateKeys(options.updateKeys) };
  }
  const lastMeta = (
    await resolveLog(options.log, {
      verifier: options.verifier,
      witnessProofs: options.witnessProofs,
      fetch: options.fetch,
    })
  ).meta;
  const lastEntry = options.log[options.log.length - 1];
  const lastDid = requireDidDocumentId(lastEntry.state.id);
  const previous = parseDidWebvhIdentifier(lastDid, 'last entry state.id');
  if (!hasNonAscii(previous.canonicalHost)) {
    throw new Error('migrateDID requires a percent-encoded U-label DID');
  }
  if (!lastMeta.portable) {
    throw new Error('Cannot migrate DID: portability is disabled');
  }
  if (!options.address) {
    throw new Error('migrateDID requires a U-label address');
  }
  if (options.address.startsWith(`did:${METHOD}:`)) {
    const inputDid = parseDidWebvhIdentifier(options.address, 'migration address');
    if (inputDid.scid !== previous.scid) {
      throw new Error('Migration address must retain the existing SCID');
    }
  }
  const input = parseCanonicalAddress(options.address, { scid: previous.scid });
  if (!hasNonAscii(input.decodedHost)) {
    throw new Error('migrateDID requires a U-label address, not an A-label address');
  }
  const canonicalPrevious = normalizeDidAddress({
    address: lastDid,
    scid: previous.scid,
    context: 'migrateDID previous DID',
  });
  const candidate = normalizeDidAddress({
    address: options.address,
    scid: previous.scid,
    paths: options.paths,
    fallbackPaths: previous.paths ?? [],
    context: 'migrateDID address',
  });
  if (candidate.did !== canonicalPrevious.did) {
    throw new Error('Migration address must have the same host, port and path as the existing DID');
  }
  if (options.didDocument?.id && options.didDocument.id !== lastDid && options.didDocument.id !== candidate.did) {
    throw new Error('Migration DID document id must match the existing or A-label DID');
  }
  return appendUpdateEntry(options, lastMeta, candidate.did);
};

/**
 * Updates an existing DID log with a new entry.
 * Supplied updateKeys are normalized from Ed25519 multikeys or did:key identifiers
 * to bare multikeys before preparation, including pre-rotation hash checks.
 *
 * @param options DID update options.
 * @returns The updated DID, resolved document, and DID log.
 */
export const updateDID = async (options: UpdateDIDOptions): Promise<UpdateDIDResult> => {
  if (options.updateKeys !== undefined) {
    options = { ...options, updateKeys: normalizeUpdateKeys(options.updateKeys) };
  }
  const lastMeta = (
    await resolveLog(options.log, {
      verifier: options.verifier,
      witnessProofs: options.witnessProofs,
      fetch: options.fetch,
    })
  ).meta;
  return appendUpdateEntry(options, lastMeta);
};

/**
 * Signs and appends an update entry to a log whose current state has already been
 * resolved and verified as `lastMeta`. `nextDid`, when supplied, is a pre-validated
 * identity that replaces `options.address` resolution.
 */
const appendUpdateEntry = async (
  options: UpdateDIDOptions,
  lastMeta: DIDResolutionMeta,
  nextDid?: string
): Promise<UpdateDIDResult> => {
  const log = options.log;
  const lastEntry = log[log.length - 1];
  const currentUpdateKeys = options.updateKeys;
  if (lastMeta.deactivated) {
    throw new Error('Cannot update deactivated DID');
  }
  if (lastMeta.prerotation && currentUpdateKeys === undefined) {
    throw new Error('updateKeys must be provided while pre-rotation is active');
  }
  const versionNumber = log.length + 1;
  if (options.updated) {
    validateUtcIso8601NotInFuture(options.updated, 'updateDID updated', MAX_FUTURE_SKEW_MS);
  }
  const createdDate = createNextVersionTime(lastMeta.updated, options.updated, createDate);

  const { entry, resolvedNextKeyHashes } = await prepareUpdateEntry({
    options,
    lastEntry,
    lastMeta,
    versionNumber,
    createdDate,
    nextDid,
  });

  const meta = mergeMetaFromEntry({
    previousMeta: lastMeta,
    entry,
    nextKeyHashes: resolvedNextKeyHashes ?? lastMeta.nextKeyHashes,
  });

  const hasWebAlias = (entry.state.alsoKnownAs ?? []).some((alias: string) => alias.startsWith('did:web:'));
  const updatedDidId = requireDidDocumentId(entry.state.id);
  const webDoc = hasWebAlias ? generateParallelDidWeb(updatedDidId, entry.state) : undefined;

  return {
    did: updatedDidId,
    doc: entry.state,
    meta,
    log: [...log, entry],
    ...(webDoc ? { webDoc } : {}),
  };
};

/**
 * Deactivates an existing DID by appending a deactivation entry, which writes
 * `updateKeys: []` unless the caller supplies `updateKeys`.
 * Supplied updateKeys are normalized from Ed25519 multikeys or did:key identifiers
 * to bare multikeys before preparation.
 *
 * A DID with pre-rotation active is refused: an entry under pre-rotation must
 * carry the pre-committed keys, so it cannot also empty `updateKeys`. Call
 * `updateDID` with `nextKeyHashes: []` first, then deactivate.
 *
 * @param options DID deactivation options.
 * @returns The deactivated DID result and updated DID log.
 */
export const deactivateDID = async (options: DeactivateDIDOptions): Promise<DeactivateDIDResult> => {
  if (options.updateKeys !== undefined) {
    options = { ...options, updateKeys: normalizeUpdateKeys(options.updateKeys) };
  }
  const log = options.log;
  const lastEntry = log[log.length - 1];
  const lastMeta = (
    await resolveLog(log, { verifier: options.verifier, witnessProofs: options.witnessProofs, fetch: options.fetch })
  ).meta;
  if (lastMeta.deactivated) {
    throw new Error('DID already deactivated');
  }
  if (lastMeta.prerotation) {
    throw new Error(
      'Cannot deactivate while pre-rotation is active; call updateDID with nextKeyHashes: [] first, then deactivate'
    );
  }
  const versionNumber = log.length + 1;
  const createdDate = createNextVersionTime(lastMeta.updated, undefined, createDate);

  const { entry } = await prepareDeactivationEntry({
    options,
    lastEntry,
    lastMeta,
    versionNumber,
    createdDate,
  });

  const meta = mergeMetaFromEntry({
    previousMeta: lastMeta,
    entry,
    // Deactivation closes any pending rotation, matching the entry's parameters.
    nextKeyHashes: [],
    deactivated: true,
  });

  const didId = requireDidDocumentId(entry.state.id);

  return {
    did: didId,
    doc: entry.state,
    meta,
    log: [...log, entry],
  };
};

/**
 * Signs the final entry of a validated candidate log as an authorized witness.
 *
 * @param options Trusted log (empty for genesis signing), candidate log, witness signer, and historical proofs.
 * @returns A witness proof file entry containing exactly one proof for the candidate entry.
 * @throws If input validation, candidate-log validation, prior witness-threshold checks, signer
 * eligibility/verification-method validation, or proof signing fails.
 */
export const signWitnessProofEntry = async (options: WitnessSigningOptions): Promise<WitnessProofFileEntry> => {
  if (!Array.isArray(options.witnessProofs)) {
    throw new Error('witnessProofs is required; pass [] for an empty witness list');
  }
  const isGenesisSigning = options.trustedLog.length === 0;
  if (isGenesisSigning && options.candidateLog.length !== 1) {
    throw new Error('Genesis candidateLog must contain exactly one genesis entry');
  }
  if (!isGenesisSigning && options.candidateLog.length !== options.trustedLog.length + 1) {
    throw new Error('candidateLog must contain exactly one entry more than trustedLog');
  }
  if (!options.witnessSigner) {
    throw new Error('witnessSigner is required');
  }

  const verifier = options.verifier ?? defaultVerifier;
  const candidateEntry = options.candidateLog[options.candidateLog.length - 1];
  const trustedTip = options.trustedLog.at(-1);
  const requirement = await resolveWitnessCandidateRequirement(options.candidateLog, trustedTip?.versionId, {
    verifier,
    witnessProofs: options.witnessProofs,
  });
  if (!requirement?.witnesses?.length) {
    throw new Error('Candidate entry is not governed by an active witness requirement');
  }

  const signerVerificationMethod = options.witnessSigner.getVerificationMethodId();
  const signerDid = parseDidKeyVerificationMethod(signerVerificationMethod).did;
  const isMember = requirement.witnesses.some((witness) => parseDidKeyDid(witness.id).did === signerDid);
  if (!isMember) {
    throw new Error(`Witness signer is not a member of the governing witness list: ${signerDid}`);
  }

  const proofTemplate = createDataIntegrityProofTemplate({
    verificationMethod: signerVerificationMethod,
    proofPurpose: 'assertionMethod',
  });
  const proof = await signDataIntegrityProof(
    { versionId: candidateEntry.versionId },
    proofTemplate,
    options.witnessSigner
  );
  return { versionId: candidateEntry.versionId, proof: [proof] };
};

/**
 * Derives the witness approvals required for each entry in a DID log that requires witnessing.
 *
 * @param log The DID log to inspect.
 * @returns The witness requirements for each entry that requires witnessing.
 */
export const getWitnessRequirements = (log: DIDLog): WitnessRequirement[] => {
  const checks = computeWitnessRequirementChecks(log);

  return checks.map(toWitnessRequirement);
};

/**
 * Verifies that every witness requirement in a DID log is satisfied by the locally supplied
 * witness proofs without network fetch.
 *
 * @param options The DID log, witness proofs, and optional verifier.
 * @returns Per-entry witness requirements annotated with counted approvals and satisfaction.
 * @throws If the log or supplied proofs fail any non-witness-threshold verification,
 * including the per-version witness proof limit.
 */
export const verifyWitnessProofs = async (options: VerifyWitnessProofsOptions): Promise<WitnessVerificationResult> => {
  const { witnessChecks: checkOutcomes } = await resolveLogWithWitnessResults(options.log, {
    witnessProofs: options.witnessProofs,
    verifier: options.verifier ?? defaultVerifier,
  });

  const requirements = checkOutcomes.map((check) => ({
    ...toWitnessRequirement(check),
    approvals: check.approvals,
    satisfied: check.satisfied,
  }));

  return {
    verified: requirements.every((requirement) => requirement.satisfied),
    requirements,
    rejectedProofs: checkOutcomes.flatMap((check) => check.rejectedProofs),
  };
};
