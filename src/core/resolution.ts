import type { DIDDocument } from 'did-resolver';
import {
  assertDefinedParameters,
  assertSupportedGenesis,
  assertValidNextKeyHashes,
  documentStateIsValid,
  hashChainIsValid,
  newKeysAreInNextKeys,
  scidIsFromHash,
} from '../assertions.js';
import { DEFAULT_TTL_SECONDS, METHOD_PARAMETER_KEYS, METHOD_PROTOCOL_V1_0, SCID_PLACEHOLDER } from '../constants.js';
import { addDefaultDidWebvhServices } from '../did-document.js';
import type {
  DIDLog,
  DIDLogEntry,
  DIDResolutionMeta,
  FetchLike,
  ResolutionOptions,
  Verifier,
  WitnessProofFileEntry,
  WitnessRequirement,
} from '../interfaces.js';
import { parseDidWebvhIdentifier } from '../parser.js';
import { buildProblemDetails } from '../resolver-result.js';
import { deriveHash } from '../utils/crypto.js';
import { MAX_FUTURE_SKEW_MS, parseUtcIso8601VersionTime } from '../utils/iso8601-datetime.js';
import {
  deepClone,
  fetchWitnessProofs,
  parseAndValidateVersionId,
  replaceValueInObject,
  requireDidDocumentId,
} from '../utils.js';
import { VerifierLoadError } from '../verifier.js';
import { countVerifiedWitnessApprovals, validateWitnessParameter } from '../witness.js';
import {
  getRequiredWitnessForEntry,
  type RequiredWitnessCheck,
  toWitnessRequirement,
  transitionWitnessState,
  type WitnessCheckResult,
} from './witness-requirements.js';

const hasOwn = <K extends PropertyKey>(obj: object, key: K): obj is Record<K, unknown> => Object.hasOwn(obj, key);

interface ResolutionSnapshot {
  did: string;
  doc: DIDDocument | null;
  meta: DIDResolutionMeta;
}

interface ResolverContext {
  meta: DIDResolutionMeta;
  host: string;
  previousVersionTime: Date | undefined;
  did: string;
  doc: DIDDocument | null;
  resolvedSnapshot: ResolutionSnapshot | null;
  lastValidSnapshot: ResolutionSnapshot | null;
  validatedEntryCount: number;
  selectedEntryCount: number | null;
  requiredWitnessChecks: RequiredWitnessCheck[];
  witnessChecks?: WitnessCheckResult[];
  didIdMatchCount: number;
}

interface ParsedResolutionEntryContext {
  entry: DIDLogEntry;
  parsedVersion: {
    versionId: string;
    version: string;
    versionNumber: number;
    entryHash: string;
  };
  currentVersionTime: Date;
  parsedStateDid: ReturnType<typeof parseDidWebvhIdentifier>;
}

type InternalResolutionOptions = ResolutionOptions & {
  requestedDid?: string;
};

/**
 * Resolves a DID log and enforces every applicable witness threshold.
 *
 * @param log The DID log to resolve.
 * @param options Internal resolution options, including verifier and witness proofs.
 * @returns The resolved DID, document, and metadata.
 * @throws If the log is invalid or an applicable witness threshold is not met.
 */
export const resolveLog = async (
  log: DIDLog,
  options: InternalResolutionOptions = {}
): Promise<{ did: string; doc: DIDDocument | null; meta: DIDResolutionMeta }> => {
  const { result, witnessChecks } = await resolveLogWithWitnessResults(log, options);
  const failedCheck = witnessChecks.find((check) => !check.satisfied);
  if (failedCheck) {
    throw new Error(
      `Witness threshold not met for version ${failedCheck.targetVersionId}: got ${failedCheck.approvals}, need ${failedCheck.witness.threshold}`
    );
  }
  return result;
};

/**
 * Resolves a candidate log once and enforces historical witness thresholds
 * while returning the requirement governing its final entry. For continuation
 * signing, when a trusted tip is supplied, confirms that the candidate prefix
 * reaches that tip. Genesis signing supplies no trusted tip and skips this
 * continuity check.
 */
export const resolveWitnessCandidateRequirement = async (
  candidateLog: DIDLog,
  trustedTipVersionId: string | undefined,
  options: { verifier: Verifier; witnessProofs: WitnessProofFileEntry[] }
): Promise<WitnessRequirement | undefined> => {
  const { witnessChecks } = await resolveLogWithWitnessResults(candidateLog, options);
  const candidateEntry = candidateLog.at(-1);
  const candidateTipVersionId = candidateEntry?.versionId;
  const candidatePrefixTipVersionId = candidateLog.at(-2)?.versionId;

  if (trustedTipVersionId !== undefined && candidatePrefixTipVersionId !== trustedTipVersionId) {
    throw new Error('Candidate log does not extend the trusted log tip');
  }

  const failedHistoricalCheck = witnessChecks.find(
    (check) => check.targetVersionId !== candidateTipVersionId && !check.satisfied
  );
  if (failedHistoricalCheck) {
    throw new Error(
      `Witness threshold not met for version ${failedHistoricalCheck.targetVersionId}: got ${failedHistoricalCheck.approvals}, need ${failedHistoricalCheck.witness.threshold}`
    );
  }

  const candidateRequirement = witnessChecks.find((check) => check.targetVersionId === candidateTipVersionId);
  if (!candidateRequirement) {
    return undefined;
  }

  return toWitnessRequirement(candidateRequirement);
};

/**
 * Resolves a DID log and evaluates all applicable witness proofs, returning the
 * computed witness results without strictly enforcing their thresholds.
 * Structural, cryptographic, and non-witness integrity failures still throw;
 * only an unmet witness threshold is returned as an unsatisfied result.
 *
 * @param log The DID log to resolve.
 * @param options Internal resolution options, including verifier and witness proofs.
 * @returns The resolved DID result and per-entry witness results.
 * @throws If the log is structurally invalid or fails non-witness validation.
 */
export const resolveLogWithWitnessResults = async (
  log: DIDLog,
  options: InternalResolutionOptions = {}
): Promise<{
  result: { did: string; doc: DIDDocument | null; meta: DIDResolutionMeta };
  witnessChecks: WitnessCheckResult[];
}> => {
  // Stage 1: initialize resolution input and context.
  const logEntries = log.map((l) => deepClone(l));
  if (logEntries.length === 0) {
    throw new Error(`Log identity binding check failed: no entries to process`);
  }
  assertSupportedGenesis(logEntries);
  const resolverContext = createInitialResolverContext();
  const hasExplicitHistoricalSelector =
    options.versionNumber !== undefined || options.versionId !== undefined || options.versionTime !== undefined;
  let logTraversalSucceeded = false;

  try {
    // Stage 2: process log entries. Historical selectors may preserve a result
    // when a later log entry is invalid, but witness retrieval errors must not
    // be handled by that fallback.
    await processResolvedLogEntries({
      resolverContext,
      logEntries,
      options,
    });
    logTraversalSucceeded = true;
  } catch (e) {
    if (e instanceof VerifierLoadError) throw e;
    // Stage 3: preserve a captured historical result when possible.
    const resolvedSnapshot = resolverContext.resolvedSnapshot;
    if (!resolvedSnapshot) {
      throw e;
    }

    const message = e instanceof Error ? e.message : String(e);
    resolvedSnapshot.meta.error = 'invalidDid';
    resolvedSnapshot.meta.problemDetails = buildProblemDetails('invalidDid', message);
  }

  const maxWitnessVersionNumber = logTraversalSucceeded ? undefined : resolverContext.selectedEntryCount;
  if (maxWitnessVersionNumber === null) {
    throw new Error('DID resolution failed: No selected version available for witness validation');
  }
  await finalizeResolutionChecks({
    resolverContext,
    options,
    logEntries: logTraversalSucceeded ? logEntries : logEntries.slice(0, resolverContext.validatedEntryCount),
    maxWitnessVersionNumber,
  });

  // Stage 4: finalize fallback selection and shape the response.
  let resolvedSnapshot = resolverContext.resolvedSnapshot;

  if (!resolvedSnapshot && hasExplicitHistoricalSelector) {
    const lastValidSnapshot = resolverContext.lastValidSnapshot;
    if (!lastValidSnapshot) {
      throw new Error('DID resolution failed: No valid result available for explicit selector');
    }

    const result = {
      did: lastValidSnapshot.did,
      doc: null,
      meta: {
        ...lastValidSnapshot.meta,
        error: 'notFound' as const,
        problemDetails: buildProblemDetails(
          'notFound',
          'The supplied explicit version selector did not match any entry in the DID log.',
          { title: 'The requested DID version was not found.' }
        ),
      },
    };
    return { result, witnessChecks: resolverContext.witnessChecks ?? [] };
  }

  if (!resolvedSnapshot) {
    resolvedSnapshot = resolverContext.lastValidSnapshot;
    if (resolvedSnapshot && !resolvedSnapshot.meta.deactivated) {
      resolvedSnapshot = {
        ...resolvedSnapshot,
        doc: resolvedSnapshot.doc ?? null,
      };
    }

    resolverContext.resolvedSnapshot = resolvedSnapshot;
  }

  if (!resolvedSnapshot?.meta) {
    throw new Error('DID resolution failed: No valid metadata found');
  }

  if (!resolvedSnapshot.did) {
    throw new Error('DID resolution failed: No valid identifier found');
  }

  // Deactivation is a DID-global state. Historical selectors keep the historical
  // document, while non-historical resolution nulls the document when deactivated.
  if (hasExplicitHistoricalSelector) {
    if (resolverContext.meta.deactivated) {
      resolvedSnapshot = markResolvedSnapshotDeactivated({ resolvedSnapshot, resolverContext });
    }
  } else if (resolvedSnapshot.meta.deactivated) {
    resolvedSnapshot = markResolvedSnapshotDeactivated({ resolvedSnapshot, resolverContext });
    const result = {
      did: resolvedSnapshot.did,
      doc: null,
      meta: resolvedSnapshot.meta,
    };
    return { result, witnessChecks: resolverContext.witnessChecks ?? [] };
  }

  if (!resolvedSnapshot.doc) {
    throw new Error('DID resolution failed: No valid document found');
  }

  const result = {
    did: resolvedSnapshot.did,
    doc: resolvedSnapshot.doc,
    meta: resolvedSnapshot.meta,
  };
  return { result, witnessChecks: resolverContext.witnessChecks ?? [] };
};

const markResolvedSnapshotDeactivated = ({
  resolvedSnapshot,
  resolverContext,
}: {
  resolvedSnapshot: ResolutionSnapshot;
  resolverContext: ResolverContext;
}): ResolutionSnapshot => {
  const nextSnapshot: ResolutionSnapshot = {
    ...resolvedSnapshot,
    meta: {
      ...resolvedSnapshot.meta,
      deactivated: true,
    },
  };
  resolverContext.resolvedSnapshot = nextSnapshot;
  return nextSnapshot;
};

const processResolvedLogEntries = async ({
  resolverContext,
  logEntries,
  options,
}: {
  resolverContext: ResolverContext;
  logEntries: DIDLog;
  options: InternalResolutionOptions;
}): Promise<void> => {
  // Process each log entry in order and update resolution context.
  for (let entryIndex = 0; entryIndex < logEntries.length; entryIndex++) {
    if (resolverContext.meta.deactivated) {
      throw new Error(`Log entry '${logEntries[entryIndex].versionId}' follows a deactivation entry`);
    }

    const entryContext = validateAndParseLogEntry({
      entry: logEntries[entryIndex],
      expectedVersionNumber: entryIndex + 1,
      previousVersionTime: resolverContext.previousVersionTime,
    });
    const {
      entry: { versionTime, parameters },
      parsedVersion: { versionId, version, versionNumber },
    } = entryContext;

    const previousWitness = resolverContext.meta.witness ? deepClone(resolverContext.meta.witness) : undefined;
    resolverContext.meta.versionId = versionId;
    resolverContext.meta.versionTime = versionTime;
    resolverContext.previousVersionTime = entryContext.currentVersionTime;
    resolverContext.meta.updated = versionTime;

    // Later entries may re-declare the method, but only as did:webvh:1.0.
    if (
      version !== '1' &&
      hasOwn(parameters, METHOD_PARAMETER_KEYS.method) &&
      parameters.method !== METHOD_PROTOCOL_V1_0
    ) {
      throw new Error(
        `version '${version}' has unsupported method '${String(parameters.method)}'; expected '${METHOD_PROTOCOL_V1_0}'`
      );
    }

    const resolvedEntryDoc =
      version === '1'
        ? await processGenesisEntry({ resolverContext, entryContext, options })
        : await processSubsequentEntry({
            resolverContext,
            entryContext,
            logEntries,
            entryIndex,
            options,
          });

    const requiredWitness = getRequiredWitnessForEntry(previousWitness, parameters, resolverContext.meta.witness);
    if (requiredWitness) {
      resolverContext.requiredWitnessChecks.push({
        targetVersionId: resolverContext.meta.versionId,
        targetVersionNumber: versionNumber,
        witness: requiredWitness,
      });
    }

    resolverContext.doc = deepClone(resolvedEntryDoc);
    resolverContext.did = requireDidDocumentId(resolverContext.doc.id);

    if (options.requestedDid && resolverContext.did === options.requestedDid) {
      resolverContext.didIdMatchCount++;
    }

    resolverContext.doc = addDefaultDidWebvhServices(resolverContext.did, resolverContext.doc);

    const nextEntry = logEntries[entryIndex + 1];
    const captureByVersion =
      options.versionNumber === versionNumber || options.versionId === resolverContext.meta.versionId;
    const captureByTime =
      options.versionTime !== undefined &&
      options.versionTime >= new Date(resolverContext.meta.updated) &&
      (!nextEntry || options.versionTime < new Date(nextEntry.versionTime));

    if (!resolverContext.resolvedSnapshot && (captureByVersion || captureByTime)) {
      resolverContext.resolvedSnapshot = {
        doc: deepClone(resolverContext.doc),
        did: resolverContext.did,
        meta: { ...resolverContext.meta },
      };
      resolverContext.selectedEntryCount = entryIndex + 1;
    }

    resolverContext.lastValidSnapshot = {
      doc: deepClone(resolverContext.doc),
      did: resolverContext.did,
      meta: { ...resolverContext.meta },
    };
    resolverContext.validatedEntryCount = entryIndex + 1;
  }
};

const createInitialResolverContext = (): ResolverContext => {
  return {
    meta: {
      versionId: '',
      versionTime: '',
      created: '',
      updated: '',
      deactivated: false,
      portable: false,
      scid: '',
      updateKeys: [],
      nextKeyHashes: [],
      prerotation: false,
      witness: undefined,
      watchers: [],
    },
    host: '',
    previousVersionTime: undefined,
    did: '',
    doc: null,
    resolvedSnapshot: null,
    lastValidSnapshot: null,
    validatedEntryCount: 0,
    selectedEntryCount: null,
    requiredWitnessChecks: [],
    didIdMatchCount: 0,
  };
};

const validateAndParseLogEntry = ({
  entry,
  expectedVersionNumber,
  previousVersionTime,
}: {
  entry: DIDLogEntry;
  expectedVersionNumber: number;
  previousVersionTime: Date | undefined;
}): ParsedResolutionEntryContext => {
  const { versionId, versionTime } = entry;
  const { version, versionNumber, entryHash } = parseAndValidateVersionId(versionId, expectedVersionNumber);
  assertDefinedParameters(entry.parameters, version);

  if (!versionTime) {
    throw new Error(`version '${version}' is missing versionTime`);
  }

  const currentVersionTime = parseUtcIso8601VersionTime(versionTime, `version '${version}' versionTime`);
  if (previousVersionTime && currentVersionTime.getTime() <= previousVersionTime.getTime()) {
    throw new Error(`versionTime for version '${version}' must be greater than previous entry time`);
  }

  const maxAllowedFutureTime = Date.now() + MAX_FUTURE_SKEW_MS;
  if (currentVersionTime.getTime() > maxAllowedFutureTime) {
    throw new Error(`versionTime for version '${version}' must not be more than 5 minutes in the future`);
  }

  const parsedStateDid = parseDidWebvhIdentifier(requireDidDocumentId(entry.state.id), `version '${version}' state.id`);

  return {
    entry,
    parsedVersion: {
      versionId,
      version,
      versionNumber,
      entryHash,
    },
    currentVersionTime,
    parsedStateDid,
  };
};

const processGenesisEntry = async ({
  resolverContext,
  entryContext,
  options,
}: {
  resolverContext: ResolverContext;
  entryContext: ParsedResolutionEntryContext;
  options: InternalResolutionOptions;
}): Promise<DIDDocument> => {
  const {
    entry: sourceEntry,
    parsedVersion: { entryHash },
    parsedStateDid,
  } = entryContext;
  const { versionTime, parameters, proof } = sourceEntry;

  resolverContext.meta.created = versionTime;
  resolverContext.host = parsedStateDid.locationKey;
  resolverContext.meta.scid = parameters.scid as string;
  if (options.scid && options.scid !== resolverContext.meta.scid) {
    throw new Error(`SCID in DID '${options.scid}' does not match SCID in log '${resolverContext.meta.scid}'`);
  }
  resolverContext.meta.portable = parameters.portable ?? resolverContext.meta.portable;
  resolverContext.meta.updateKeys = parameters.updateKeys as string[];
  resolverContext.meta.nextKeyHashes =
    parameters.nextKeyHashes !== undefined && parameters.nextKeyHashes !== null
      ? assertValidNextKeyHashes(parameters.nextKeyHashes)
      : [];
  resolverContext.meta.prerotation = resolverContext.meta.nextKeyHashes.length > 0;
  resolverContext.meta.witness = transitionWitnessState(undefined, parameters);
  resolverContext.meta.watchers = parameters.watchers ?? [];
  resolverContext.meta.ttl =
    parameters.ttl !== undefined && parameters.ttl !== null ? String(parameters.ttl) : DEFAULT_TTL_SECONDS;

  const logEntry = {
    versionId: SCID_PLACEHOLDER,
    versionTime: resolverContext.meta.created,
    parameters: replaceValueInObject(parameters, resolverContext.meta.scid, SCID_PLACEHOLDER),
    state: replaceValueInObject(sourceEntry.state, resolverContext.meta.scid, SCID_PLACEHOLDER),
  };

  const logEntryHash = await deriveHash(logEntry);
  resolverContext.meta.previousLogEntryHash = logEntryHash;
  if (!(await scidIsFromHash(resolverContext.meta.scid, logEntryHash))) {
    throw new Error(`SCID '${resolverContext.meta.scid}' not derived from logEntryHash '${logEntryHash}'`);
  }

  if (parsedStateDid.scid !== resolverContext.meta.scid) {
    throw new Error(
      `SCID in state.id '${parsedStateDid.scid}' does not match SCID in log '${resolverContext.meta.scid}'`
    );
  }

  const prelimEntry = replaceValueInObject(logEntry, SCID_PLACEHOLDER, resolverContext.meta.scid);

  const logEntryHash2 = await deriveHash(prelimEntry);

  if (!hashChainIsValid(logEntryHash2, entryHash)) {
    throw new Error(`Hash chain broken at '${resolverContext.meta.versionId}'`);
  }

  const verified = await documentStateIsValid(
    { ...prelimEntry, versionId: `1-${logEntryHash2}`, proof },
    resolverContext.meta.updateKeys,
    resolverContext.meta.witness,
    false,
    options.verifier
  );
  if (!verified) {
    throw new Error(`version ${resolverContext.meta.versionId} failed verification of the proof.`);
  }

  return sourceEntry.state;
};

const processSubsequentEntry = async ({
  resolverContext,
  entryContext,
  logEntries,
  entryIndex,
  options,
}: {
  resolverContext: ResolverContext;
  entryContext: ParsedResolutionEntryContext;
  logEntries: DIDLog;
  entryIndex: number;
  options: InternalResolutionOptions;
}): Promise<DIDDocument> => {
  const {
    entry: sourceEntry,
    parsedVersion: { version, entryHash },
    parsedStateDid,
  } = entryContext;
  const { parameters } = sourceEntry;

  if (hasOwn(parameters, METHOD_PARAMETER_KEYS.scid)) {
    throw new Error(`version '${version}' must not contain SCID parameter`);
  }

  if (parameters.portable === true && !resolverContext.meta.portable) {
    throw new Error(
      `version '${version}' cannot set portable: true; portability can only be enabled in the first entry`
    );
  }

  if (hasOwn(parameters, METHOD_PARAMETER_KEYS.portable) && parameters.portable === false) {
    resolverContext.meta.portable = false;
  }

  if (parsedStateDid.scid !== resolverContext.meta.scid) {
    throw new Error(
      `SCID in state.id '${parsedStateDid.scid}' does not match SCID in log '${resolverContext.meta.scid}'`
    );
  }

  const newLocation = parsedStateDid.locationKey;
  if (!resolverContext.meta.portable && newLocation !== resolverContext.host) {
    throw new Error('Cannot move DID: portability is disabled');
  } else if (newLocation !== resolverContext.host) {
    resolverContext.host = newLocation;
  }

  const { proof: _proof, ...entryWithoutProof } = logEntries[entryIndex];
  const recomputedHash = await deriveHash({ ...entryWithoutProof, versionId: logEntries[entryIndex - 1].versionId });
  if (!hashChainIsValid(recomputedHash, entryHash)) {
    throw new Error(`Hash chain broken at '${resolverContext.meta.versionId}'`);
  }

  const keys = resolverContext.meta.prerotation ? (parameters.updateKeys as string[]) : resolverContext.meta.updateKeys;
  const verified = await documentStateIsValid(
    logEntries[entryIndex],
    keys,
    resolverContext.meta.witness,
    false,
    options.verifier
  );
  if (!verified) {
    throw new Error(`version ${resolverContext.meta.versionId} failed verification of the proof.`);
  }

  if (resolverContext.meta.prerotation) {
    await newKeysAreInNextKeys(parameters.updateKeys ?? [], resolverContext.meta.nextKeyHashes ?? []);
  }

  if (hasOwn(parameters, METHOD_PARAMETER_KEYS.updateKeys)) {
    resolverContext.meta.updateKeys = parameters.updateKeys ?? [];
  }
  if (parameters.deactivated === true) {
    resolverContext.meta.deactivated = true;
  }
  // An explicit empty array, or a deprecated null, clears prerotation.
  if (hasOwn(parameters, METHOD_PARAMETER_KEYS.nextKeyHashes)) {
    const nextKeyHashes =
      parameters.nextKeyHashes !== undefined && parameters.nextKeyHashes !== null
        ? assertValidNextKeyHashes(parameters.nextKeyHashes)
        : [];
    resolverContext.meta.nextKeyHashes = nextKeyHashes;
    resolverContext.meta.prerotation = nextKeyHashes.length > 0;
  }
  resolverContext.meta.witness = transitionWitnessState(resolverContext.meta.witness, parameters);
  if (resolverContext.meta.witness?.witnesses?.length) {
    validateWitnessParameter(resolverContext.meta.witness);
  }
  if (hasOwn(parameters, METHOD_PARAMETER_KEYS.watchers)) {
    resolverContext.meta.watchers = parameters.watchers ?? [];
  }
  if (hasOwn(parameters, METHOD_PARAMETER_KEYS.ttl)) {
    resolverContext.meta.ttl =
      parameters.ttl !== undefined && parameters.ttl !== null ? String(parameters.ttl) : DEFAULT_TTL_SECONDS;
  }

  return sourceEntry.state;
};

const finalizeResolutionChecks = async ({
  resolverContext,
  options,
  logEntries,
  maxWitnessVersionNumber,
}: {
  resolverContext: ResolverContext;
  options: InternalResolutionOptions;
  logEntries: DIDLog;
  maxWitnessVersionNumber?: number;
}): Promise<void> => {
  if (options.requestedDid && resolverContext.didIdMatchCount === 0) {
    throw new Error(`Requested DID '${options.requestedDid}' does not match state.id in any valid log version`);
  }

  const requiredWitnessChecks =
    maxWitnessVersionNumber === undefined
      ? resolverContext.requiredWitnessChecks
      : resolverContext.requiredWitnessChecks.filter((check) => check.targetVersionNumber <= maxWitnessVersionNumber);
  if (requiredWitnessChecks.length > 0) {
    const did = maxWitnessVersionNumber === undefined ? resolverContext.did : resolverContext.lastValidSnapshot?.did;
    if (!did) {
      throw new Error('DID resolution failed: No validated identifier available for witness validation');
    }
    const witnessChecks = await evaluateRequiredWitnessChecks({
      requiredWitnessChecks,
      signedVersionChecks: resolverContext.requiredWitnessChecks,
      witnessProofs: options.witnessProofs,
      did,
      logEntries,
      verifier: options.verifier,
      fetchFn: options.fetch,
    });
    resolverContext.witnessChecks = witnessChecks;
  }
};

/**
 * Evaluates witness approvals for all required log entries without applying
 * threshold policy. The internal resolution entry points decide whether
 * unsatisfied checks should throw or be returned as verification results.
 *
 * @param requiredWitnessChecks The witness requirements derived during log traversal.
 * @param signedVersionChecks Witness requirements governing every validated signed version.
 * @param witnessProofs Caller-supplied proofs, or undefined to fetch the published proof file.
 * @param did The DID whose witness proof file should be fetched when needed.
 * @param logEntries The resolved log entries used to determine proof coverage.
 * @param verifier The verifier used to validate witness proofs.
 * @param fetchFn Optional fetch override used to retrieve the witness proof file.
 * @returns The computed approval, satisfaction, and rejected-proof result for each requirement.
 */
const evaluateRequiredWitnessChecks = async ({
  requiredWitnessChecks,
  signedVersionChecks,
  witnessProofs,
  did,
  logEntries,
  verifier,
  fetchFn,
}: {
  requiredWitnessChecks: RequiredWitnessCheck[];
  signedVersionChecks: RequiredWitnessCheck[];
  witnessProofs: WitnessProofFileEntry[] | undefined;
  did: string;
  logEntries: DIDLog;
  verifier: ResolutionOptions['verifier'];
  fetchFn?: FetchLike;
}): Promise<WitnessCheckResult[]> => {
  let resolvedWitnessProofs = witnessProofs;
  if (!resolvedWitnessProofs) {
    resolvedWitnessProofs = await fetchWitnessProofs(did, fetchFn);
  }

  const publishedVersions = new Set(logEntries.map((entry) => entry.versionId));
  const signedChecksByVersion = new Map(signedVersionChecks.map((check) => [check.targetVersionId, check]));
  const requiredChecksByVersion = new Map(requiredWitnessChecks.map((check) => [check.targetVersionId, check]));
  const proofsByVersion = new Map<string, { entries: WitnessProofFileEntry[]; count: number }>();

  for (const proofSet of resolvedWitnessProofs) {
    if (!publishedVersions.has(proofSet.versionId)) continue;
    if (!Array.isArray(proofSet.proof)) {
      throw new Error(`Invalid witness proof array for version ${proofSet.versionId}`);
    }

    const group = proofsByVersion.get(proofSet.versionId) ?? { entries: [], count: 0 };
    group.count += proofSet.proof.length;
    const maximum = signedChecksByVersion.get(proofSet.versionId)?.witness.witnesses?.length ?? 0;
    if (group.count > maximum) {
      throw new Error(`Witness proof limit exceeded for version ${proofSet.versionId}: maximum ${maximum}`);
    }
    group.entries.push(proofSet);
    proofsByVersion.set(proofSet.versionId, group);
  }

  if (!verifier) {
    throw new Error('Verifier implementation is required');
  }

  const verifiedWitnesses = new Set<string>();
  const computedChecks: WitnessCheckResult[] = [];

  for (let index = logEntries.length - 1; index >= 0; index--) {
    const versionId = logEntries[index].versionId;
    const signedCheck = signedChecksByVersion.get(versionId);
    const proofSets = proofsByVersion.get(versionId)?.entries;
    const rejectedProofs =
      signedCheck && proofSets
        ? (await countVerifiedWitnessApprovals(proofSets, signedCheck.witness, verifier, verifiedWitnesses))
            .rejectedProofs
        : [];
    const check = requiredChecksByVersion.get(versionId);
    if (!check) continue;

    const approvals = (check.witness.witnesses ?? []).filter((witness) => verifiedWitnesses.has(witness.id)).length;
    computedChecks.push({
      ...check,
      approvals,
      satisfied: approvals >= (check.witness.threshold ?? 0),
      rejectedProofs: rejectedProofs.map((rejectedProof) => ({
        ...rejectedProof,
        requirementVersionId: versionId,
      })),
    });
  }

  return computedChecks.reverse();
};
