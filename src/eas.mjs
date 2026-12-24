/**
 * Pure-JS Base EAS (Ethereum Attestation Service) payload encoder & decoder
 * for `witness.base.eth` verifiable skill-vetting receipts.
 *
 * Zero Node-only imports: safe for Cloudflare Workers and Node ESM.
 */

export const BASE_EAS_CONTRACT = "0x4200000000000000000000000000000000000021";
export const BASE_SCHEMA_REGISTRY = "0x4200000000000000000000000000000000000020";
export const WITNESS_BASENAME = "witness.base.eth";
export const WITNESS_EAS_SCHEMA =
  "bytes32 manifestSha256,string skillName,string verdict,uint8 exitCode,uint32 filesScanned,string scannerVersion,uint64 vettedAt";

const ALLOWED_VERDICTS = new Set(["PASS", "WARN", "BLOCK"]);
const HEX_64_RE = /^(?:0x)?([0-9a-fA-F]{64})$/;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function validateManifestSha256(hex) {
  if (typeof hex !== "string") {
    throw new Error("Invalid manifest_sha256: expected 64-char hex string");
  }
  const m = HEX_64_RE.exec(hex.trim());
  if (!m) {
    throw new Error("Invalid manifest_sha256: expected 64 hex characters");
  }
  return `0x${m[1].toLowerCase()}`;
}

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function hexToBytes(hex) {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function encodeUintWord(value, maxBits) {
  const n = BigInt(value);
  const max = (1n << BigInt(maxBits)) - 1n;
  if (n < 0n || n > max) {
    throw new Error(`Value ${value} out of range for uint${maxBits}`);
  }
  const hex = n.toString(16).padStart(64, "0");
  return hexToBytes(hex);
}

function encodeDynamicString(str) {
  if (typeof str !== "string") {
    throw new Error("Expected string value for ABI encoding");
  }
  const raw = encoder.encode(str);
  const paddedLen = Math.ceil(raw.length / 32) * 32;
  const out = new Uint8Array(32 + paddedLen);
  out.set(encodeUintWord(raw.length, 256), 0);
  out.set(raw, 32);
  return out;
}

function concatBytes(parts) {
  const total = parts.reduce((acc, p) => acc + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

function readUintWord(bytes, byteOffset) {
  if (byteOffset + 32 > bytes.length) {
    throw new Error("ABI decode out of bounds");
  }
  const slice = bytes.subarray(byteOffset, byteOffset + 32);
  return BigInt(`0x${bytesToHex(slice)}`);
}

function readDynamicString(bytes, offset) {
  const len = Number(readUintWord(bytes, offset));
  const start = offset + 32;
  if (start + len > bytes.length) {
    throw new Error("ABI string decode out of bounds");
  }
  return decoder.decode(bytes.subarray(start, start + len));
}

const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

function toSafeNumber(value, label) {
  const n = BigInt(value);
  if (n < 0n || n > MAX_SAFE_BIGINT) {
    throw new RangeError(`${label} exceeds JS safe integer range`);
  }
  return Number(n);
}

export function buildWitnessAttestationPayload({
  manifest_sha256,
  skill_name,
  verdict,
  exit_code,
  files_scanned,
  scanner_version,
  vetted_at = Math.floor(Date.now() / 1000),
  network = "eip155:8453",
}) {
  const normalizedHash = validateManifestSha256(manifest_sha256);
  const safeVettedAt = toSafeNumber(vetted_at, "vettedAt");
  if (!ALLOWED_VERDICTS.has(verdict)) {
    throw new Error(`Invalid verdict: ${verdict}`);
  }
  if (typeof skill_name !== "string" || !skill_name.trim()) {
    throw new Error("skill_name is required");
  }
  if (typeof scanner_version !== "string" || !scanner_version.trim()) {
    throw new Error("scanner_version is required");
  }

  const hashBytes = hexToBytes(normalizedHash);
  const encSkillName = encodeDynamicString(skill_name);
  const encVerdict = encodeDynamicString(verdict);
  const encScannerVersion = encodeDynamicString(scanner_version);

  const headSize = 7 * 32;
  const skillNameOffset = headSize;
  const verdictOffset = skillNameOffset + encSkillName.length;
  const scannerVersionOffset = verdictOffset + encVerdict.length;

  const encoded = concatBytes([
    hashBytes,
    encodeUintWord(skillNameOffset, 256),
    encodeUintWord(verdictOffset, 256),
    encodeUintWord(exit_code, 8),
    encodeUintWord(files_scanned, 32),
    encodeUintWord(scannerVersionOffset, 256),
    encodeUintWord(safeVettedAt, 64),
    encSkillName,
    encVerdict,
    encScannerVersion,
  ]);

  return {
    witness_name: WITNESS_BASENAME,
    schema: WITNESS_EAS_SCHEMA,
    network,
    eas_contract: BASE_EAS_CONTRACT,
    schema_registry: BASE_SCHEMA_REGISTRY,
    data_hex: `0x${bytesToHex(encoded)}`,
    fields: {
      manifestSha256: normalizedHash,
      skillName: skill_name,
      verdict,
      exitCode: Number(exit_code),
      filesScanned: Number(files_scanned),
      scannerVersion: scanner_version,
      vettedAt: safeVettedAt,
    },
  };
}

export function decodeWitnessAttestationData(dataHex) {
  const bytes = hexToBytes(dataHex);
  if (bytes.length < 7 * 32) {
    throw new Error("ABI data too short for witness schema");
  }
  const manifestSha256 = `0x${bytesToHex(bytes.subarray(0, 32))}`;
  const skillNameOffset = Number(readUintWord(bytes, 32));
  const verdictOffset = Number(readUintWord(bytes, 64));
  const exitCode = Number(readUintWord(bytes, 96));
  const filesScanned = Number(readUintWord(bytes, 128));
  const scannerVersionOffset = Number(readUintWord(bytes, 160));
  const vettedAt = toSafeNumber(readUintWord(bytes, 192), "vettedAt");

  return {
    manifestSha256,
    skillName: readDynamicString(bytes, skillNameOffset),
    verdict: readDynamicString(bytes, verdictOffset),
    exitCode,
    filesScanned,
    scannerVersion: readDynamicString(bytes, scannerVersionOffset),
    vettedAt,
  };
}
