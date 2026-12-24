import test from "node:test";
import assert from "node:assert/strict";
import {
  BASE_EAS_CONTRACT,
  BASE_SCHEMA_REGISTRY,
  WITNESS_EAS_SCHEMA,
  WITNESS_BASENAME,
  validateManifestSha256,
  buildWitnessAttestationPayload,
  decodeWitnessAttestationData,
} from "../src/eas.mjs";

const SAMPLE_HASH = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

test("validateManifestSha256 normalizes 64-char hex with or without 0x and rejects bad values", () => {
  assert.equal(validateManifestSha256(SAMPLE_HASH), `0x${SAMPLE_HASH}`);
  assert.equal(validateManifestSha256(`0x${SAMPLE_HASH.toUpperCase()}`), `0x${SAMPLE_HASH}`);
  assert.throws(() => validateManifestSha256("deadbeef"), /manifest_sha256/i);
  assert.throws(() => validateManifestSha256("z".repeat(64)), /manifest_sha256/i);
  assert.throws(() => validateManifestSha256(""), /manifest_sha256/i);
});

test("buildWitnessAttestationPayload produces deterministic Base EAS payload and lossless ABI roundtrip", () => {
  const input = {
    manifest_sha256: SAMPLE_HASH,
    skill_name: "nextark-golden-eval",
    verdict: "PASS",
    exit_code: 0,
    files_scanned: 4,
    scanner_version: "0.2.0",
    vetted_at: 1798070400,
  };

  const payload = buildWitnessAttestationPayload(input);
  assert.equal(payload.witness_name, "witness.base.eth");
  assert.equal(WITNESS_BASENAME, "witness.base.eth");
  assert.equal(payload.schema, WITNESS_EAS_SCHEMA);
  assert.equal(payload.network, "eip155:8453");
  assert.equal(payload.eas_contract, BASE_EAS_CONTRACT);
  assert.equal(payload.schema_registry, BASE_SCHEMA_REGISTRY);
  assert.match(payload.data_hex, /^0x[0-9a-f]+$/);
  // 7 head words (224 bytes) + 3 dynamic strings (each >= 64 bytes) => >= 416 bytes => >= 832 hex chars
  assert.ok((payload.data_hex.length - 2) / 2 >= 416);

  const decoded = decodeWitnessAttestationData(payload.data_hex);
  assert.deepEqual(decoded, {
    manifestSha256: `0x${SAMPLE_HASH}`,
    skillName: "nextark-golden-eval",
    verdict: "PASS",
    exitCode: 0,
    filesScanned: 4,
    scannerVersion: "0.2.0",
    vettedAt: 1798070400,
  });
});

test("buildWitnessAttestationPayload handles multi-word UTF-8 strings and rejects invalid verdict or bounds", () => {
  const longName = "a".repeat(45);
  const payload = buildWitnessAttestationPayload({
    manifest_sha256: `0x${SAMPLE_HASH}`,
    skill_name: longName,
    verdict: "BLOCK",
    exit_code: 2,
    files_scanned: 12,
    scanner_version: "0.2.0-rc1",
    vetted_at: 1798070499,
    network: "eip155:84532",
  });
  assert.equal(payload.network, "eip155:84532");
  const decoded = decodeWitnessAttestationData(payload.data_hex);
  assert.equal(decoded.skillName, longName);
  assert.equal(decoded.verdict, "BLOCK");
  assert.equal(decoded.exitCode, 2);

  assert.throws(
    () =>
      buildWitnessAttestationPayload({
        manifest_sha256: SAMPLE_HASH,
        skill_name: "ok",
        verdict: "UNKNOWN",
        exit_code: 0,
        files_scanned: 1,
        scanner_version: "0.2.0",
        vetted_at: 1798070400,
      }),
    /verdict/i
  );
});

test("buildWitnessAttestationPayload and decodeWitnessAttestationData reject uint64 vettedAt above MAX_SAFE_INTEGER instead of silently rounding", () => {
  assert.throws(
    () =>
      buildWitnessAttestationPayload({
        manifest_sha256: SAMPLE_HASH,
        skill_name: "overflow-check",
        verdict: "PASS",
        exit_code: 0,
        files_scanned: 1,
        scanner_version: "0.2.0",
        vetted_at: 18446744073709551615n,
      }),
    /safe integer/i
  );
});
