import test from "node:test";
import assert from "node:assert/strict";
import { handleRequest } from "../src/worker.mjs";
import { WITNESS_EAS_SCHEMA, decodeWitnessAttestationData } from "../src/eas.mjs";

function makeFakeFetcher() {
  return async (url) => {
    if (url.endsWith("/verify")) {
      return new Response(JSON.stringify({ isValid: true }), { status: 200 });
    }
    if (url.endsWith("/settle")) {
      return new Response(JSON.stringify({ success: true, transaction: "0x" + "1".repeat(64) }), { status: 200 });
    }
    throw new Error(`Unexpected fetch URL: ${url}`);
  };
}

test("GET /offer advertises Base Co-Op Triad basenames and EAS schema", async () => {
  const res = await handleRequest(new Request("https://vet-skill.dswinton123.workers.dev/offer"));
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.identity?.basename, "theverdict.base.eth");
  assert.equal(body.identity?.witness, "witness.base.eth");
  assert.equal(body.identity?.root_passport, "nextark.base.eth");
  assert.equal(body.attestation?.schema, WITNESS_EAS_SCHEMA);
  assert.deepEqual(body.bazaar.output_schema.required, [
    "verdict",
    "exit_code",
    "manifest_sha256",
    "files_scanned",
    "blocks",
    "warns",
    "risk_summary",
  ]);
});

test("paid POST /api/vet-skill preserves all 7 required fields and attaches decodable EAS witness attestation", async () => {
  const fakeSig = btoa(JSON.stringify({ x402Version: 2, payload: { sig: "0xabc" } }));
  const req = new Request("https://vet-skill.dswinton123.workers.dev/api/vet-skill", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "PAYMENT-SIGNATURE": fakeSig,
    },
    body: JSON.stringify({
      skill_name: "triad-check",
      skill_content: "---\nname: triad-check\n---\n# Safe\nReads local notes.",
      public_or_sanitized: true,
    }),
  });

  const res = await handleRequest(req, {}, makeFakeFetcher());
  assert.equal(res.status, 200);
  const body = await res.json();

  // Existing required fields preserved
  assert.equal(body.verdict, "PASS");
  assert.equal(body.exit_code, 0);
  assert.equal(body.files_scanned, 1);
  assert.match(body.manifest_sha256, /^[0-9a-f]{64}$/);

  // New optional EAS witness attestation attached and lossless
  assert.equal(body.attestation?.witness_name, "witness.base.eth");
  assert.equal(body.attestation?.status, "ready");
  assert.equal(body.attestation?.schema, WITNESS_EAS_SCHEMA);
  const decoded = decodeWitnessAttestationData(body.attestation.data_hex);
  assert.equal(decoded.manifestSha256, `0x${body.manifest_sha256}`);
  assert.equal(decoded.skillName, "triad-check");
  assert.equal(decoded.verdict, "PASS");
  assert.equal(decoded.exitCode, 0);
});
