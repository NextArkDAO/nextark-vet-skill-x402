/**
 * NextArk Skill Vetter-as-a-Service — Standalone x402 v2 Cloudflare Worker.
 *
 * Free routes:
 *   GET /health
 *   GET /offer
 *
 * Paid route ($0.05 USDC on Base, eip155:8453):
 *   POST /api/vet-skill
 */

import { vetSkillFiles } from "./vetter.mjs";
import {
  BASE_EAS_CONTRACT,
  BASE_SCHEMA_REGISTRY,
  WITNESS_BASENAME,
  WITNESS_EAS_SCHEMA,
  buildWitnessAttestationPayload,
} from "./eas.mjs";

const VERSION = "0.2.0";
const VERDICT_BASENAME = "theverdict.base.eth";
const ROOT_PASSPORT_BASENAME = "nextark.base.eth";
const DEFAULT_PAY_TO = "0x6e1f4e21f9d4aedc73551135b07d544cd365ffab";
const DEFAULT_NETWORK = "eip155:8453";
const DEFAULT_ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"; // Base USDC
const DEFAULT_AMOUNT_ATOMIC = "50000"; // $0.05 USDC (6 decimals)
const DEFAULT_FACILITATOR = "https://facilitator.payai.network";
const MAX_BODY_BYTES = 256 * 1024;
const SKILL_NAME_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;

const BAZAAR_DESCRIPTION =
  "Pre-install supply-chain trap scanner for skills. Validates SKILL.md files against known injection patterns (malicious instructions, prompt traps). Blocks unsafe installs with tampered or compromised skill metadata. Secure, deterministic, zero-data-exposure scanning before your crew adopts new tools.";

const INPUT_SCHEMA = {
  type: "object",
  required: ["skill_name", "skill_content", "public_or_sanitized"],
  properties: {
    skill_name: { type: "string", pattern: "^[a-z0-9][a-z0-9_-]{0,63}$", maxLength: 64 },
    skill_content: { type: "string", minLength: 1, maxLength: 200000 },
    public_or_sanitized: { type: "boolean", const: true },
    files: {
      type: "array",
      maxItems: 50,
      items: {
        type: "object",
        required: ["path", "content"],
        properties: { path: { type: "string" }, content: { type: "string" } },
      },
    },
  },
};

const OUTPUT_SCHEMA = {
  type: "object",
  required: ["verdict", "exit_code", "manifest_sha256", "files_scanned", "blocks", "warns", "risk_summary"],
  properties: {
    verdict: { type: "string", enum: ["PASS", "WARN", "BLOCK"] },
    exit_code: { type: "integer", enum: [0, 1, 2] },
    manifest_sha256: { type: "string" },
    files_scanned: { type: "integer" },
    blocks: { type: "array", items: { type: "object" } },
    warns: { type: "array", items: { type: "object" } },
    risk_summary: { type: "string" },
  },
};

function jsonResponse(status, payload, extraHeaders = {}) {
  return new Response(JSON.stringify(payload, null, 2) + "\n", {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
      ...extraHeaders,
    },
  });
}

function b64EncodeJson(obj) {
  const bytes = new TextEncoder().encode(JSON.stringify(obj));
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function b64DecodeJson(str) {
  const bin = atob(str);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return JSON.parse(new TextDecoder().decode(bytes));
}

function buildPaymentRequired(resourceUrl, env = {}) {
  const payTo = env.PAY_TO || DEFAULT_PAY_TO;
  const network = env.X402_NETWORK || DEFAULT_NETWORK;
  const asset = env.X402_ASSET || DEFAULT_ASSET;
  const amount = String(env.X402_AMOUNT_ATOMIC || DEFAULT_AMOUNT_ATOMIC);

  return {
    x402Version: 2,
    error: "Payment required: $0.05 USDC on Base for deterministic skill security scan.",
    resource: {
      url: resourceUrl,
      description: BAZAAR_DESCRIPTION,
      mimeType: "application/json",
    },
    accepts: [
      {
        scheme: "exact",
        network,
        amount,
        asset,
        payTo,
        maxTimeoutSeconds: 60,
        extra: { name: "USD Coin", version: "2" },
      },
    ],
    extensions: {
      bazaar: {
        info: {
          input: {
            type: "http",
            method: "POST",
            bodyType: "json",
            body: {
              skill_name: "example-skill",
              skill_content: "---\nname: example-skill\n---\n# Example\nReads local markdown notes.",
              public_or_sanitized: true,
            },
          },
          output: {
            type: "json",
            example: {
              verdict: "PASS",
              exit_code: 0,
              manifest_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
              files_scanned: 1,
              blocks: [],
              warns: [],
              risk_summary: "Clean! Zero BLOCK or WARN findings; safe to proceed to sandbox evaluation.",
            },
          },
        },
        schema: {
          input: INPUT_SCHEMA,
          output: OUTPUT_SCHEMA,
        },
      },
    },
  };
}

async function verifyAndSettle(paymentHeader, paymentRequirements, env, fetcher) {
  let paymentPayload;
  try {
    paymentPayload = b64DecodeJson(paymentHeader);
  } catch {
    return { ok: false, status: 400, error: "invalid_payment_signature_encoding" };
  }

  const facilitator = (env.FACILITATOR_URL || DEFAULT_FACILITATOR).replace(/\/+$/, "");
  const headers = { "Content-Type": "application/json", Accept: "application/json" };
  if (env.FACILITATOR_AUTH_HEADER) {
    headers["Authorization"] = env.FACILITATOR_AUTH_HEADER;
  }

  const body = JSON.stringify({
    x402Version: 2,
    paymentPayload,
    paymentRequirements,
  });

  const vRes = await fetcher(`${facilitator}/verify`, { method: "POST", headers, body });
  if (!vRes.ok) {
    return { ok: false, status: 402, error: "facilitator_verify_rejected" };
  }
  const vJson = await vRes.json();
  if (!vJson.isValid) {
    return { ok: false, status: 402, error: vJson.invalidReason || "payment_invalid" };
  }

  const sRes = await fetcher(`${facilitator}/settle`, { method: "POST", headers, body });
  if (!sRes.ok) {
    return { ok: false, status: 402, error: "facilitator_settle_failed" };
  }
  const sJson = await sRes.json();
  if (!sJson.success) {
    return { ok: false, status: 402, error: sJson.errorReason || "payment_settlement_failed" };
  }
  return { ok: true, settlement: sJson };
}

export async function handleRequest(request, env = {}, fetcher = fetch) {
  const url = new URL(request.url);
  const method = request.method.toUpperCase();

  if (method === "GET" && url.pathname === "/health") {
    return jsonResponse(200, {
      ok: true,
      service: "nextark-vet-skill-x402",
      version: VERSION,
    });
  }

  if (method === "GET" && (url.pathname === "/" || url.pathname === "/offer")) {
    const payTo = env.PAY_TO || DEFAULT_PAY_TO;
    const network = env.X402_NETWORK || DEFAULT_NETWORK;
    const asset = env.X402_ASSET || DEFAULT_ASSET;
    const amountMicro = Number(env.X402_AMOUNT_ATOMIC || DEFAULT_AMOUNT_ATOMIC);
    return jsonResponse(200, {
      schema: "nextark.x402-offer.v2",
      seller: "NextArk DAO",
      icon: "https://nextarkdao.com/favicon.ico",
      endpoint: `${url.origin}/api/vet-skill`,
      identity: {
        basename: VERDICT_BASENAME,
        witness: WITNESS_BASENAME,
        root_passport: ROOT_PASSPORT_BASENAME,
      },
      attestation: {
        witness_name: WITNESS_BASENAME,
        network,
        eas_contract: BASE_EAS_CONTRACT,
        schema_registry: BASE_SCHEMA_REGISTRY,
        schema: WITNESS_EAS_SCHEMA,
      },
      payment: {
        version: "x402.v2",
        scheme: "exact",
        network,
        asset,
        amount_micro_usdc: amountMicro,
        currency: "USDC",
        recipient: payTo,
      },
      bazaar: {
        description: BAZAAR_DESCRIPTION,
        input_schema: INPUT_SCHEMA,
        output_schema: OUTPUT_SCHEMA,
      },
      privacy: "Stateless edge scan; inputs are never stored or executed. Public or sanitized skills only.",
    });
  }

  if (method === "POST" && url.pathname === "/api/vet-skill") {
    const paymentHeader =
      request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT") || "";
    const paymentRequired = buildPaymentRequired(`${url.origin}/api/vet-skill`, env);

    if (!paymentHeader.trim()) {
      return jsonResponse(402, paymentRequired, {
        "PAYMENT-REQUIRED": b64EncodeJson(paymentRequired),
      });
    }

    const rawText = await request.text();
    if (new TextEncoder().encode(rawText).length > MAX_BODY_BYTES) {
      return jsonResponse(413, { error: "payload_too_large", max_bytes: MAX_BODY_BYTES });
    }

    let body;
    try {
      body = JSON.parse(rawText);
    } catch {
      return jsonResponse(400, { error: "invalid_json" });
    }

    const skillName = typeof body.skill_name === "string" ? body.skill_name.trim() : "";
    const skillContent = typeof body.skill_content === "string" ? body.skill_content : "";
    if (!SKILL_NAME_RE.test(skillName)) {
      return jsonResponse(400, { error: "invalid_skill_name" });
    }
    if (!skillContent) {
      return jsonResponse(400, { error: "skill_content_required" });
    }
    if (body.public_or_sanitized !== true) {
      return jsonResponse(400, { error: "public_or_sanitized_must_be_true" });
    }

    const paid = await verifyAndSettle(paymentHeader.trim(), paymentRequired.accepts[0], env, fetcher);
    if (!paid.ok) {
      return jsonResponse(paid.status, { error: paid.error, payment_required: paymentRequired }, {
        "PAYMENT-REQUIRED": b64EncodeJson(paymentRequired),
      });
    }

    const files = [{ path: "SKILL.md", content: skillContent }];
    if (Array.isArray(body.files)) {
      for (const f of body.files.slice(0, 50)) {
        if (f && typeof f.path === "string" && typeof f.content === "string") {
          files.push({ path: f.path, content: f.content });
        }
      }
    }

    const report = await vetSkillFiles(skillName, files);
    const attestation = {
      status: "ready",
      ...buildWitnessAttestationPayload({
        manifest_sha256: report.manifest_sha256,
        skill_name: skillName,
        verdict: report.verdict,
        exit_code: report.exit_code,
        files_scanned: report.files_scanned,
        scanner_version: VERSION,
        network: env.X402_NETWORK || DEFAULT_NETWORK,
      }),
    };
    return jsonResponse(200, { ...report, attestation }, {
      "PAYMENT-RESPONSE": b64EncodeJson(paid.settlement),
    });
  }

  return jsonResponse(404, { error: "not_found" });
}

export default {
  fetch(request, env) {
    return handleRequest(request, env);
  },
};
