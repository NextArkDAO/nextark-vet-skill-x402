#!/usr/bin/env node
/**
 * NextArk Base Co-Op Triad (`ENS-0002`) — Zero-dependency L2Resolver calldata
 * & ERC-8004 Root Passport generator for:
 *   - theverdict.base.eth (live $0.05 x402 vet-skill endpoints)
 *   - witness.base.eth    (Base EAS attestation schema & contract)
 *   - nextark.base.eth    (root ERC-8004 passport & agent-card pointer)
 *
 * Strictly enforces chainId (84532 Base Sepolia or 8453 Base Mainnet) and
 * never broadcasts transactions; emits a deterministic signing packet for
 * Sable's ops wallet after explicit Jay Go.
 */

import {
  BASE_EAS_CONTRACT,
  BASE_SCHEMA_REGISTRY,
  WITNESS_EAS_SCHEMA,
} from "../src/eas.mjs";

export const BASE_L2_RESOLVER = "0xC6d566A56A1aFf6508b41f6c90ff131615583BCD";
export const SABLE_OPS_OWNER = "0xeAdA57E36C90a71109Ead42B59941C165a89f75b";
export const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

const ALLOWED_CHAIN_IDS = new Set([84532, 8453]);
const encoder = new TextEncoder();

// ---- Pure-JS Keccak-256 (Ethereum / EIP-137, 0x01 padding) ----
const MASK64 = (1n << 64n) - 1n;
const RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const RHO = [
  0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43,
  25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];
const PI = [
  0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2,
  12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4,
];

function rotl64(x, n) {
  const s = BigInt(n);
  return s === 0n ? x : ((x << s) | (x >> (64n - s))) & MASK64;
}

function keccakF1600(state) {
  const C = new Array(5);
  const D = new Array(5);
  const B = new Array(25);
  for (let round = 0; round < 24; round++) {
    for (let x = 0; x < 5; x++) {
      C[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
    }
    for (let x = 0; x < 5; x++) {
      D[x] = C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1);
    }
    for (let i = 0; i < 25; i++) {
      state[i] ^= D[i % 5];
    }
    for (let i = 0; i < 25; i++) {
      B[PI[i]] = rotl64(state[i], RHO[i]);
    }
    for (let y = 0; y < 25; y += 5) {
      for (let x = 0; x < 5; x++) {
        state[y + x] = B[y + x] ^ ((~B[y + ((x + 1) % 5)] & MASK64) & B[y + ((x + 2) % 5)]);
      }
    }
    state[0] ^= RC[round];
  }
}

export function keccak256Bytes(input) {
  const bytes = typeof input === "string" ? encoder.encode(input) : input;
  const rate = 136; // 1088 bits for Keccak-256
  const state = new Array(25).fill(0n);

  const rem = bytes.length % rate;
  const padLen = rate - rem;
  const padded = new Uint8Array(bytes.length + padLen);
  padded.set(bytes, 0);
  padded[bytes.length] = 0x01;
  padded[padded.length - 1] |= 0x80;

  for (let offset = 0; offset < padded.length; offset += rate) {
    for (let i = 0; i < rate / 8; i++) {
      let lane = 0n;
      for (let b = 0; b < 8; b++) {
        lane |= BigInt(padded[offset + i * 8 + b]) << BigInt(b * 8);
      }
      state[i] ^= lane;
    }
    keccakF1600(state);
  }

  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i++) {
    let lane = state[i];
    for (let b = 0; b < 8; b++) {
      out[i * 8 + b] = Number((lane >> BigInt(b * 8)) & 0xffn);
    }
  }
  return out;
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
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function keccak256Hex(input) {
  return `0x${bytesToHex(keccak256Bytes(input))}`;
}

export function computeNamehash(domain) {
  let node = new Uint8Array(32); // 0x00..00
  const trimmed = (domain || "").trim().toLowerCase();
  if (!trimmed) return `0x${bytesToHex(node)}`;
  const labels = trimmed.split(".").reverse();
  for (const label of labels) {
    const labelHash = keccak256Bytes(label);
    const combined = new Uint8Array(64);
    combined.set(node, 0);
    combined.set(labelHash, 32);
    node = keccak256Bytes(combined);
  }
  return `0x${bytesToHex(node)}`;
}

function encodeUint256(n) {
  return hexToBytes(BigInt(n).toString(16).padStart(64, "0"));
}

function encodeAddress(addr) {
  const clean = addr.toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]{40}$/.test(clean)) throw new Error(`Invalid address: ${addr}`);
  return hexToBytes(clean.padStart(64, "0"));
}

function encodeString(str) {
  const raw = encoder.encode(str);
  const paddedLen = Math.ceil(raw.length / 32) * 32;
  const out = new Uint8Array(32 + paddedLen);
  out.set(encodeUint256(raw.length), 0);
  out.set(raw, 32);
  return out;
}

function concatBytes(parts) {
  const total = parts.reduce((acc, p) => acc + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function encodeSetTextCalldata(nodeHex, key, value) {
  const selector = keccak256Bytes("setText(bytes32,string,string)").subarray(0, 4);
  const nodeBytes = hexToBytes(nodeHex);
  if (nodeBytes.length !== 32) throw new Error(`Invalid bytes32 node: ${nodeHex}`);
  const encKey = encodeString(key);
  const encVal = encodeString(value);
  const keyOffset = 3 * 32;
  const valOffset = keyOffset + encKey.length;
  return `0x${bytesToHex(
    concatBytes([selector, nodeBytes, encodeUint256(keyOffset), encodeUint256(valOffset), encKey, encVal])
  )}`;
}

export function encodeRegisterSchemaCalldata(schema, resolverAddress = ZERO_ADDRESS, revocable = true) {
  const selector = keccak256Bytes("register(string,address,bool)").subarray(0, 4);
  const encSchema = encodeString(schema);
  const schemaOffset = 3 * 32;
  return `0x${bytesToHex(
    concatBytes([
      selector,
      encodeUint256(schemaOffset),
      encodeAddress(resolverAddress),
      encodeUint256(revocable ? 1 : 0),
      encSchema,
    ])
  )}`;
}

export function buildTriadSigningPacket({
  chainId,
  l2Resolver = BASE_L2_RESOLVER,
  owner = SABLE_OPS_OWNER,
  workerOrigin = "https://vet-skill.dswinton123.workers.dev",
  siteOrigin = "https://nextarkdao.com",
} = {}) {
  if (!ALLOWED_CHAIN_IDS.has(chainId)) {
    throw new Error(`Invalid or missing chainId: ${chainId}. Allowed: 84532 (Base Sepolia) or 8453 (Base Mainnet).`);
  }
  encodeAddress(l2Resolver);
  encodeAddress(owner);

  const network = `eip155:${chainId}`;
  const origin = workerOrigin.replace(/\/+$/, "");
  const site = siteOrigin.replace(/\/+$/, "");

  const textRecords = [
    // 1. theverdict.base.eth — live x402 vet-skill service
    { domain: "theverdict.base.eth", key: "url", value: `${origin}/offer` },
    { domain: "theverdict.base.eth", key: "x402.offer", value: `${origin}/offer` },
    { domain: "theverdict.base.eth", key: "x402.endpoint", value: `${origin}/api/vet-skill` },
    {
      domain: "theverdict.base.eth",
      key: "description",
      value: "NextArk x402 Skill Vetter ($0.05 USDC on Base) — deterministic pre-install supply-chain security verdicts.",
    },
    // 2. witness.base.eth — Base EAS verifiable attestation anchor
    { domain: "witness.base.eth", key: "eas.contract", value: BASE_EAS_CONTRACT },
    { domain: "witness.base.eth", key: "eas.schema_registry", value: BASE_SCHEMA_REGISTRY },
    { domain: "witness.base.eth", key: "eas.schema", value: WITNESS_EAS_SCHEMA },
    {
      domain: "witness.base.eth",
      key: "description",
      value: "NextArk on-chain EAS Witness — cryptographic Base attestation receipts for vet-skill verdicts.",
    },
    // 3. nextark.base.eth — Root ERC-8004 passport & agent discovery
    { domain: "nextark.base.eth", key: "url", value: site },
    { domain: "nextark.base.eth", key: "agent.card", value: `${site}/.well-known/agent-card.json` },
    { domain: "nextark.base.eth", key: "llms.txt", value: `${site}/llms.txt` },
    { domain: "nextark.base.eth", key: "erc8004.status", value: "staged-v1" },
    {
      domain: "nextark.base.eth",
      key: "description",
      value: "NextArk Agent-Native Lab — Forever Brain, One-Door, and Base x402/EAS verifiable agent plumbing.",
    },
  ];

  const transactions = [
    {
      step: 1,
      action: "eas_register_witness_schema",
      domain: "witness.base.eth",
      to: BASE_SCHEMA_REGISTRY,
      value: "0",
      signature: "register(string,address,bool)",
      args: { schema: WITNESS_EAS_SCHEMA, resolver: ZERO_ADDRESS, revocable: true },
      data: encodeRegisterSchemaCalldata(WITNESS_EAS_SCHEMA, ZERO_ADDRESS, true),
    },
    ...textRecords.map((rec, idx) => {
      const node = computeNamehash(rec.domain);
      return {
        step: idx + 2,
        action: "l2resolver_set_text",
        domain: rec.domain,
        node,
        to: l2Resolver,
        value: "0",
        signature: "setText(bytes32,string,string)",
        args: { node, key: rec.key, value: rec.value },
        data: encodeSetTextCalldata(node, rec.key, rec.value),
      };
    }),
  ];

  const erc8004_root_passport = {
    type: "https://eips.ethereum.org/EIPS/eip-8004#registration-v1",
    name: "NextArk",
    basename: "nextark.base.eth",
    description:
      "NextArk Agent-Native Lab: deterministic pre-install skill vetting (theverdict.base.eth), EAS receipts (witness.base.eth), and local-first Forever Brain architecture.",
    image: `${site}/favicon.ico`,
    owner,
    network,
    services: [
      {
        name: "theverdict-x402",
        basename: "theverdict.base.eth",
        protocol: "x402.v2",
        offer: `${origin}/offer`,
        endpoint: `${origin}/api/vet-skill`,
      },
      {
        name: "witness-eas",
        basename: "witness.base.eth",
        protocol: "eas.base",
        contract: BASE_EAS_CONTRACT,
        schema: WITNESS_EAS_SCHEMA,
      },
      {
        name: "agent-card",
        protocol: "a2a/agent-card",
        endpoint: `${site}/.well-known/agent-card.json`,
      },
    ],
    supportedTrust: ["eas-attestation", "x402-exact-usdc"],
  };

  return {
    schema: "nextark.base-coop-triad.signing-packet.v1",
    mission_id: "ENS-0002",
    generated_at: new Date().toISOString(),
    chainId,
    network,
    owner,
    l2Resolver,
    requires_jay_go: chainId === 8453,
    transactions,
    erc8004_root_passport,
  };
}

// CLI entrypoint
if (import.meta.url === `file://${process.argv[1]}`) {
  const args = process.argv.slice(2);
  let chainId = undefined;
  let outPath = null;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--chain") {
      if (i + 1 >= args.length) {
        console.error("Error: --chain requires a value (84532 or 8453)");
        process.exit(2);
      }
      chainId = Number(args[++i]);
    } else if (arg.startsWith("--chain=")) {
      chainId = Number(arg.slice("--chain=".length));
    } else if (arg === "--out") {
      if (i + 1 >= args.length) {
        console.error("Error: --out requires a file path");
        process.exit(2);
      }
      outPath = args[++i];
    } else if (arg.startsWith("--out=")) {
      outPath = arg.slice("--out=".length);
    } else {
      console.error(`Error: unknown argument ${arg}`);
      process.exit(2);
    }
  }
  const packet = buildTriadSigningPacket({ chainId });
  const json = JSON.stringify(packet, null, 2) + "\n";
  if (outPath) {
    const fs = await import("node:fs/promises");
    await fs.writeFile(outPath, json, "utf8");
    console.log(`Wrote ${packet.transactions.length} txs for ${packet.network} -> ${outPath}`);
  } else {
    process.stdout.write(json);
  }
}
