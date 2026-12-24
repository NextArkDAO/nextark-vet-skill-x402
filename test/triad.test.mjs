import test from "node:test";
import assert from "node:assert/strict";
import {
  BASE_L2_RESOLVER,
  SABLE_OPS_OWNER,
  keccak256Hex,
  computeNamehash,
  encodeSetTextCalldata,
  buildTriadSigningPacket,
} from "../scripts/base-coop-triad.mjs";

test("keccak256Hex and computeNamehash match canonical Ethereum & EIP-137 vectors", () => {
  assert.equal(
    keccak256Hex(""),
    "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
  );
  assert.equal(
    computeNamehash(""),
    "0x0000000000000000000000000000000000000000000000000000000000000000"
  );
  assert.equal(
    computeNamehash("eth"),
    "0x93cdeb708b7545dc668eb9280176169d1c33cfd8ed6f04690a0bcc88a93fc4ae"
  );
  assert.equal(
    computeNamehash("alice.eth"),
    "0x787192fc5378cc32aa956ddfdedbf26b24e8d78e40109add0eea2c1a012c3dec"
  );
  assert.equal(
    computeNamehash("base.eth"),
    "0xff1e3c0eb00ec714e34b6114125fbde1dea2f24a72fbf672e7b7fd5690328e10"
  );
  assert.equal(
    keccak256Hex("setText(bytes32,string,string)").slice(0, 10),
    "0x10f13a8c"
  );
});

test("encodeSetTextCalldata starts with 0x10f13a8c selector and embeds node namehash", () => {
  const node = computeNamehash("theverdict.base.eth");
  const calldata = encodeSetTextCalldata(node, "url", "https://vet-skill.dswinton123.workers.dev/offer");
  assert.ok(calldata.startsWith("0x10f13a8c"));
  assert.equal(`0x${calldata.slice(10, 74)}`, node);
});

test("buildTriadSigningPacket validates chainId, includes all 3 target Basenames, and forbids escrow.base.eth", () => {
  assert.throws(() => buildTriadSigningPacket({}), /chainId/i);
  assert.throws(() => buildTriadSigningPacket({ chainId: 1 }), /chainId/i);

  const sepolia = buildTriadSigningPacket({ chainId: 84532 });
  assert.equal(sepolia.chainId, 84532);
  assert.equal(sepolia.network, "eip155:84532");
  assert.equal(sepolia.owner, SABLE_OPS_OWNER);
  assert.equal(sepolia.l2Resolver, BASE_L2_RESOLVER);

  const mainnet = buildTriadSigningPacket({ chainId: 8453 });
  assert.equal(mainnet.chainId, 8453);
  assert.equal(mainnet.network, "eip155:8453");
  assert.equal(mainnet.requires_jay_go, true);

  const domains = new Set(mainnet.transactions.map((t) => t.domain).filter(Boolean));
  assert.ok(domains.has("theverdict.base.eth"));
  assert.ok(domains.has("witness.base.eth"));
  assert.ok(domains.has("nextark.base.eth"));
  assert.ok(!domains.has("escrow.base.eth"));

  // Verify ERC-8004 root passport draft is included
  assert.equal(mainnet.erc8004_root_passport.name, "NextArk");
  assert.equal(mainnet.erc8004_root_passport.basename, "nextark.base.eth");
  assert.equal(mainnet.erc8004_root_passport.services.length >= 2, true);
});

test("buildTriadSigningPacket validates l2Resolver and owner addresses and CLI fails closed on missing or malformed --chain", async () => {
  assert.throws(
    () => buildTriadSigningPacket({ chainId: 8453, l2Resolver: "not-an-address" }),
    /address/i
  );
  assert.throws(
    () => buildTriadSigningPacket({ chainId: 8453, owner: "bad-owner" }),
    /address/i
  );

  const { spawnSync } = await import("node:child_process");
  const scriptPath = new URL("../scripts/base-coop-triad.mjs", import.meta.url).pathname;

  const missingChain = spawnSync(process.execPath, [scriptPath], { encoding: "utf8" });
  assert.notEqual(missingChain.status, 0);

  const bareFlag = spawnSync(process.execPath, [scriptPath, "--chain"], { encoding: "utf8" });
  assert.notEqual(bareFlag.status, 0);

  const eqSyntax = spawnSync(process.execPath, [scriptPath, "--chain=8453"], { encoding: "utf8" });
  assert.equal(eqSyntax.status, 0);
  const parsed = JSON.parse(eqSyntax.stdout);
  assert.equal(parsed.chainId, 8453);
});
