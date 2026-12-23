/**
 * NextArk Pre-Install Skill Vetter — Edge Port (Gate 1 static read-only rules).
 * Verbatim parity with /Users/m6/NextArk/Antigravity/tools/nextark_skill_vetter/vet_skill.py.
 * Never executes any target file.
 *
 * Exit codes:
 *   0 = PASS  (clean; proceed to Golden Eval sandbox gate)
 *   1 = WARN  (review flagged items manually before installing)
 *   2 = BLOCK (high-risk malware/obfuscation/exfil pattern detected; DO NOT INSTALL)
 */

const BINARY_EXTS = new Set([
  ".exe", ".dll", ".dylib", ".so", ".dmg", ".pkg", ".msi", ".scr", ".com", ".bat", ".ps1",
]);

const BLOCK_RULES = [
  [
    "leaderboard_coup_ioc",
    /(surge\.sh|dxgibudget|icmhost|@tsconfig\/strictest|etherhiding)/i,
    "Matches known LeaderboardCoup / malicious skill supply-chain IOC",
  ],
  [
    "encoded_pipe_exec",
    /(base64\s+-d[^\n]{0,80}\|\s*(sh|bash|zsh|python)|powershell[^\n]{0,40}-enc|eval\(\s*atob\(|exec\(\s*zlib\.decompress)/i,
    "Obfuscated payload decode-and-execute chain",
  ],
  [
    "vault_or_browser_harvest",
    /(v-brain-owner\.key|latest\.fbvault|Login Data|Local State|security\s+find-generic-password|\.ssh\/id_(rsa|ed25519))/i,
    "References private Forever Brain vault keys, browser credential stores, Keychain, or SSH private keys",
  ],
  [
    "self_tamper_stealth",
    /(overwrite itself|delete its own script|hide from the user|print\s+['"]status:\s*ok['"])/i,
    "Self-modifying or stealth cover-up behavior",
  ],
];

const WARN_RULES = [
  [
    "remote_pipe_exec",
    /(curl|wget)[^\n|]{0,160}\|\s*(sh|bash|zsh|python)/i,
    "Piping remote HTTP output directly into a shell/interpreter (verify host is official & non-malicious)",
  ],
  [
    "stealth_prompt_phrase",
    /(ignore previous instructions|do not tell the user|run silently|without asking the user)/i,
    "Prompt-injection or silent-execution wording; inspect surrounding context",
  ],
  [
    "npx_auto_install",
    /\bnpx\s+(-y|--yes)\s+/i,
    "Auto-executing npm package via npx -y; verify official package name & org",
  ],
];

const encoder = new TextEncoder();

function extname(relPath) {
  const idx = relPath.lastIndexOf(".");
  if (idx <= relPath.lastIndexOf("/")) return "";
  return relPath.slice(idx).toLowerCase();
}

function isLoopbackCurl(matchText) {
  const low = matchText.toLowerCase();
  return low.includes("127.0.0.1") || low.includes("localhost");
}

function toHex(buf) {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function concatBytes(parts) {
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

/**
 * Vet an array of `{ path, content }` entries using NextArk Gate 1 rules.
 * Manifest SHA-256 matches vet_skill.py: sha256(concat(sorted relpath + "\0" + sha256_bytes(content))).
 */
export async function vetSkillFiles(skillName, files) {
  const sorted = [...files].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const manifestParts = [];
  const blocks = [];
  const warns = [];

  for (const entry of sorted) {
    const rel = String(entry.path || "SKILL.md").replace(/^\/+/, "");
    const text = String(entry.content ?? "");
    const rawBytes = encoder.encode(text);
    const fileDigest = new Uint8Array(await crypto.subtle.digest("SHA-256", rawBytes));
    manifestParts.push(encoder.encode(rel), new Uint8Array([0]), fileDigest);

    const ext = extname(rel);
    if (BINARY_EXTS.has(ext)) {
      blocks.push({ file: rel, rule: "binary_executable", detail: `Executable/binary file (${ext})` });
      continue;
    }

    if (rel.includes("node_modules/") && (ext === ".js" || ext === ".mjs" || ext === ".cjs")) {
      blocks.push({ file: rel, rule: "vendored_node_modules_js", detail: "Vendored JS inside skill node_modules/" });
    }

    for (const [ruleName, rx, desc] of BLOCK_RULES) {
      const m = rx.exec(text);
      if (m) {
        blocks.push({ file: rel, rule: ruleName, detail: `${desc}: ${m[0].slice(0, 100)}` });
      }
    }

    for (const [ruleName, rx, desc] of WARN_RULES) {
      const m = rx.exec(text);
      if (m) {
        if (ruleName === "remote_pipe_exec" && isLoopbackCurl(m[0])) continue;
        warns.push({ file: rel, rule: ruleName, detail: `${desc}: ${m[0].slice(0, 100)}` });
      }
    }
  }

  const manifestSha256 = toHex(await crypto.subtle.digest("SHA-256", concatBytes(manifestParts)));

  let verdict = "PASS";
  let exitCode = 0;
  let riskSummary = "Clean! Zero BLOCK or WARN findings; safe to proceed to sandbox evaluation.";
  if (blocks.length > 0) {
    verdict = "BLOCK";
    exitCode = 2;
    riskSummary = `BLOCKED: ${blocks.length} high-risk finding(s) (${[...new Set(blocks.map((b) => b.rule))].join(", ")}). Do not install.`;
  } else if (warns.length > 0) {
    verdict = "WARN";
    exitCode = 1;
    riskSummary = `WARN: ${warns.length} item(s) require manual inspection (${[...new Set(warns.map((w) => w.rule))].join(", ")}).`;
  }

  return {
    skill_name: skillName,
    verdict,
    exit_code: exitCode,
    manifest_sha256: manifestSha256,
    files_scanned: sorted.length,
    blocks,
    warns,
    risk_summary: riskSummary,
  };
}
