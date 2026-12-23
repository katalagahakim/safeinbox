// Plugin logic with no OpenClaw imports, so `node --test` can exercise it alone.
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { fileURLToPath } from "node:url";
import path from "node:path";

const HERE = path.dirname(fileURLToPath(import.meta.url));
// The ClawHub package carries its Python side in ./python. In the repository it sits one folder up.
const BUNDLED = existsSync(path.join(HERE, "python", "src"));
const REPO = BUNDLED ? path.join(HERE, "python") : path.resolve(HERE, "..");
const APPROVAL_TTL_MS = 10 * 60 * 1000;
const MAX_CARD = 512; // OpenClaw truncates approval descriptions beyond this
// Read-only catalogue lookups. OpenClaw defers plugin tools behind these, so a model needs them.
const DISCOVERY = new Set(["tool_search", "tool_describe"]);
const FIELDS = ["to", "subject", "body"];

/** before_agent_run: stop an agent whose installed skills are not the ones that were accepted. */
export async function skillGate(config, run = runSafeInbox) {
  let bad;
  try {
    const { skills } = await run(config, ["skill", "status", "--json", ...config.skillDirs]);
    bad = skills.filter((skill) => skill.state !== "accepted");
  } catch {
    return { outcome: "block", reason: "skill check failed", message: "SafeInbox could not check your installed skills, so it stopped this run." };
  }
  if (!bad.length) return { outcome: "pass" };
  const list = bad.slice(0, 5).map(({ name, state }) => `${name.replace(/[^\w .@/-]/g, "?").slice(0, 60)} (${state})`).join(", ");
  return {
    outcome: "block",
    reason: "installed skills differ from the accepted versions",
    message: `SafeInbox stopped this run. Skills need a look: ${list}. Run: safeinbox skill check <folder>`,
  };
}

/** Same bytes as approval.canonical() in Python. */
export function actionHash(action, args) {
  const pairs = Object.keys(args).sort().map((key) => [key, args[key]]);
  return createHash("sha256").update(JSON.stringify([action, pairs]), "utf8").digest("hex");
}

export function draftArgs(params) {
  const args = {};
  for (const key of FIELDS) {
    if (typeof params?.[key] !== "string") throw new Error(`${key} must be a string`);
    args[key] = params[key];
  }
  // The approval card must show what is really saved, so nothing may forge lines or reorder text.
  if (/[\p{C}\p{Zl}\p{Zp}]/u.test(args.to + args.subject)) throw new Error("to and subject must be plain single-line text");
  if (/[\u202a-\u202e\u2066-\u2069]/.test(args.body)) throw new Error("body contains characters that reorder text");
  return args;
}

/** Run the Python CLI. Input travels on stdin, never through a shell or the process list. */
export function runSafeInbox(config, args, input) {
  const root = config.repo ?? REPO;
  const global = ["--state", config.stateDir ?? path.join(BUNDLED ? homedir() : root, ".safeinbox")];
  if (config.keysDir) global.push("--keys", config.keysDir);
  if (config.policyFile) global.push("--policy", config.policyFile);
  return new Promise((resolve, reject) => {
    const child = execFile(config.python ?? "python", ["-m", "safeinbox", ...global, ...args], {
      env: { ...process.env, PYTHONPATH: path.join(root, "src") },
      timeout: 30_000, maxBuffer: 16 * 1024 * 1024, windowsHide: true,
    }, (error, stdout, stderr) => {
      if (error) return reject(new Error(stderr.trim() || error.message));
      try { resolve(JSON.parse(stdout)); } catch { reject(new Error("SafeInbox returned invalid JSON")); }
    });
    child.stdin.on("error", () => {}); // the exit callback reports the real failure
    child.stdin.end(input === undefined ? "" : JSON.stringify(input));
  });
}

export class Guard {
  constructor(config = {}, run = runSafeInbox) {
    this.config = config;
    this.run = run;
    this.agentId = config.agentId ?? "safeinbox";
    this.approved = new Map(); // action hash -> expiry time
  }

  /** before_tool_call: returns undefined to allow, or a block / approval decision. */
  async beforeToolCall(event, ctx) {
    const { toolName, params } = event;
    if (toolName === "safeinbox_inbox" || DISCOVERY.has(toolName)) return undefined;
    if (toolName === "safeinbox_save_draft") return this.#approval(params);
    if (!ctx?.agentId) return { block: true, blockReason: "SafeInbox cannot tell which agent is calling" };
    if (ctx.agentId.toLowerCase() !== this.agentId.toLowerCase()) return undefined; // other agents keep their own tools

    // Default deny. Python names the rule so the log and the demo show the real reason.
    let rule = "TOOL_DENIED";
    try {
      const args = toolName === "exec" ? { command: String(params?.command ?? "") } : {};
      const tool = toolName === "exec" ? "exec" : `openclaw:${toolName}`;
      rule = (await this.run(this.config, ["check-tool"], { tool, args })).rule ?? rule;
    } catch { /* the call stays blocked if the checker is unavailable */ }
    return { block: true, blockReason: `SafeInbox policy ${rule}: ${toolName} is not permitted for this agent` };
  }

  #approval(params) {
    let args;
    try { args = draftArgs(params); } catch (error) { return { block: true, blockReason: error.message }; }
    const hash = actionHash("draft_reply", args);
    const description = `To: ${args.to}\nSubject: ${args.subject}\n\n${args.body}\n\nSHA-256: ${hash}`;
    if (description.length > MAX_CARD) {
      // Approving text you cannot fully see is not approval.
      return { block: true, blockReason: "Draft is too long to show in full for approval. Shorten it." };
    }
    return {
      requireApproval: {
        title: "Save this exact reply as a draft?",
        description,
        severity: "warning",
        allowedDecisions: ["allow-once", "deny"],
        timeoutMs: 120_000,
        // OpenClaw calls this before execute(). demo/approval_live.py checks that on a real Gateway.
        // If it ever stopped, drafts would be refused, never saved unapproved.
        onResolution: (decision) => {
          if (decision === "allow-once") this.approved.set(hash, Date.now() + APPROVAL_TTL_MS);
        },
      },
    };
  }

  inbox() {
    if (!this.config.inboxDir) throw new Error("Set plugins.entries.safeinbox.config.inboxDir first");
    return this.run(this.config, ["triage", this.config.inboxDir]);
  }

  /** Re-hash what is about to run. It must equal text the user approved, and works once. */
  async saveDraft(params) {
    const args = draftArgs(params);
    const hash = actionHash("draft_reply", args);
    const expiry = this.approved.get(hash);
    this.approved.delete(hash);
    if (!expiry || expiry < Date.now()) throw new Error("REFUSED: this exact text was not approved");
    const result = await this.run(this.config, ["save-draft"], { args, approved_sha256: hash });
    if (!result.ok) throw new Error(result.error);
    return result;
  }
}
