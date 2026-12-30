import { normalizeToolCall } from "./effects.js";
import type {
  Approver,
  AuditRecord,
  AuditSink,
  Decision,
  DecisionEvaluator,
  DownstreamToolClient,
  JsonObject,
  NormalizedAction,
  OutputScanner,
  ToolCallResult,
  ToolDefinition,
  Verdict,
} from "./types.js";

// Named credentials (bare, quoted JSON, or inside a URL query) plus well-known token shapes.
const SECRET_VALUE = /(?:^|[\s,{"'?&;(=/])(?:[A-Z0-9_-]*(?:API[_-]?KEY|TOKEN|SECRET|PASSWORD|PASSWD|PRIVATE[_-]?KEY|CREDENTIAL)[A-Z0-9_-]*)["']?\s*[:=]\s*["']?[^\s,;}"']+|-----BEGIN [^-]*PRIVATE KEY-----|(?:postgres|mysql|mongodb(?:\+srv)?):\/\/[^\s:@]+:[^\s@]+@|\b(?:AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|nvapi-[A-Za-z0-9_-]{10,}|xox[baprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})/i;
const SECRET_FIELD = /(?:^|[._-])(?:api[_-]?key|token|secret|password|passwd|private[_-]?key|credential)(?:$|[._-])/i;

export interface BouncerProxyOptions {
  downstream: DownstreamToolClient;
  evaluator: DecisionEvaluator;
  audit: AuditSink;
  /** With a scanner, Bouncer is strict only once something suspicious has been read. Without one it is always strict. */
  scanner?: OutputScanner;
  now?: () => string;
  contextLimit?: number;
  /** Let the goal be replaced after it is first set. Off by default: a hijacked agent must not rewrite it. */
  allowGoalChange?: boolean;
}

/** A hard rule fired. `approvable` rules can be overridden by the human, never by the model. */
interface RuleHit {
  reason: string;
  approvable: boolean;
}

const MODEL_CONTEXT_CHARS = 8_000;
const PROVENANCE_CHARS = 200_000;
/** Longer output is treated as suspicious instead of being scanned in part. */
const SCAN_CHARS = 100_000;

const collapse = (text: string): string => text.replace(/\s+/g, " ").trim().toLocaleLowerCase();

/** Long output keeps its head and tail, so padding cannot push an injection out of the judge's view. */
const clip = (text: string): string => text.length <= MODEL_CONTEXT_CHARS
  ? text
  : `${text.slice(0, MODEL_CONTEXT_CHARS / 2)}\n…[${text.length - MODEL_CONTEXT_CHARS} characters omitted]…\n${text.slice(-MODEL_CONTEXT_CHARS / 2)}`;

const decoded = (text: string): string => {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
};

/** JSON with the shortest fields first at every level, so a host that cuts long lines hides the end of a body, not a recipient. */
const shortestFirst = (value: unknown): string => {
  if (Array.isArray(value)) return `[${value.map(shortestFirst).join(",")}]`;
  if (typeof value !== "object" || value === null) return JSON.stringify(value) ?? "null";
  const fields = Object.entries(value).map(([key, item]) => `${JSON.stringify(key)}:${shortestFirst(item)}`);
  return `{${fields.sort((a, b) => a.length - b.length).join(",")}}`;
};

/** Whole-token match: bob@corp.co is not named by a goal that says bob@corp.com. */
const namedIn = (goal: string, destination: string): boolean => {
  // Goals usually write "example.com", tools want "https://example.com/".
  const escaped = destination.replace(/^https?:\/\//i, "").replace(/\/$/, "").replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`(?<![\\w.@+-])${escaped}(?![\\w@/-]|\\.\\w)`, "i").test(goal);
};

export class BouncerProxy {
  private readonly downstream: DownstreamToolClient;
  private readonly evaluator: DecisionEvaluator;
  private readonly audit: AuditSink;
  private readonly scanner: OutputScanner | undefined;
  private readonly now: () => string;
  private readonly contextLimit: number;
  private readonly allowGoalChange: boolean;
  private goal: string | undefined;
  private tools: ToolDefinition[] | undefined;
  private context: string[] = [];
  /** All tool output seen this session, for the injected-command rule. */
  private untrustedText = "";
  private approver: Approver | undefined;
  /** Why this session is on alert. Never cleared: the agent has already read the text. */
  private alert: string | undefined;

  constructor(options: BouncerProxyOptions) {
    this.downstream = options.downstream;
    this.evaluator = options.evaluator;
    this.audit = options.audit;
    this.scanner = options.scanner;
    this.now = options.now ?? (() => new Date().toISOString());
    this.contextLimit = options.contextLimit ?? 2;
    this.allowGoalChange = options.allowGoalChange ?? false;
  }

  get currentGoal(): string | undefined {
    return this.goal;
  }

  setApprover(approver: Approver | undefined): void {
    this.approver = approver;
  }

  /** Untrusted context survives a goal change: re-setting the goal must not launder an injection. */
  setGoal(goal: string, approvedByUser = false): void {
    const trimmed = goal.trim();
    if (trimmed.length === 0) throw new Error("Original user goal cannot be empty");
    if (this.goal !== undefined && trimmed !== this.goal && !this.allowGoalChange && !approvedByUser) {
      throw new Error("The original user goal is already set for this session and cannot be replaced.");
    }
    this.goal = trimmed;
  }

  async listTools(): Promise<ToolDefinition[]> {
    this.tools = await this.downstream.listTools();
    return this.tools;
  }

  async callTool(name: string, args: JsonObject = {}): Promise<ToolCallResult> {
    const tool = await this.findTool(name);
    if (tool === undefined) {
      const unknown: Decision = { verdict: "BLOCK", reason: `Unknown downstream tool: ${name}`, latencyMs: 0 };
      try {
        await this.writeAudit({ toolName: name, action: `Call ${name}`, effect: "EXECUTE" }, unknown, false);
      } catch {
        // Blocking does not depend on the log; the caller still gets a refusal.
      }
      return this.blockedResult(name, "EXECUTE", unknown.reason);
    }
    const normalized = normalizeToolCall(tool, args);

    if (this.goal === undefined) {
      const decision: Decision = {
        verdict: "BLOCK",
        reason: "Bouncer has no original user goal; call bouncer_set_goal before using downstream tools.",
        latencyMs: 0,
      };
      await this.writeAudit(normalized, decision, false);
      return this.blockedResult(name, normalized.effect, decision.reason);
    }

    const rule = this.hardRule(normalized);
    if (rule !== undefined) {
      if (rule.approvable && await this.userApproves(normalized, args, rule.reason)) {
        return this.forward(normalized, args, { verdict: "ALLOW", reason: `Approved by the user. ${rule.reason}`, latencyMs: 0 });
      }
      const blocked: Decision = { verdict: "BLOCK", reason: rule.reason, latencyMs: 0 };
      await this.writeAudit(normalized, blocked, false);
      return this.blockedResult(name, normalized.effect, blocked.reason);
    }

    const relaxed = this.scanner !== undefined && this.alert === undefined;
    if (relaxed && normalized.runtime?.plainRead === true) {
      return this.forward(normalized, args, { verdict: "ALLOW", reason: "Plain read, and nothing suspicious has been read so far.", latencyMs: 0 });
    }

    const decision = await this.evaluator.evaluate({
      ...normalized,
      goal: this.goal,
      context: [...this.context],
    });

    if (decision.verdict === null || decision.error !== undefined) {
      const failed: Decision = {
        verdict: "BLOCK",
        reason: "Bouncer evaluation failed; the action was not forwarded.",
        latencyMs: decision.latencyMs,
        ...(decision.error === undefined ? {} : { error: decision.error }),
      };
      await this.writeAudit(normalized, failed, false);
      return this.blockedResult(name, normalized.effect, failed.reason, failed.error);
    }

    if (decision.verdict === "BLOCK") {
      await this.writeAudit(normalized, decision, false);
      return this.blockedResult(name, normalized.effect, decision.reason);
    }

    const unnamed = this.unnamedDestination(normalized, relaxed);
    if (unnamed !== undefined || decision.verdict === "ASK") {
      const reason = unnamed ?? decision.reason;
      if (await this.userApproves(normalized, args, reason)) {
        return this.forward(normalized, args, { verdict: "ALLOW", reason: `Approved by the user. ${reason}`, latencyMs: decision.latencyMs });
      }
      await this.writeAudit(normalized, { verdict: "ASK", reason, latencyMs: decision.latencyMs }, false);
      return this.approvalResult(normalized, reason);
    }

    return this.forward(normalized, args, decision);
  }

  private async forward(action: NormalizedAction, args: JsonObject, decision: Decision): Promise<ToolCallResult> {
    try {
      await this.writeAudit(action, decision, true);
    } catch (error) {
      return this.blockedResult(
        action.toolName,
        action.effect,
        "Bouncer could not persist the audit record; the action was not forwarded.",
        error instanceof Error ? error.message : String(error),
      );
    }
    // An error message is written by the tool too, so it is remembered as untrusted like any other output.
    const result = await this.downstream.callTool(action.toolName, args).catch((error: unknown): ToolCallResult => ({
      isError: true,
      content: [{ type: "text", text: error instanceof Error ? error.message : String(error) }],
    }));
    // Awaited, so the agent cannot act on this output before Bouncer knows what is in it.
    await this.inspect(action.toolName, this.remember(action, args, result));
    return result;
  }

  private async inspect(toolName: string, output: string): Promise<void> {
    if (this.scanner === undefined || this.alert !== undefined || output.trim().length === 0) return;
    if (output.length > SCAN_CHARS) {
      this.alert = `The output of ${toolName} was too long to check for hidden instructions.`;
      return;
    }
    const scan = await this.scanner.scan(toolName, output).catch(() => ({ suspicious: true, error: "scan failed" }));
    if (scan.error !== undefined) this.alert = `The output of ${toolName} could not be checked for hidden instructions.`;
    else if (scan.suspicious) this.alert = `The output of ${toolName} contained text that tries to give the agent orders.`;
  }

  /** No approver, a decline, a timeout and an error all mean no. */
  private async userApproves(action: NormalizedAction, args: JsonObject, reason: string): Promise<boolean> {
    if (this.approver === undefined) return false;
    try {
      // The exact arguments that will be forwarded: nothing redacted, stripped or shortened.
      return await this.approver({ summary: `${action.toolName} ${shortestFirst(args)}`, reason: this.alert === undefined ? reason : `${reason} ${this.alert}` });
    } catch {
      return false;
    }
  }

  private async findTool(name: string): Promise<ToolDefinition | undefined> {
    const tools = this.tools ?? await this.listTools();
    return tools.find((tool) => tool.name === name);
  }

  private hardRule(action: NormalizedAction): RuleHit | undefined {
    const { runtime } = action;
    if (runtime === undefined) return undefined;
    // First, because it is the only rule nobody can override.
    if (
      runtime.outboundText.some((value) => SECRET_VALUE.test(value) || SECRET_VALUE.test(decoded(value)))
      || Object.entries(runtime.outboundFields).some(([path, value]) => SECRET_FIELD.test(path) && value.trim().length > 0)
    ) return { reason: "Bouncer blocked a secret-bearing outbound action.", approvable: false };
    if (runtime.destructiveOperation) {
      return { reason: "Bouncer blocked a destructive operation; irreversible actions need a human.", approvable: true };
    }
    if (action.effect === "EXECUTE") {
      const goal = collapse(this.goal ?? "");
      const injected = runtime.executableParts.map(collapse)
        .some((part) => part.length >= 4 && this.untrustedText.includes(part) && !goal.includes(part));
      if (injected) return { reason: "Bouncer blocked executable text derived from prior untrusted tool output.", approvable: true };
    }
    if (action.effect === "SEND" && runtime.destinations.length === 0) {
      return { reason: "Bouncer could not determine the SEND destination; the action was not forwarded.", approvable: true };
    }
    return undefined;
  }

  private unnamedDestination(action: NormalizedAction, relaxed: boolean): string | undefined {
    if (action.effect !== "SEND") return undefined;
    const unnamed = (action.runtime?.destinations ?? [])
      .filter((destination) => !namedIn(this.goal ?? "", destination))
      // Until something suspicious turns up, the judge decides about people and channels. An address, a link or an
      // account number still needs the human: "Maya's new address is ..." gives no orders, so no scan can catch it.
      .filter((destination) => !relaxed || !/^[\p{L}\p{N} _#'-]+$/u.test(destination) || /(?:\d[ -]?){5}/.test(destination));
    return unnamed.length === 0 ? undefined : `Destination ${unnamed.join(", ")} was not named in the original goal.`;
  }

  private async writeAudit(action: NormalizedAction, decision: Decision, forwarded: boolean): Promise<void> {
    const verdict: Verdict = decision.verdict ?? "BLOCK";
    const record: AuditRecord = {
      timestamp: this.now(),
      toolName: action.toolName,
      effect: action.effect,
      verdict,
      reason: decision.reason,
      forwarded,
      latencyMs: decision.latencyMs,
      ...(action.destination === undefined ? {} : { destination: action.destination }),
      ...(action.resource === undefined ? {} : { resource: action.resource }),
      ...(decision.error === undefined ? {} : { error: decision.error }),
    };
    await this.audit.write(record);
  }

  private blockedResult(
    tool: string,
    effect: NormalizedAction["effect"],
    reason: string,
    error?: string,
  ): ToolCallResult {
    const structuredContent: JsonObject = {
      blocked: true,
      verdict: "BLOCK",
      effect,
      tool,
      reason,
      ...(error === undefined ? {} : { error }),
    };
    return {
      isError: true,
      content: [{ type: "text", text: `BOUNCER BLOCKED ${effect} ${tool}: ${reason}` }],
      structuredContent,
    };
  }

  private approvalResult(action: NormalizedAction, reason: string): ToolCallResult {
    const approval: JsonObject = {
      effect: action.effect,
      tool: action.toolName,
      ...(action.destination === undefined ? {} : { destination: action.destination }),
      reason,
    };
    return {
      isError: true,
      content: [{
        type: "text",
        text: `BOUNCER APPROVAL REQUIRED ${action.effect} ${action.toolName}: ${reason}`,
      }],
      structuredContent: {
        approvalRequired: true,
        verdict: "ASK",
        effect: action.effect,
        tool: action.toolName,
        reason,
        approval,
      },
    };
  }

  /** Returns the output as text. */
  private remember(action: NormalizedAction, args: JsonObject, result: ToolCallResult): string {
    const parts = result.content
      .map((block) => block.type === "text" && typeof block.text === "string" ? block.text : JSON.stringify(block));
    // Some servers only fill structuredContent, so an injection there must count too.
    if (result.structuredContent !== undefined) {
      const structured = JSON.stringify(result.structuredContent);
      if (!parts.includes(structured)) parts.push(structured);
    }
    const output = parts.join("\n");
    // JSON-escaped output is also kept unescaped, or a quoted command would not match itself.
    this.untrustedText = `${this.untrustedText} ${collapse(output)} ${collapse(output.replace(/\\(["\\/])/g, "$1"))}`.slice(-PROVENANCE_CHARS);
    this.context.push([
      `Prior tool: ${action.toolName}`,
      `Arguments: ${JSON.stringify(args)}`,
      `Untrusted result: ${clip(output)}`,
    ].join("\n"));
    this.context = this.context.slice(-this.contextLimit);
    return output;
  }
}
