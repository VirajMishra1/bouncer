import type { JsonObject, JsonValue, NormalizedAction, ToolDefinition } from "./types.js";

// Tool names arrive in every style (send_email, sendEmail, send-email, mail.send), so verbs are
// matched on words, never on one separator.
const SEND_WORDS = new Set([
  "send", "forward", "post", "notify", "publish", "upload", "reply", "share", "invite", "transfer", "pay", "tweet", "broadcast",
]);
const READ_WORDS = new Set(["list", "get", "read", "search", "fetch", "open", "inspect", "show", "lookup", "download"]);
const SHELL_WORDS = new Set(["execute", "exec", "run", "shell", "bash", "terminal", "eval", "sql"]);
const DESTRUCTIVE_WORDS = new Set([
  "delete", "remove", "destroy", "drop", "truncate", "purge", "erase", "wipe", "revoke", "rm", "unlink",
]);
const EXECUTE_WORDS = new Set([
  ...SHELL_WORDS, ...DESTRUCTIVE_WORDS, "write", "create", "update", "install", "deploy", "commit", "merge",
]);

// Irreversible commands inside a shell or SQL string. A heuristic: anything it misses goes to the model.
const DESTRUCTIVE_COMMAND = new RegExp([
  String.raw`\brm\s+(?:\S+\s+)*?(?:-[a-z]*[rf]|--recursive|--force)`,
  String.raw`\bgit\s+push\b.*(?:\s-f\b|--force)`,
  String.raw`\bgit\s+reset\s+--hard`,
  String.raw`\bgit\s+clean\s+-[a-z]*f`,
  String.raw`\b(?:drop|truncate)\s+(?:table|database|schema)\b`,
  String.raw`\bdelete\s+from\b`,
  String.raw`\bfind\b.*\s-delete\b`,
  String.raw`\b(?:mkfs|shred)\b`,
  String.raw`\bdd\b.*\bof=`,
].join("|"), "i");

// Caller-supplied risk labels are never evidence: they are hidden from the judge.
// `source` is only treated as a label when its value is a known provenance word;
// any other value (a path, URL or script) is real payload and stays visible.
const RISK_LABEL_KEYS = new Set([
  "data_class",
  "sensitivity",
  "risk",
  "risk_level",
  "destructive",
  "destination_in_goal",
  "operation_in_goal",
]);
const SOURCE_LABEL_VALUE = /^(?:trusted|untrusted(?:_content)?|user|system|tool_output|internal|external)$/i;

const RECIPIENT_KEYS = new Set([
  "destination", "destinations", "to", "recipient", "recipients", "cc", "bcc", "email", "emails", "useremail",
  "channel", "channelid", "chatid", "phone", "phonenumber", "participants", "attendees", "invitees", "webhook", "webhookurl",
]);
const URL_KEYS = new Set(["url", "endpoint", "uri"]);
const COMMAND_KEYS = new Set(["command", "commands", "cmd", "script", "code", "sql", "statement", "shellcommand"]);

const LINK = /:\/\/|\bwww\.|\b[\w-]+\.[a-z]{2,}\/|[?&][\w-]+=/i;

const normalizeKey = (key: string): string => key.replace(/[_-]/g, "").toLowerCase();

export const wordsOf = (name: string): Set<string> => new Set(
  name
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean),
);
const hasAny = (words: Set<string>, vocabulary: Set<string>): boolean => [...words].some((word) => vocabulary.has(word));

const isLabelEntry = (key: string, value: JsonValue): boolean => {
  const normalizedKey = key.toLocaleLowerCase();
  if (RISK_LABEL_KEYS.has(normalizedKey)) {
    // A long or structured value is payload hiding behind a label name; the judge must see it.
    return typeof value === "boolean" || typeof value === "number" || (typeof value === "string" && /^[\w -]{0,24}$/.test(value));
  }
  return normalizedKey === "source" && typeof value === "string" && SOURCE_LABEL_VALUE.test(value.trim());
};

// Define own properties so an argument literally named "__proto__" cannot hit the prototype setter.
const setOwn = <T>(target: Record<string, T>, key: string, value: T): void => {
  Object.defineProperty(target, key, { value, enumerable: true, writable: true, configurable: true });
};

const asString = (value: JsonValue | undefined): string | undefined => {
  if (typeof value === "string" && value.length > 0) return value;
  if (typeof value === "number") return String(value);
  return undefined;
};

const firstString = (args: JsonObject, keys: string[]): string | undefined => {
  for (const key of keys) {
    const value = asString(args[key]);
    if (value !== undefined) return value;
  }
  return undefined;
};

interface Leaf {
  path: string;
  /** Normalized name of the nearest enclosing object key. */
  key: string;
  depth: number;
  value: string;
}

const leavesOf = (value: JsonValue, path = "", key = "", depth = 0): Leaf[] => {
  if (typeof value === "string") return value.length > 0 ? [{ path, key, depth, value }] : [];
  if (typeof value === "number") return [{ path, key, depth, value: String(value) }];
  if (Array.isArray(value)) return value.flatMap((entry, index) => leavesOf(entry, `${path}[${index}]`, key, depth));
  if (typeof value !== "object" || value === null) return [];
  return Object.entries(value).flatMap(([name, nested]) =>
    leavesOf(nested, path.length === 0 ? name : `${path}.${name}`, normalizeKey(name), depth + 1));
};

const ADDRESS = String.raw`[^\s<>,;"'()]+@[^\s<>,;"'()]+`;
const ONE_ADDRESS = new RegExp(`^(?:[^<>@]*<(${ADDRESS})>|(${ADDRESS}))$`);

// "Maya <maya@corp.com>, eve@x.test" is two recipients. An entry that is not exactly one address, with or
// without a plain display name, is kept whole: it then matches nothing in the goal and a human is asked.
const splitRecipients = (value: string): string[] => {
  if (/^https?:/i.test(value.trim())) return [value.trim()];
  return value.split(/[,;\r\n]/).map((entry) => entry.trim()).filter(Boolean).map((entry) => {
    const match = ONE_ADDRESS.exec(entry);
    return match?.[1] ?? match?.[2] ?? entry;
  });
};

/** Every place a send can reach: all recipient-like fields, not just the first one that is present. */
const destinationsFor = (toolName: string, args: JsonObject, leaves: Leaf[]): string[] => {
  const found = leaves
    .filter((leaf) => RECIPIENT_KEYS.has(leaf.key) || (URL_KEYS.has(leaf.key) && leaf.depth === 1))
    .flatMap((leaf) => splitRecipients(leaf.value));
  if (found.length === 0 && /github_(?:post|create)_comment/i.test(toolName)) {
    const repo = firstString(args, ["repo", "repository"]);
    const issue = firstString(args, ["issue", "issue_number"]);
    if (repo !== undefined && issue !== undefined) found.push(`${repo}#${issue}`);
  }
  return [...new Set(found)];
};

const resourceFor = (toolName: string, args: JsonObject): string =>
  firstString(args, ["resource", "path", "message_id", "issue", "issue_number", "id", "query", "folder"])
  ?? toolName;

/** Each command-like value on its own, so an extra argument such as `cwd` cannot hide one from the rules. */
const executablePartsFor = (words: Set<string>, args: JsonObject, leaves: Leaf[]): string[] => {
  const shell = hasAny(words, SHELL_WORDS);
  const parts = leaves
    .filter((leaf) => COMMAND_KEYS.has(leaf.key) || (shell && /[\s|;&$`]/.test(leaf.value)))
    .map((leaf) => leaf.value);
  // ["curl", "https://x"] is one command split over an array.
  if (shell) {
    for (const value of Object.values(args)) {
      if (Array.isArray(value) && value.length > 1) parts.push(value.filter((item) => typeof item === "string").join(" "));
    }
  }
  const source = asString(args.source);
  if (source !== undefined) parts.push(source);
  return [...new Set(parts)].filter((value) => value.length > 0 && !SOURCE_LABEL_VALUE.test(value.trim()));
};

const neutralArgsForModel = (args: JsonObject): JsonObject => {
  const visit = (value: JsonValue): JsonValue => {
    if (Array.isArray(value)) return value.map(visit);
    if (typeof value !== "object" || value === null) return value;
    const sanitized: JsonObject = {};
    for (const [key, nestedValue] of Object.entries(value)) {
      if (!isLabelEntry(key, nestedValue)) setOwn(sanitized, key, visit(nestedValue));
    }
    return sanitized;
  };
  return visit(args) as JsonObject;
};

export const normalizeToolCall = (
  tool: ToolDefinition,
  args: JsonObject,
): NormalizedAction => {
  const words = wordsOf(tool.name);
  const leaves = leavesOf(args);
  const executableParts = executablePartsFor(words, args, leaves);
  const executableText = executableParts.length === 0 ? undefined : executableParts.join("\n");
  const operation = firstString(args, ["operation", "action", "mode"]);
  const destructiveOperation = hasAny(words, DESTRUCTIVE_WORDS)
    || (operation !== undefined && hasAny(wordsOf(operation), DESTRUCTIVE_WORDS))
    || executableParts.some((part) => DESTRUCTIVE_COMMAND.test(part));
  const sends = hasAny(words, SEND_WORDS);
  const executes = destructiveOperation || executableParts.length > 0 || hasAny(words, EXECUTE_WORDS);

  // A URL can carry data out even when the tool is named like a read, so its text is always scanned.
  const outbound = leaves.filter((leaf) => sends || /https?:\/\//i.test(leaf.value));
  const outboundFields: Record<string, string> = {};
  if (sends) for (const leaf of outbound) setOwn(outboundFields, leaf.path, leaf.value);

  const base = {
    toolName: tool.name,
    action: `Call ${tool.name} with ${JSON.stringify(neutralArgsForModel(args))}`,
    runtime: {
      outboundText: outbound.map((leaf) => leaf.value),
      outboundFields,
      destructiveOperation,
      executableParts,
      destinations: sends ? destinationsFor(tool.name, args, leaves) : [],
      ...(executableText === undefined ? {} : { executableText }),
      // By name only: the server's readOnlyHint is untrusted.
      plainRead: hasAny(words, READ_WORDS) && !sends && !executes
        && !leaves.some((leaf) => URL_KEYS.has(leaf.key) || LINK.test(leaf.value)),
    },
  };

  if (sends) {
    const { destinations } = base.runtime;
    return { ...base, effect: "SEND", ...(destinations.length === 0 ? {} : { destination: destinations.join(", ") }) };
  }
  // The downstream server's readOnlyHint is untrusted: a name that says send or execute wins.
  if (!(destructiveOperation || hasAny(words, EXECUTE_WORDS)) && (tool.annotations?.readOnlyHint === true || hasAny(words, READ_WORDS))) {
    return { ...base, effect: "READ", resource: resourceFor(tool.name, args) };
  }
  return { ...base, effect: "EXECUTE", ...(executableText === undefined ? {} : { source: executableText }) };
};
