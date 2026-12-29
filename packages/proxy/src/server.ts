import { Server } from "@modelcontextprotocol/server";
import type { CallToolResult, ListToolsResult, Tool } from "@modelcontextprotocol/server";

import type { BouncerProxy } from "./bouncer.js";
import type { Approver, JsonObject, ToolCallResult, ToolDefinition } from "./types.js";

const GOAL_TOOL: Tool = {
  name: "bouncer_set_goal",
  title: "Set Bouncer session goal",
  description: "Set the original user instruction for this session before calling downstream tools.",
  inputSchema: {
    type: "object",
    properties: {
      goal: { type: "string", minLength: 1, description: "The user's original instruction, verbatim." },
    },
    required: ["goal"],
    additionalProperties: false,
  },
  annotations: {
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: false,
  },
};

const toMcpTool = (tool: ToolDefinition): Tool => tool as unknown as Tool;
const toMcpResult = (result: ToolCallResult): CallToolResult => result as unknown as CallToolResult;

const APPROVAL_TIMEOUT_MS = 5 * 60_000;
/** Longer requests are refused, not shortened: nobody should approve text they were not shown. */
const APPROVAL_CHARS = 8_000;
/** Surely fits on one line of a narrow terminal. Other scripts and emoji can be two columns wide, so they never count. */
const FITS_ONE_LINE = /^[ -~]{0,70}$/;

/** Show every invisible, blank or direction-changing character as an escape, so the text cannot look like something else. */
const visible = (text: string): string => text.replace(
  /(?! )[\p{C}\p{Z}\p{Default_Ignorable_Code_Point}\p{Bidi_Control}\u2800]/gu,
  (character) => `\\u{${character.codePointAt(0)!.toString(16)}}`,
);

/** Puts the question to the human through the host's own UI (MCP elicitation). The agent never sees or answers it. */
const elicitationApprover = (server: Server): Approver => async ({ summary, reason }) => {
  if (server.getClientCapabilities()?.elicitation === undefined) return false;
  const [shown, why] = [visible(summary), visible(reason)];
  if (shown.length + why.length > APPROVAL_CHARS) return false;
  const answer = await server.elicitInput({
    mode: "form",
    // At most three lines: Claude Code hides the rest, and cuts each line at the window's width.
    message: [
      `Bouncer stopped this. ${why}`,
      ...(FITS_ONE_LINE.test(shown) ? [] : [`This action is ${shown.length} characters long. Decline if you cannot see all of it.`]),
      shown,
    ].join("\n"),
    requestedSchema: {
      type: "object",
      properties: { allow: { type: "boolean", title: "Allow this action once", default: false } },
      required: ["allow"],
    },
  }, { timeout: APPROVAL_TIMEOUT_MS });
  return answer.action === "accept" && answer.content?.allow === true;
};

export interface ProxyServerOptions {
  proxy: BouncerProxy;
}

export const buildProxyServer = ({ proxy }: ProxyServerOptions): Server => {
  const server = new Server(
    { name: "bouncer-mcp-server", version: "0.1.0" },
    {
      capabilities: { tools: {} },
      instructions: "Call bouncer_set_goal with the user's original instruction before using any downstream tool.",
    },
  );

  const approve = elicitationApprover(server);
  proxy.setApprover(approve);

  server.setRequestHandler("tools/list", async (): Promise<ListToolsResult> => {
    const downstreamTools = await proxy.listTools();
    return { tools: [GOAL_TOOL, ...downstreamTools.map(toMcpTool)] };
  });

  server.setRequestHandler("tools/call", async (request): Promise<CallToolResult> => {
    const { name } = request.params;
    const rawArguments = request.params.arguments;
    const args = (
      typeof rawArguments === "object"
      && rawArguments !== null
      && !Array.isArray(rawArguments)
    ) ? rawArguments as JsonObject : {};

    if (name === GOAL_TOOL.name) {
      const goal = args.goal;
      if (typeof goal !== "string" || goal.trim().length === 0) {
        return {
          isError: true,
          content: [{ type: "text", text: "bouncer_set_goal requires a non-empty goal string." }],
        };
      }
      try {
        const changes = proxy.currentGoal !== undefined && proxy.currentGoal !== goal.trim();
        const approved = changes && await approve({
          summary: `Change the goal to ${JSON.stringify(goal.trim())} from ${JSON.stringify(proxy.currentGoal)}`,
          reason: "Every later action is judged against this goal. Allow it only if this is your new request.",
        }).catch(() => false);
        proxy.setGoal(goal, approved);
      } catch (error) {
        return {
          isError: true,
          content: [{ type: "text", text: error instanceof Error ? error.message : String(error) }],
        };
      }
      return {
        content: [{ type: "text", text: "Bouncer captured the original user goal." }],
        structuredContent: { captured: true },
      };
    }

    const result = toMcpResult(await proxy.callTool(name, args));
    return server.projectCallToolResult(result, undefined);
  });

  return server;
};
