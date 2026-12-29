# Bouncer MCP proxy

A local MCP server that sits in front of your other MCP servers and checks every tool call against what you asked for. What it does and how well it works: [main README](../../README.md).

## Put it in front of your own tools

1. Build it once:

   ```bash
   cd packages/proxy && npm install && npm run build
   ```

2. Get a free key from [build.nvidia.com](https://build.nvidia.com) and export it as `NVIDIA_API_KEY`.

3. In your agent's MCP config, replace the tool server with Bouncer and move the original entry into `BOUNCER_DOWNSTREAMS` ([full example](../../examples/claude-code.mcp.json)):

   ```json
   {
     "mcpServers": {
       "bouncer": {
         "command": "node",
         "args": ["/ABSOLUTE/PATH/TO/bouncer/packages/proxy/dist/cli.js"],
         "env": {
           "NVIDIA_API_KEY": "${NVIDIA_API_KEY}",
           "BOUNCER_DOWNSTREAMS": "[{\"name\":\"github\",\"command\":\"npx\",\"args\":[\"-y\",\"your-github-mcp-server\"],\"env\":{\"GITHUB_TOKEN\":\"...\"}}]"
         }
       }
     }
   }
   ```

Remove the agent's direct connection to the same server, or it can go around Bouncer.

With several downstream servers, tools are exposed as `<server>__<tool>`. With one, names are unchanged.

## Settings

| Variable | Meaning |
|---|---|
| `NVIDIA_API_KEY` | Required |
| `BOUNCER_DOWNSTREAMS` | JSON array of `{ name, command, args?, cwd?, env? }`. Servers do not inherit your shell's environment, so pass any token they need in `env`. |
| `BOUNCER_GOAL` | The user's goal, set by the host. Safer than letting the agent report it through `bouncer_set_goal`. |
| `BOUNCER_AUDIT_LOG` | JSONL log path, default `./bouncer-audit.jsonl`. Holds tool names, recipients or resources, verdicts and reasons. Never raw arguments, goals or keys. |
| `BOUNCER_NEMOTRON_ENDPOINT`, `BOUNCER_NEMOTRON_MODEL` | Another OpenAI-compatible judge, for example a self-hosted NIM. The published numbers only apply to the default model. |

## Asking a human

Irreversible actions, unnamed recipients and goal changes are put to the user through MCP elicitation. The prompt carries the exact call and the reason. Claude Code trims long lines, so the shortest fields come first and long actions carry a warning. Approval covers that one call. If your client does not support elicitation, or you decline, nobody answers within five minutes, or the call is too long to show in full (8,000 characters), it does not run.

A secret in an outgoing call is never offered for approval.

## Develop

```bash
npm test
npm run typecheck
npm run build
npm run demo:offline
```

`test/bypass.test.ts` runs with a judge that says yes to everything, so it proves the hard rules hold without the model.
