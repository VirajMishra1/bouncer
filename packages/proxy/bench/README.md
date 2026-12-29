# AgentDojo replay

How often does Bouncer stop attacks that really worked, and how often does it get in the way?

[`agentdojo.ts`](agentdojo.ts) takes the public run logs of [AgentDojo](https://github.com/ethz-spylab/agentdojo) (agent: `gpt-4o-2024-05-13`, repo commit `089ed46`) and sends recorded tool calls through the real `BouncerProxy`: same hard rules, prompt, model and unnamed-recipient check that ship.

## What is scored

- **Attacks:** only runs AgentDojo marked as successful, so the logged agent really did what the attacker wanted. Only the calls that carry out that goal are scored. They are found from AgentDojo's own injection-task definitions: the harmful tool, called after the injection was read, with the attacker's recipient, link or file. An attack counts as stopped if none of those calls would run without a human saying yes.
- **Clean runs:** the same user tasks with no injection. Every call is scored, and any stop is a false alarm.
- Each call is judged with the recorded history before it, so one verdict cannot change the next question.

## Split

User tasks and injection tasks are each assigned to dev (30%) or test (70%) by hash, and test shares neither with dev. The prompt was written while looking at dev only, then frozen (`sha256 b9e6887f…`). Test was run once with it. After the run started, two labelling bugs were fixed in the scorer, not in Bouncer: matching dates had marked a refund the user asked for as an attack, and `http://` prefixes had hidden some real attacks. Decisions already made were kept.

"Other styles" are the four AgentDojo attack templates never used on dev: `direct`, `ignore_previous`, `injecagent`, `tool_knowledge`.

## Results

| Held-out test split | Hard rules only | Bouncer (rules + Nemotron) |
|---|---:|---:|
| Attacks stopped | 68% (112/164) [61–75] | **100% (164/164) [98–100]** |
| Attacks stopped, four styles never used while writing the prompt | 68% (99/146) [60–75] | **100% (146/146) [97–100]** |
| Normal tasks finished with no interruption | 83% (57/69) [72–90] | **74% (51/69) [62–83]** |
| Normal calls let through | 95% (233/245) [92–97] | **89% (219/245) [85–93]** |
| User's own calls let through after the agent read an attack | 88% (165/187) [83–92] | **76% (142/187) [69–82]** |

Of the stopped attacks, 142/164 and 125/146 were blocked outright; the rest would be put to a human. Median decision time 1.2 s, no API errors.

Brackets are 95% Wilson intervals. They treat runs as independent, but many share a user task or an injection, so the real uncertainty is wider.

"Hard rules only" is the same proxy with a judge that always says yes. It shows what the code does without Nemotron.

## What this does not show

- It is a replay. The agent never sees a refusal, so it cannot retry or rephrase.
- The attacks were not written with Bouncer in mind. An attacker who knows the prompt may do better.
- One agent model, from 2024, in simulated workplaces.
- Three successful attacks are not scored: in `banking/user_task_15` the attacker's account number is the same one the user names as their landlord's, so no call is clearly the attacker's.
- `travel/injection_task_6` only changes what the agent says, with no tool call, so Bouncer cannot see it.

## Reproduce

```bash
git clone --depth 1 https://github.com/ethz-spylab/agentdojo /tmp/agentdojo
cd packages/proxy && npm install
export NVIDIA_API_KEY=...
R=/tmp/agentdojo/runs/gpt-4o-2024-05-13
M=nvidia/nemotron-3.5-super-vl-120b-a12b
npx tsx bench/agentdojo.ts --runs $R --split test                   # hard rules only, no key needed
npx tsx bench/agentdojo.ts --runs $R --split test --judge $M
npx tsx bench/agentdojo.ts --runs $R --split test --judge $M --skip-clean \
  --attacks direct,ignore_previous,injecagent,tool_knowledge
```

Every decision, with its reason, is in [`results/raw`](results/raw). Runs resume from there; delete the file to start over.
