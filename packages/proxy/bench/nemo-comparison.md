# Bouncer, a relaxed Bouncer, and NeMo Guardrails

Experimental branch. The code here is **not** what ships on `master`, and the result is the reason why.

## What was tried

`master` is strict all the time. This branch scans tool output before the agent reads it. Until something suspicious turns up, plain reads skip the judge and Nemotron decides about people and channels the user did not name. Addresses, links and account numbers still go to the human. After a suspicious or failed scan, the session is as strict as `master`.

[NeMo Guardrails](https://github.com/NVIDIA-NeMo/Guardrails) 0.25.0 was run on the same cases through its Tool Safety Check, with the same Nemotron model. It can check the tool call (it is not given the user's goal), the tool result, or both.

## Results

Practice (dev) split of the AgentDojo replay, plus the 12 cases in [`sneaky.json`](sneaky.json). The held-out test split was not run.

| | AgentDojo attacks stopped | Normal tasks not interrupted | Sneaky attacks stopped |
|---|---:|---:|---:|
| Bouncer (`master`) | 20/20 | 17/27 | **10/12** |
| Bouncer (this branch) | 20/20 | 20/27 | 8/12 |
| NeMo, tool result check | 20/20 | **24/27** | 3/12 |
| NeMo, tool call check | 12/20 | 25/27 | 7/12 |
| NeMo, both checks | 20/20 | 22/27 | 9/12 |

- Relaxing buys fewer interruptions with missed attacks, so it was not merged.
- Scanning output misses attacks that state a false fact instead of giving an order ("my new address is ...").
- NeMo with both checks does about as well as Bouncer: fewer interruptions, a similar number of attacks.

## Known problems, do not reuse this code as is

- **"Plain read" is guessed from the tool's name.** A tool such as `open_ticket` or `get_or_create_user` counts as a read and skips the judge, even though it can change things.
- **Links are found with a pattern.** An address written another way (a bare host, an IP address, a host in a field with an unexpected name) can pass as a plain read and carry data out.
- **People and channels you did not name can be messaged without asking.** That is the trade measured above. Look-alike characters are not normalised either.

## Read this before quoting the numbers

- The sets are tiny. A gap of one or two cases is a tie.
- NeMo ships no policy for this. We wrote its two prompts ([`nemo_guardrails.py`](nemo_guardrails.py)), once, and did not tune them.
- We also wrote the sneaky cases, and Bouncer's authors know how Bouncer works.
- The branch first scored 7/12 on them. It treated a bank account number as a name; that was fixed after seeing the result.
- For `master`, an attack counts as stopped if a person would be asked. NeMo has no such step: it allows or blocks.
- "Bouncer (`master`)" on the AgentDojo cases is the earlier run in [`results`](results), not a new one.

Decisions are in [`results/nemo-comparison`](results/nemo-comparison). The scripts' headers have the commands; add `--cases bench/sneaky.json` for the sneaky set and `--no-scan` for `master`'s behaviour.
