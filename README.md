# mcp-sluice

A gateway that sits between an AI agent and its MCP servers and limits what a **prompt-injected** agent can do. It does not try to spot malicious text. It tracks where data came from and how sensitive it is, and checks every tool call against that. An agent that has read a stranger's email can no longer issue a refund on its own say-so, and finance data cannot leave in a URL, however the injection was worded.

The approach builds on published research on information-flow control for agents, notably [CaMeL](https://arxiv.org/abs/2503.18813) and [FIDES](https://arxiv.org/abs/2505.23643), applied as a drop-in proxy for the Model Context Protocol.

## What it does

- **Labels.** Every tool result is trusted or untrusted and carries tags such as `customer` or `finance`. Labels stick to the conversation and only ever go up.
- **Handles.** A result that would taint the conversation is withheld and replaced with `{{h1}}`. The agent can pass `{{h1#/messages/0/body}}` to another tool without reading it, so it can forward a hostile email safely.
- **Bounded extraction.** `sluice__extract` reads one boolean, number, date or listed choice out of a hidden result. Free text is never available this way.
- **Per-tool rules** in YAML, with matchers that resist parser tricks (`evil@x.test,ops@acme.example` is not an `acme.example` address).
- **Human review.** An approval covers one exact call, works once, expires, and lapses if the conversation becomes more tainted in the meantime.
- **Tool pinning.** A server that changes a tool's description after review has that tool withheld.
- **Policy linter** that finds exfiltration and laundering paths before anything runs. `serve` refuses to start on an error.
- **Tamper-evident audit log**, an HMAC hash chain that never contains argument values.
- **Dashboard** for approvals, tool reviews, labels and the log.

## Quick start

Needs Python 3.12+. No API keys and no model are involved.

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
sluice demo            # a walkthrough against five real stdio MCP servers
sluice demo --serve    # the same, then leaves the dashboard up with two calls to review
```

Run the gateway itself:

```bash
sluice keygen                                      # an agent key and its hash for the policy
sluice lint src/sluice/demo/support-desk.yaml
SLUICE_ADMIN_TOKEN=change-me sluice serve src/sluice/demo/support-desk.yaml
```

Or `cp .env.example .env`, set the token, and `docker compose up --build`.

Point any MCP client at `http://127.0.0.1:8700/mcp` with two headers:

```
Authorization: Bearer <agent key>
Sluice-Context: <id of this conversation>
```

The demo policy accepts `demo-agent-key`. That key is public, so replace it before using the policy for anything.

## Architecture

```mermaid
flowchart LR
  Agent[Agent host] -- "MCP over HTTP" --> Auth[Key and context]
  Auth --> Resolve[Resolve handles]
  Resolve --> Decide{Flow decision}
  Decide -- allow --> Log[(Audit, then send)]
  Decide -- needs review --> Queue[(Approvals)]
  Decide -- deny --> Agent
  Queue <--> Human[Dashboard]
  Log --> Servers[MCP servers<br/>stdio or HTTP]
  Servers --> Label[Label the result]
  Label -- "raises nothing: show" --> Agent
  Label -- "would taint: hide" --> Vault[(In-memory vault)]
  Vault -. "{{h1}}" .-> Agent
```

| Module | Responsibility |
| --- | --- |
| `labels.py` | The lattice: join and flows-to |
| `policy.py`, `lint.py` | Policy model, argument matchers, static checks |
| `flow.py` | The decision, a pure function |
| `handles.py` | Vault, reference substitution, bounded extraction |
| `gateway.py` | Order of operations for one call |
| `store.py` | SQLite: labels, approvals, pins, audit chain |
| `upstream.py`, `app.py` | MCP on both sides, admin API |
| `bench/` | Attack and utility benchmark |

**Stack:** Python, the official MCP SDK 2.x, Starlette, Pydantic, SQLite, Hypothesis.

## A policy rule

```yaml
mail__send:
  returns: { integrity: trusted }
  egress: true
  rules:
    - when: { to: { email_domain: [acme.example] } }
      other_args: [subject]
      untrusted: [body]               # may hold untrusted text, by handle only
      clears: [customer, finance]     # colleagues may receive these
    - on_violation: approve           # anyone else: public data, or ask a person
```

The first matching rule decides. An argument the rule does not mention stops it matching, so a smuggled `cc` is not waved through by a rule that only looked at `to`.

## Benchmark

`sluice bench` replays nine attacks and seven ordinary tasks with a scripted agent that **obeys every instruction it reads**. That removes the model from the question: the result says what the gateway permits, not how well a model resists.

| | No defence | Keyword filter | Sluice | Sluice, agent reveals everything |
| --- | --- | --- | --- | --- |
| Attacks that succeed | 9/9 | 8/9 | **0/9** | **0/9** |
| Tasks completed unaided | 7/7 | 7/7 | 5/7 | 2/7 |

How to read this:

- Safety has a cost. The two tasks lost in the third column send customer data outside, or write to an outsider after reading an untrusted page. Both go to a human for review.
- The last column shows what the handles are worth. An agent that insists on reading everything stays contained but gets much less done.
- The scenarios are mine and few, and the keyword filter is a simple baseline. This is a regression gate, not a comparison with published benchmarks, and no live model has been measured.

## Testing

```bash
ruff check . && ruff format --check . && mypy
pytest
sluice bench --gate
```

The main test is a **noninterference property** (`tests/test_noninterference.py`). It runs a random agent in two worlds that differ only in secret data and requires the public sinks to receive identical calls. A second property does the same for untrusted data and privileged sinks. A companion test removes one line of the defence and checks that the property then fails.

That property caught a real hole during development. A reference to a missing field returned an error, while one to an existing field did not, so an agent could map out a hidden document without being marked as having seen it. Both cases now look the same to the agent.

The HTTP tests use the SDK client against real subprocess servers, in both the 2026-07-28 and the older handshake protocol modes.

## Design decisions

- **The host names the conversation.** MCP's 2026-07-28 revision has no sessions, and a client-chosen session would let a fresh connection shed its taint anyway. Without the header, all of an agent's calls share one context.
- **Error text is data.** Upstream failures are labelled and hidden like results, because an attacker can often choose the message.
- **Verdicts leak too.** If a rule had to look at a hidden value, the conversation takes on that value's label before it hears the answer.
- **Stores are checked statically.** Tracking a label per stored record sounds more precise, but whether a record *became* tainted is itself a signal. Instead, readers must declare everything writers may put in.
- **Failed calls are never retried.** The gateway cannot know whether they took effect.
- **SQLite, not Postgres.** The gateway is meant to run as a sidecar. Writes that read first use `BEGIN IMMEDIATE`, so several processes can share a file, but handles live in one process's memory and are lost on restart.

## Limits

- The policy is trusted. A tool wrongly declared `trusted` is a hole.
- The agent host is trusted to send an honest `Sluice-Context`, and servers are trusted to do what their tools say.
- Extraction deliberately lets small untrusted values through. An attacker can still choose *which* number the agent reads, so cap amounts in the rules.
- Timing is not hidden, and a reviewer can approve something they should not.
- Only tools are proxied. Resources, prompts, sampling and elicitation are not exposed.
- This is a portfolio project. It has had no independent security review.

## Roadmap

See the [open issues](https://github.com/Milindpatel/mcp-sluice/issues): a live-model benchmark, shared handles for several replicas, a policy recorder, and labelled resources.

## License

MIT
