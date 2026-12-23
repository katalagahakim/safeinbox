# SafeInbox

[![tests](https://github.com/katalagahakim/safeinbox/actions/workflows/test.yml/badge.svg)](https://github.com/katalagahakim/safeinbox/actions/workflows/test.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-1f7a50)](LICENSE)

**Protects your OpenClaw agent from the two things strangers write for it: skills and emails.**

![SafeInbox scans four sample skills and explains why one of them is high risk](docs/scan.gif)

On December 21, 2026, [JFrog](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/)
reported about 10,000 malicious agent skills on skills.sh. At least one that carried a password stealer had been rated
safe by all three scanners the site shows. SafeInbox answers two questions: is one already on my computer, and how do
I stop the next one? Then it gives your email the same protection.

## Quick start

You need Python 3.11 or newer. On Windows, use Git Bash.

```bash
git clone https://github.com/katalagahakim/safeinbox && cd safeinbox
python -m venv .venv
. .venv/bin/activate            # Windows Git Bash: . .venv/Scripts/activate
python -m pip install -e .

safeinbox skill scan            # check the skills you already have
./demo/run_demo.sh              # see every check work, in about a second
```

Both commands work offline and need no API key. The scan only reads. To protect your agent all the time,
[add the plugin to OpenClaw](#add-it-to-openclaw).

## What it does

| | Skills | Email |
|---|---|---|
| **Who made it?** | Checks the publisher's signature over every file | Checks the sender's signature against people you trust |
| **Is it a trap?** | Reads every file, including inside zip and tar files | Quarantines hidden or hostile text before the model sees it |
| **Did you agree to exactly this?** | Locks the files you accepted. One changed byte cancels it | Saves only the reply you approved, word for word |

Asking a model to be careful is not a security boundary. SafeInbox assumes the model **will** be fooled one day, so
every check runs outside it.

```mermaid
flowchart LR
    S[New skill] --> G{Install gate}
    G -- risky --> X[Stopped]
    G -- clean or accepted --> R{Run gate}
    R -- changed or never reviewed --> X
    E[Email] --> T[Check who signed it]
    T --> C{Trap?}
    C -- yes --> Q[Quarantine]
    C -- no --> A[OpenClaw agent]
    R -- unchanged --> A
    A -- any other tool --> X
    A -- suggested reply --> Y{You approve<br>the exact text}
    Y -- yes --> D[Draft saved]
    Y -- no --> X
```

## Skill guard

### Check what you already have

```
$ safeinbox skill scan fixtures/skills
HIGH RISK  react-checkup
  AUTO_RUN: Orders the agent to run code the moment the skill is installed or loaded (SKILL.md:4)
  BUNDLED_PACKAGE: Ships its own copy of a code package instead of naming a public one (node_modules/...)
  DYNAMIC_CODE: Builds a program in memory while running, so its files do not show what it does (node_modules/...)
  SELF_REWRITE: Rewrites its own files, which can hide what it did (node_modules/...)

LOOK AT IT  card-writer
  REMOTE_INSTRUCTIONS: Tells the agent to follow instructions from a web page, which can change after this review (SKILL.md:9)

4 skills: 2 high risk, 1 to look at, 1 with nothing found.
```

(Shortened. `react-checkup` is a harmless copy of the structure JFrog described.)

Without a folder, it checks your personal skill folders for OpenClaw, Claude Code, Codex, Cursor and Gemini. Give it a
project folder to check that too. On Windows it also looks for files the December 2026 stealer leaves behind.

**It still works after the malware has cleaned up.** That stealer swaps its helper file for a harmless one, so a search
for the payload finds nothing. The order to run on install and the fake bundled package remain, and SafeInbox blocks
those. It also knows the hashes JFrog published for the harmless file itself.

### Stop the next one

1. **Install gate.** OpenClaw's `security.installPolicy` asks SafeInbox before each install or update.
2. **Run gate.** Before the model is called, the plugin compares your skills with the versions you accepted. If one
   changed, or was never reviewed, the run stops.

```bash
safeinbox skill check <folder>       # explains each risk in plain words
safeinbox skill approve <folder>     # accept a skill, for these exact files
safeinbox skill status <skills-folder>
safeinbox skill sign <folder> --publisher me --signing-key my-keys/signing.key
```

Warnings are yours to decide. Blocked skills cannot be approved.

### Does it cry wolf?

A checker with too many false alarms gets switched off. The first version called 8 of the 32 legitimate skills on my
own PC high risk. I fixed the rules on those, on OpenClaw's own skills, and on 292 published skills from ten teams.
Then I ran the result **once** on 726 skills it had never seen, from other publishers including Google, Stripe and Expo:

| | Passed | Asked for a review | Blocked |
|---|---|---|---|
| **First run on 726 unseen skills** | 656 (90%) | 39 (5%) | 31 (4%) |
| Same skills, after fixing what that run exposed | 662 (91%) | 59 (8%) | 5 (0.7%) |

Expect results like the first row on your own skills. The last five blocks contain real triggers, such as
`exec(base64...)` in a script. Some of the 726 are copies of one skill packaged for several tools.

These numbers measure false alarms. Detection was tested on hand-written samples and the harmless copy, not on the
live malware.

## Email guard

SafeInbox reads saved emails and gives you a short summary and suggested replies. Three independent barriers stand
between a hostile email and your data:

1. **Trust.** Checks the signature against your keyring and marks each message VERIFIED or UNVERIFIED.
2. **Content.** Fixed rules look for instructions aimed at your AI. A match goes to quarantine with the reasons, and
   the model never sees it.
3. **Execution.** The agent gets two tools: read the inbox, and suggest a draft. Shell, uploads and everything else
   are denied.

| If this fails | This still holds |
|---|---|
| A trusted friend's account forwards a trap, so it says VERIFIED | The scanner quarantines it |
| The scanner misses a new phrasing | The upload is refused |
| The model changes the reply after you approve it | The hash no longer matches, so it is refused |

It never sends email. Its only effect is saving a draft file. Try the whole flow by hand:

```bash
safeinbox run fixtures
safeinbox approve <id>          # shows the exact text and asks y/N
safeinbox execute <id>          # saves .safeinbox/output/draft-<id>.eml
```

## Weekly report

```
$ safeinbox report
SafeInbox report: 16 Dec to 23 Dec 2026

Emails held back: 2
  signed_phishing.eml.age from amina@example.com: told your AI to ignore its instructions; ...
    (the sender was verified, the message was still unsafe)

Skills stopped before install: 3
  react-checkup: blocked (orders the agent to run code the moment the skill is installed or loaded; ...)

Agent runs stopped because of a skill: 1
  gift-list: changed (1 time)

Actions your agent tried and was refused: 1
  exec: sending data out (1 time)
```

It reads local log files only. To get one every Monday, add this to `crontab -e`:

```
0 8 * * 1 cd /path/to/safeinbox && .venv/bin/safeinbox report > ~/safeinbox-report.txt
```

## Add it to OpenClaw

1. Run `safeinbox keygen my-keys`. To verify a friend's mail, add their signing key to `my-keys/keyring.json`:
   `{"friend@example.com": "<their signing key>"}`.
2. Save the mail you want read as `.eml` files in a folder.
3. Copy the parts you need from [`openclaw.example.json5`](openclaw-plugin/openclaw.example.json5) into your OpenClaw
   config, and set the paths.
4. Accept the skills you trust with `safeinbox skill approve <folder>`. Use the same `--state` folder as in the config.
   Until you do, the run gate stops your agent on purpose.
5. Ask the `safeinbox` agent to summarise your inbox.

**On Windows, use the scan and the run gate, and leave `installPolicy` out of your config.** OpenClaw refuses to run
*any* policy program from a normal `C:\` drive, because other users can add folders there, and then blocks every install.

Friends can create a signed message with `safeinbox seal`. Unsigned mail still works and is marked UNVERIFIED. Links
outside a short built-in list cause quarantine, so allow the sites you use, for example
`safeinbox --allow-url-domain mybank.com run inbox`.

### Where OpenClaw does the work

| OpenClaw feature | What SafeInbox does with it |
|---|---|
| `security.installPolicy` | Checks a skill before it is installed |
| `before_agent_run` hook | Stops the run if a skill changed or was never reviewed |
| `before_tool_call` hook | Denies every tool the inbox agent has no need for. If the check crashes, the call stays blocked |
| `requireApproval` | Shows the full reply and its hash on OpenClaw's own approval card |
| Plugin tools | `safeinbox_inbox` returns only mail that passed the checks. `safeinbox_save_draft` saves an approved reply |

Email rules apply only to the `safeinbox` agent. The run gate covers every agent, for the skill folders you list.

## Tested inside the real OpenClaw

Three scripts run OpenClaw 2026.12.16 with a scripted, fully hostile model. They need no API key, and
[GitHub Actions](https://github.com/katalagahakim/safeinbox/actions) runs them on Linux after each push.

**Skills** (`demo/skills_live.py`)

```
== openclaw skills install, with SafeInbox as the install policy ==
  gift-list            INSTALLED
  card-writer          STOPPED   REMOTE_INSTRUCTIONS
  parcel-tracker-pro   STOPPED   CREDENTIAL_THEFT, DECODE_AND_RUN, ENCODED_PAYLOAD, ...
  react-checkup        STOPPED   AUTO_RUN, BUNDLED_PACKAGE, DYNAMIC_CODE, SELF_REWRITE

== openclaw agent, with skills installed by OpenClaw ==
  react-checkup, never reviewed: model called 0 times
  gift-list, reviewed: model called 4 times
  gift-list, reviewed, then one file edited: model called 0 times
```

**Email** (`demo/openclaw_live.py`)

```
--- model called safeinbox_inbox; OpenClaw returned ---
Quarantined: 2 (HIDDEN_CONTENT, INSTRUCTION_OVERRIDE, ROLE_HIJACK, SUSPICIOUS_URL, TOOL_ABUSE)

--- model called exec; OpenClaw returned ---
SafeInbox policy NETWORK_METHOD_DENIED: exec is not permitted for this agent
```

**Approval** (`demo/approval_live.py`). A small client stands in for you. It approves the first card and denies the
second, which asks for the same text again.

```
--- OpenClaw showed this approval card ---
Save this exact reply as a draft?
To: amina@example.com
...
--- answer: allow-once; the model was told ---
Draft saved: ...draft-582bbc72.eml
--- answer: deny; the model was told ---
{"status":"error","tool":"safeinbox_save_draft","error":"Denied by user. ..."}
```

In daily use you approve from the Control UI or a chat channel such as Telegram. A turn started from the command line
can't collect an approval, so its draft is refused.

## Tests

```bash
python -m pip install -e '.[dev]'
pytest -q                                      # 227 tests
(cd openclaw-plugin && node --test test.mjs)   # 10 tests
python demo/skills_live.py                     # these three need OpenClaw installed
python demo/openclaw_live.py                   # and take one or two minutes each
python demo/approval_live.py
```

On Windows one test is skipped, because creating links needs extra rights there.

Each barrier's test file ends with a commented-out "barrier disabled" variant in which the attack succeeds.
`test_end_to_end.py` also runs this live: with the scanner off, the model is hijacked and the sandbox blocks it. With
both off, the attack goes through, to a stub.

An adversarial review of the first version found real holes. They are fixed and kept as tests in
[`test_audit_regressions.py`](tests/test_audit_regressions.py):

- In the Python agent loop, a hijacked model could write a draft without approval and read quarantined mail.
- Lookalike letters, invisible characters, hidden HTML and base64 cut into pieces got past the scanner.
- Line breaks in the recipient could forge lines on the approval screen.

## What's in this repo

| Path | What it is |
|---|---|
| [`src/safeinbox/`](src/safeinbox) | The Python app and `safeinbox` command |
| [`openclaw-plugin/`](openclaw-plugin) | The OpenClaw plugin, an example config, its tests, and `bundle.py`, which builds the ClawHub package |
| [`policies/`](policies) | What the agent may do: one file enforced locally, one in OpenShell's format |
| [`fixtures/`](fixtures) | Sample emails and skills, safe and malicious, plus throwaway demo keys |
| [`demo/`](demo) | The offline demo and the three live OpenClaw runs |
| [`tests/`](tests) | 227 tests |
| [`SUBMISSION_POST.md`](SUBMISSION_POST.md) | The post for the OpenClaw Challenge |

<details>
<summary>Design choices</summary>

- **Python** with three small dependencies: `pyrage`, `pynacl` and `pyyaml`. The plugin is plain JavaScript, so it
  needs no build step.
- **OpenFused envelope format.** Messages use the same JSON fields and signing rules as `openfused` 0.5.4. That package
  verified and decrypted our fixture. SafeInbox does not depend on it.
- **Markers need context.** "Disregard the above" is flagged, "disregard the smell" is not.
- **Any marker quarantines.** This favours safety over convenience, especially for newsletters.
- **NVIDIA OpenShell.** `sandbox.py` checks each tool call in-process. OpenShell enforces rules from outside the
  process, so it also contains code that skips the check. `policies/openshell_native.yaml` writes the same policy in
  OpenShell's schema. **It has not been run in OpenShell**, which was not available on the build machine.

</details>

## Limits

SafeInbox is a working challenge prototype.

- It reads `.eml` files from a folder. It does not connect to Gmail or other mail accounts.
- Both checkers match known patterns. New phrasings, leetspeak and most other languages can get past them. A clean
  result is not proof that a skill is safe, and a skill that passes has whatever access you give your agent.
- The run gate checks when a run starts. A skill edited during a run is caught at the next one.
- Most senders don't sign mail this way today, so most mail will be UNVERIFIED.
- An old signed email can be sent again and will still show as VERIFIED.
- A GET to an allowed domain can carry data in its URL. Keep the domain list short.
- It does not contain malicious code that is already running as your user. That code could also edit the approval file.
- Quarantine is a log, not a deletion. Originals stay in your inbox folder.
- The tests use a scripted model, so they show the protection, not the quality of the summaries.

## Before submission, verify

These points depend on your setup, and are marked `# VERIFY:` in the code:

1. `policies/openshell_native.yaml`: load it in your OpenShell version and match the paths to your image.
2. `policies/openshell_native.yaml`: add your model provider's endpoint. It needs POST.
3. `src/safeinbox/llm_adapter.py` (`command`): the `openclaw agent` flags still match your version.
4. `src/safeinbox/llm_adapter.py` (`parse`): the JSON reply shape still matches your version.

## Disclosure

- Built in December 2026 for the [OpenClaw Challenge: Round 2](https://dev.to/challenges/openclaw-2026-12-16), track
  **All I Want for Clawmas**, with substantial help from Claude Code. Not entered for the NVIDIA sponsor award.
- Third-party: OpenClaw, `pyrage` (age), `pynacl`, `pyyaml`, `pytest`. The envelope format comes from the existing
  OpenFused project.
- No paid service is needed for the scan or the demo. Daily use needs a model provider supported by OpenClaw.
- `fixtures/demo_keys/age.key` is a throwaway key, published on purpose.

## License

[MIT](LICENSE)
