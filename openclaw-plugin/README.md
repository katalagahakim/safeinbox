# SafeInbox for OpenClaw

Protects an OpenClaw agent from two things strangers write for it: emails and skills.

**Skills**

- Stops an agent before its model is called if an installed skill changed or was never reviewed.
- Can answer OpenClaw's `security.installPolicy`, so a dangerous skill is refused before install.
- Checks the skills you already have, for OpenClaw, Claude Code, Codex, Cursor and Gemini.

**Email** (saved `.eml` files)

- Checks who signed each message, and quarantines messages that carry instructions for your AI.
- Lets the agent save a reply only after you approve that exact text. It never sends mail.

## Set up

You need Python 3.11 or newer. Two ways to install:

**From the repo.** Follow the [quick start](https://github.com/katalagahakim/safeinbox#quick-start), then point
`plugins.load.paths` in your OpenClaw config at this folder.

**From a built package.** This makes one folder with everything the plugin needs:

```bash
python openclaw-plugin/bundle.py
python -m pip install "pyrage>=1.2" "pynacl>=1.5" "pyyaml>=6"
openclaw plugins install ./openclaw-plugin/dist --force --accept-capabilities
```

`--accept-capabilities` agrees to what the plugin may do, and `--force` is needed for a local folder.

Either way, copy the parts you need from `openclaw.example.json5` into your OpenClaw config. Set `python` to the
Python that has those packages. On Windows, leave `installPolicy` out: OpenClaw refuses to run any policy program from
a normal `C:\` drive, and then blocks every install.

Accept the skills you trust, or the run gate will stop your agent on purpose:

```bash
export PYTHONPATH=<plugin folder>/python/src      # built package only
python -m safeinbox --state <stateDir> skill scan
python -m safeinbox --state <stateDir> skill approve <skill folder>
```

Source, tests, a demo and the known limits: https://github.com/katalagahakim/safeinbox
