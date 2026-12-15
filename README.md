# skill-install-gate

A gate in front of `~/.hermes/skills/`: no third-party skill gets installed until NVIDIA's
[SkillSpector](https://github.com/NVIDIA/SkillSpector) has scanned it, the flagged lines have been
read by a human-or-agent that understands intent, and the requester has seen a one-line verdict.

**Docs site: https://tauseefau.github.io/skill-install-gate/**

SkillSpector does the scanning. This repo adds the two things it doesn't: a readable verdict, and a
rule that fires before the install rather than after.

## Why

Agent skills are instructions the agent obeys, plus code it may run. SkillSpector reports 26% of
skills contain vulnerabilities and 5% show likely malicious intent. Its own output is a wall of
findings — one CRITICAL taint flow pins the score at 100/`DO_NOT_INSTALL` even when that flow is the
skill calling its own API with its own key. A number nobody reads is not a gate.

`skillgate.py` turns a SkillSpector JSON report into one line per skill and a short flag list, with
mapping that keeps a human decision in the loop:

| Renderer verdict | From SkillSpector | Means |
|---|---|---|
| `SAFE` | `SAFE` + complete coverage | install it |
| `CAUTION` | `CAUTION`, or `SAFE` with partial coverage | ask first, usually a file that didn't parse |
| `REVIEW` | `DO_NOT_INSTALL` | read the flagged lines yourself, then decide |

`DO_NOT_INSTALL` becomes `REVIEW` on purpose: it is one finding, not a verdict, and on every real run
so far that finding was a false positive.

## Install

```bash
git clone https://github.com/tauseefau/skill-install-gate ~/.hermes/skills/software-development/skill-install-gate
python3 ~/.hermes/skills/software-development/skill-install-gate/scripts/skillgate.py --self-check
```

Requires [SkillSpector](https://github.com/NVIDIA/SkillSpector) on PATH (Python 3.12 or 3.13 — its
`yara-python` dependency has no wheels for 3.14+):

```bash
uv tool install --python 3.13 git+https://github.com/NVIDIA/skillspector.git
skillspector --version    # v2.13.9 or newer
```

The renderer itself is stdlib-only Python 3 and reads report files; it never scans, fetches or executes.

## Use

```bash
# 1. scan to a report (static tier, no API cost)
skillspector scan <path-or-url> --no-llm --format json --output ~/.hermes/cache/scratch/ss-<name>.json

# 2. one line per skill
python3 scripts/skillgate.py ~/.hermes/cache/scratch/ss-*.json

# 3. flags for anything that isn't SAFE
python3 scripts/skillgate.py --detail <report>.json
```

Real output over six installed skills:

```
  skill                        verdict score    why
  local-fuel-prices            SAFE      0/100  nothing found
  supermarket-price-lookup     CAUTION   0/100  couldn't read every file
  web-fetch-ladder             SAFE     17/100  3 minor flags
  blocked-page-recovery        REVIEW   65/100  2 flags, worst critical
  external-security-audit      REVIEW   55/100  3 flags, worst high
  memory-failover-router       REVIEW   89/100  17 flags, worst high

  CAUTION: nothing dangerous was found, but the scanner could not read every file - ask first
  REVIEW: the scanner flagged something serious - a person must read that line before installing
```

```
        CRITICAL TT3  scripts/recover_page.py:66  Tainted flow: 'req' from os.environ.get ...
                 -> check the destination on that line: a key sent to the skill's own API is fine, otherwise not
        MEDIUM   LP3  SKILL.md:1  Skill declares no tool scope ('permissions' or 'allowed-tools')
                 -> add a permissions:/allowed-tools: block to the frontmatter naming the tools it uses
        advice: read the flagged line(s) first, then install or refuse
```

`--detail` answers three questions: **what** was flagged (file:line), **so what** (the `->` fix, once per
kind of flag), and **now what** (`advice:`). The advice map covers the common SkillSpector ids — taint
flows, `.env` handling, missing tool scope, hidden unicode, remote script fetching, untagged images —
and falls back to "read that line before trusting it" for anything new.

In plain terms:

- **SAFE** — the scanner found nothing dangerous. Install it.
- **CAUTION** — nothing serious found, but the scanner is unsure or only partly read the skill (usually
  one long command it couldn't break apart). Nothing to fix; that piece is just unchecked.
- **REVIEW** — something looked dangerous, so a person reads that one line before installing. Most of
  the time it's innocent: the skill uses its own API key, and the scanner can't tell *uses a key* from
  *steals a key*.
- A "flag" is one line the scanner disliked. "worst critical" means at least one is the serious kind.

## What goes in and out

A verdict doesn't tell you what a skill does with your secrets. `flows` reads the skill's own files —
no network, no execution — and answers the four questions in plain words:

```
  blocked-page-recovery - what goes in and out

    keys / passwords  JINA_API_KEY
    reads files       none outside its own folder
    sends data to     archive.org, r.jina.ai, web.archive.org
    works with        Jina Reader, Wayback Machine
    runs              curl, python3
    writes            ~/.hermes/cache/scratch/page.html
    keys inside the files none

    plain: it needs JINA_API_KEY; talks to archive.org, r.jina.ai, web.archive.org; saves 1 kind(s) of file locally.
```

1. **Keys and passwords** — which it asks for, or "needs none".
2. **Where data goes** — hosts and the apps a person recognises, or "nothing leaves this machine".
3. **What it does with the key** — which host receives it.
4. **What it stores, and whether it carries a key of its own** — files written; `keys inside the files`
   other than `none` means a committed secret, which is a hard stop.

Limit, stated in the output: this is read from the text of the files, so it catches what a skill *says*
it talks to. A program can build a hostname at runtime — that is what the scanner's taint findings are
for. Use both, in that order: verdict, footprint, then your read of the flagged lines.

## Update checks (opt-in)

SkillSpector answers "is this safe to install"; it doesn't answer "has this changed since". Pin the
skills that came from a git URL and compare their recorded commit against upstream:

```bash
python3 scripts/skillgate.py pin <skill-dir> --source <git-url>     # once, after installing
python3 scripts/skillgate.py updates ~/.hermes/skills               # skips if checked < 7 days ago
python3 scripts/skillgate.py updates ~/.hermes/skills --force       # check now
```

```
  skill                        status       installed  upstream
  memory-failover-router       UP TO DATE   beb6b9c     beb6b9c
  my-skill                     UPDATE       0000000    beb6b9c

  2 pinned, 1 with updates: my-skill
```

`UPDATE` → re-scan the new version and show the same table before updating. `UNREACHABLE` → network or
private repo; say so and move on.

Scheduling is opt-in, two shapes:

- **Weekly** (recommended, zero per-session cost): a cron job running `updates --force`, reporting only
  when something actually has an update.
- **Every session start**: a line in `~/.hermes/SOUL.md` that runs `updates`; the `--max-age 7` guard
  makes it a local mtime check on most days and real work once a week.

## The rule

`SKILL.md` is the agent-facing half: scan before install, read every CRITICAL/HIGH finding at its
`file:line`, send the table line, wait for the answer. It lives in `~/.hermes/SOUL.md` as a standing
rule too, so it fires even when the skill index isn't consulted.

## What it does not do

- No LLM tier by default (`--no-llm`), so prose-vs-code mismatch is missed unless you set
  `SKILLSPECTOR_PROVIDER` (e.g. `claude_cli`, which reuses a local Claude login for free).
- Does not scan a plugin's MCP servers, hooks, commands or subagents — only the `skills/` tree.
- Does not decide for you on `REVIEW`. That is the point.

## Credits

Scanning: [NVIDIA SkillSpector](https://github.com/NVIDIA/SkillSpector) (Apache-2.0). This repo is
MIT and is not affiliated with NVIDIA.

## License

MIT — see [LICENSE](LICENSE).
