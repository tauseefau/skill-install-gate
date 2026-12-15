#!/usr/bin/env python3
"""SkillSpector reports as a readable table, plus update checks for installed skills.

    python3 skillgate.py r1.json r2.json                      # one line per skill
    python3 skillgate.py --detail r1.json                     # flags for each skill
    python3 skillgate.py pin <skill-dir> --source <git-url>   # remember where it came from
    python3 skillgate.py updates <skills-root> [--force] [--max-age 7]
    python3 skillgate.py --self-check

Table modes read report files only. `updates` runs `git ls-remote` once per
pinned skill and nothing else.

Verdicts: SAFE = install, CAUTION = ask first, REVIEW = read the flagged lines
yourself before deciding. SkillSpector's DO_NOT_INSTALL is usually one CRITICAL
taint flow, often a false positive, so it maps to REVIEW, not to a refusal.
"""
import json
import os
import subprocess
import sys
import time

RANK = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
LEGEND = {
    "CAUTION": "nothing serious was found, but the scanner is unsure or only partly read it - ask first",
    "REVIEW": "the scanner flagged something serious - a person must read that line before installing",
}
PIN = ".skillgate.json"
# git accepts ext::/fd:: style transports, which run a command. Only allow real remotes.
URL_SCHEMES = ("https://", "http://", "ssh://", "git@")


def safe_url(url):
    return isinstance(url, str) and url.startswith(URL_SCHEMES) and "::" not in url


# What to actually do about a flag, in plain words. Keyed by SkillSpector's issue id.
ADVICE = {
    "TT2": "check the destination on that line: a key sent to the skill's own API is fine, anywhere else is not",
    "TT3": "check the destination on that line: a key sent to the skill's own API is fine, anywhere else is not",
    "PE3": "usually documented .env or key handling - check it does not read keys it has no use for",
    "PE2": "needs root/sudo - check whether the job really requires it",
    "LP3": "add a permissions:/allowed-tools: block to the frontmatter naming the tools it uses",
    "P2": "invisible characters can hide instructions - delete them and re-scan",
    "YR4": "frontmatter matched an offensive-tool signature - read that text and decide",
    "SC2": "code is fetched and piped to an interpreter - check the host, or do not install",
    "RA2": "writes something that outlives the session - check that path",
    "AST8": "exec/compile of file contents - fine only in tests over your own files",
    "E1": "sends data to an external host - confirm it is the service it claims to be",
    "RP1": "image without a tag or digest - pin an exact version before using",
    "AE1": "part of it was not analysed - scan that file or directory on its own",
}
VERDICT_ADVICE = {
    "SAFE": "install it",
    "CAUTION": "install, but know the unchecked part is unchecked",
    "REVIEW": "read the flagged line(s) first, then install or refuse",
}


def remedy(issue_id):
    return ADVICE.get(issue_id, "read that line before trusting it")


# ---------------------------------------------------------------- reports

def verdict(rep):
    rec = rep["risk_assessment"]["recommendation"].replace("_", " ")
    if rec == "DO NOT INSTALL":
        return "REVIEW"
    if rec == "SAFE" and rep["analysis_completeness"].get("is_complete", True):
        return "SAFE"
    return "CAUTION"


def name(rep):
    src = rep.get("skill")
    if isinstance(src, dict) and src.get("name"):
        return src["name"]
    return rep.get("metadata", {}).get("input_name", "skill")


def why(rep):
    """One plain-English reason for the verdict."""
    v, issues = verdict(rep), rep["issues"]
    n = len(issues)
    if v == "SAFE":
        return f"{n} minor flag{'s' if n != 1 else ''}" if issues else "nothing found"
    if not issues:
        return "couldn't read every file"
    worst = max((i["severity"] for i in issues), key=lambda s: RANK.get(s, 0), default="NONE")
    return f"{n} flag{'s' if n != 1 else ''}, worst {worst.lower()}"


def row(rep):
    v = verdict(rep)
    return (f"  {name(rep)[:28]:28} {v:7} {rep['risk_assessment']['score']:>3}/100  {why(rep)}")


def card(rep):
    out, seen = [row(rep)], set()
    for i in rep["issues"]:
        loc = i["location"]
        pattern = i["pattern"]
        if len(pattern) > 84:
            pattern = pattern[:81].rsplit(" ", 1)[0] + "..."
        out.append(f"        {i['severity']:<8} {i['id']:<4} {loc['file']}:{loc['start_line']}  {pattern}")
        if i["id"] not in seen:          # say the fix once per kind, not once per line
            seen.add(i["id"])
            out.append(f"                 -> {remedy(i['id'])}")
    out.append(f"        advice: {VERDICT_ADVICE[verdict(rep)]}")
    return "\n".join(out)


def report_mode(argv):
    detail = "--detail" in argv
    paths = [a for a in argv if not a.startswith("-")]
    if not paths:
        sys.exit(__doc__)
    reps = []
    for p in paths:
        try:
            reps.append(json.load(open(p)))
        except (OSError, ValueError) as exc:
            print(f"  {p}: unreadable report ({exc.__class__.__name__})", file=sys.stderr)
    if not reps:
        sys.exit(1)
    print(f"  {'skill':28} {'verdict':7} {'score':7}  why")
    for rep in reps:
        print(card(rep) if detail else row(rep))
    seen = [v for v in ("CAUTION", "REVIEW") if any(verdict(r) == v for r in reps)]
    if seen:
        print()
        for v in seen:
            print(f"  {v}: {LEGEND[v]}")


# ---------------------------------------------------------------- updates

def ls_remote(url, timeout=25):
    """HEAD commit of a repo, or None when unreachable."""
    try:
        out = subprocess.run(["git", "ls-remote", url, "HEAD"],
                             capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if out.returncode != 0 or not out.stdout.strip():
        return None
    return out.stdout.split()[0]


def pin(skill_dir, source):
    if not safe_url(source):
        sys.exit(f"refusing {source!r}: only https://, http://, ssh:// or git@ remotes")
    commit = ls_remote(source)
    if not commit:
        sys.exit(f"cannot read {source} (network down or private repo?)")
    with open(os.path.join(skill_dir, PIN), "w") as fh:
        json.dump({"source": source, "commit": commit,
                   "pinned": time.strftime("%Y-%m-%d")}, fh, indent=2)
    print(f"  pinned {os.path.basename(os.path.abspath(skill_dir))} -> {source} @ {commit[:7]}")


def update_status(installed, latest):
    """Pure, so --self-check can pin it."""
    if not latest:
        return "UNREACHABLE"
    return "UPDATE" if installed != latest else "UP TO DATE"


def find_skills(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if not d.startswith(".")]
        if "SKILL.md" in filenames or "skill.md" in filenames:
            yield dirpath
            dirnames[:] = []          # a skill's own subdirs are not separate skills


def updates_mode(root, force=False, max_age=7):
    state = os.path.expanduser("~/.hermes/state/skillgate/last-check")
    if not force and os.path.exists(state):
        age = (time.time() - os.path.getmtime(state)) / 86400
        if age < max_age:
            print(f"  checked {age:.1f} days ago; skipping (--force to run now)")
            return
    rows, pinned = [], 0
    for skill_dir in sorted(find_skills(root)):
        path = os.path.join(skill_dir, PIN)
        if not os.path.exists(path):
            continue
        pinned += 1
        try:
            data = json.load(open(path))
            if not safe_url(data["source"]):
                rows.append((os.path.basename(skill_dir), "BAD PIN", "-", "-"))
                continue
            latest = ls_remote(data["source"])
        except (OSError, ValueError, KeyError):
            rows.append((os.path.basename(skill_dir), "BAD PIN", "-", "-"))
            continue
        rows.append((os.path.basename(skill_dir), update_status(data["commit"], latest),
                     data["commit"][:7], (latest or "-")[:7]))
    if not rows:
        print(f"  no pinned skills under {root}")
        print("  pin one: skillgate.py pin <skill-dir> --source <git-url>")
        return
    print(f"  {'skill':28} {'status':12} {'installed':10} upstream")
    for r in sorted(rows, key=lambda r: r[1] != "UPDATE"):
        print(f"  {r[0][:28]:28} {r[1]:12} {r[2]:10} {r[3]}")
    stale = [r[0] for r in rows if r[1] == "UPDATE"]
    print(f"\n  {pinned} pinned, {len(stale)} with updates" + (": " + ", ".join(stale) if stale else ""))
    os.makedirs(os.path.dirname(state), exist_ok=True)
    with open(state, "w") as fh:
        fh.write(time.strftime("%Y-%m-%dT%H:%M:%S"))


# ---------------------------------------------------------------- self-check

def self_check():
    mk = lambda rec, complete, issues: {
        "risk_assessment": {"recommendation": rec, "score": 50},
        "analysis_completeness": {"is_complete": complete},
        "issues": issues, "skill": {"name": "x"}}
    crit = [{"severity": "CRITICAL", "id": "TT3", "pattern": "p",
             "location": {"file": "a.py", "start_line": 1}}]
    assert verdict(mk("SAFE", True, [])) == "SAFE"
    assert verdict(mk("SAFE", False, [])) == "CAUTION"            # partial coverage can't be SAFE
    assert verdict(mk("DO_NOT_INSTALL", True, crit)) == "REVIEW"  # never auto-refuse
    assert verdict(mk("CAUTION", True, crit)) == "CAUTION"
    assert why(mk("SAFE", True, [])) == "nothing found"
    assert why(mk("SAFE", False, [])) == "couldn't read every file"
    assert why(mk("SAFE", True, crit)) == "1 minor flag"          # safe can still carry flags
    assert why(mk("DO_NOT_INSTALL", True, crit)) == "1 flag, worst critical"
    assert update_status("aaa", "aaa") == "UP TO DATE"
    assert update_status("aaa", "bbb") == "UPDATE"
    assert update_status("aaa", None) == "UNREACHABLE"
    assert safe_url("https://github.com/x/y")
    assert safe_url("git@github.com:x/y.git")
    assert not safe_url("ext::sh -c whoami")          # git transports that run commands
    assert not safe_url("ext::") and not safe_url(None)
    assert "own API" in remedy("TT3")                 # known id gets real advice
    assert remedy("ZZ9").startswith("read that line")  # unknown id still says something
    assert VERDICT_ADVICE["REVIEW"].startswith("read the flagged")
    print("self-check ok")


def main(argv):
    if not argv:
        sys.exit(__doc__)
    if argv[0] == "--self-check":
        return self_check()
    if argv[0] == "pin":
        if len(argv) < 3 or "--source" not in argv:
            sys.exit("usage: skillgate.py pin <skill-dir> --source <git-url>")
        return pin(argv[1], argv[argv.index("--source") + 1])
    if argv[0] == "updates":
        root = argv[1] if len(argv) > 1 and not argv[1].startswith("-") else "~/.hermes/skills"
        age = int(argv[argv.index("--max-age") + 1]) if "--max-age" in argv else 7
        return updates_mode(os.path.expanduser(root), "--force" in argv, age)
    return report_mode(argv)


if __name__ == "__main__":
    main(sys.argv[1:])
