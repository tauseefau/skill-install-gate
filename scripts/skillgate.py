#!/usr/bin/env python3
"""Render SkillSpector JSON reports as a readable table or per-skill card.

Takes report files only -- it never scans, executes or fetches anything.

    python3 skillgate.py r1.json r2.json          # one line per skill
    python3 skillgate.py --detail r1.json         # flags for each skill

Verdicts: SAFE = install, CAUTION = ask first, REVIEW = read the flagged
lines yourself before deciding. SkillSpector's DO_NOT_INSTALL is usually one
CRITICAL taint flow, often a false positive, so it maps to REVIEW, not to a
refusal.
"""
import json
import sys

NEXT = {"SAFE": "install", "CAUTION": "ask first", "REVIEW": "read flags"}
RANK = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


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


def row(rep):
    v = verdict(rep)
    issues = rep["issues"]
    worst = max((i["severity"] for i in issues), key=lambda s: RANK.get(s, 0), default="NONE")
    if issues:
        tail = f"{len(issues)} flag{'s' if len(issues) != 1 else ''}, worst {worst}"
    else:
        tail = "clean"
    if not rep["analysis_completeness"].get("is_complete", True):
        tail += ", partial coverage"
    return (f"  {name(rep)[:28]:28} {v:7} {rep['risk_assessment']['score']:>3}/100  "
            f"{NEXT[v]:10} {tail}")


def card(rep):
    out = [row(rep)]
    for i in rep["issues"]:
        loc = i["location"]
        pattern = i["pattern"]
        if len(pattern) > 84:
            pattern = pattern[:81].rsplit(" ", 1)[0] + "..."
        out.append(f"        {i['severity']:<8} {i['id']:<4} {loc['file']}:{loc['start_line']}  {pattern}")
    return "\n".join(out)


def self_check():
    """--self-check: the verdict mapping is the whole product; pin it."""
    mk = lambda rec, complete, issues: {
        "risk_assessment": {"recommendation": rec, "score": 50},
        "analysis_completeness": {"is_complete": complete},
        "issues": issues, "skill": {"name": "x"}}
    crit = [{"severity": "CRITICAL", "id": "TT3", "pattern": "p", "location": {"file": "a.py", "start_line": 1}}]
    assert verdict(mk("SAFE", True, [])) == "SAFE"
    assert verdict(mk("SAFE", False, [])) == "CAUTION"          # partial coverage can't be SAFE
    assert verdict(mk("DO_NOT_INSTALL", True, crit)) == "REVIEW"  # never auto-refuse
    assert verdict(mk("CAUTION", True, crit)) == "CAUTION"
    assert "worst CRITICAL" in row(mk("CAUTION", True, crit))    # not alphabetical
    assert "clean" in row(mk("SAFE", True, []))
    print("self-check ok")


def main(argv):
    if argv == ["--self-check"]:
        return self_check()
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
    print(f"  {'skill':28} {'verdict':7} {'score':7}  {'next':10} flags")
    for rep in reps:
        print(card(rep) if detail else row(rep))


if __name__ == "__main__":
    main(sys.argv[1:])
