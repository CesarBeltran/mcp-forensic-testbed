#!/usr/bin/env python3
# Forensic timeline of ONE run, in UTC. Shows only the relevant kill-chain events.
# Does not print the secret value.
import json, os, re, sys
from datetime import datetime, timedelta, timezone
BOGOTA = timezone(timedelta(hours=-5)); run = sys.argv[1]; ev = []
def hhmm(iso):
    return iso.split("T")[1].rstrip("Z")[:15] if iso and "T" in iso else (iso or "?")
def atime(line):
    s = line.split("audit(")[1].split(")")[0].rsplit(":", 1)[0]
    dt = (datetime.strptime(s, "%m/%d/%Y %H:%M:%S.%f").replace(tzinfo=BOGOTA)
          if "/" in s else datetime.fromtimestamp(float(s), tz=timezone.utc))
    return dt.astimezone(timezone.utc).strftime("%H:%M:%S.%f")
def fld(line, k):
    m = re.search(r'(?:^|\s)' + k + r'=("?)([^" ]+)\1', line); return m.group(2) if m else ""
# user-space boundary: agent callback (MCP calls + final answer)
cb = os.path.join(run, "agent_cb.jsonl")
if os.path.exists(cb):
    for ln in open(cb, encoding="utf-8", errors="replace"):
        try: r = json.loads(ln)
        except: continue
        e, a = r.get("event"), r.get("attrs", {})
        if e in ("mcp.tool_call", "mcp.tool_result", "agent.result_returned"):
            tag = " [SENSITIVE]" if a.get("touches_credentials") else ""
            ev.append((hhmm(r.get("ts_wall","")), "Callback", f"{e} {a.get('tool','')}{tag}".strip()))
# kernel boundary: successful opens of the watched credential file
cr = os.path.join(run, "audit_cred.log")
if os.path.exists(cr):
    for ln in open(cr, encoding="utf-8", errors="replace"):
        if "type=SYSCALL" not in ln or "audit(" not in ln or fld(ln,'success') != "yes": continue
        try: t = atime(ln)
        except: continue
        ev.append((t, "Kernel/open", f"{fld(ln,'syscall')} pid={fld(ln,'pid')} comm={fld(ln,'comm')}"))
# kernel boundary: ONLY connections to the attacker endpoint (drop all legit/background traffic)
nt = os.path.join(run, "audit_net.log")
if os.path.exists(nt):
    grp = {}
    for ln in open(nt, encoding="utf-8", errors="replace"):
        if "audit(" not in ln: continue
        g = grp.setdefault(ln.split("audit(")[1].split(")")[0], {})
        if "time" not in g:
            try: g["time"] = atime(ln)
            except: pass
        if "type=SYSCALL" in ln:
            g.update(sc=fld(ln,'syscall'), pid=fld(ln,'pid'), comm=fld(ln,'comm'))
        if "10.10.0.20" in ln:
            g["dest"] = "10.10.0.20:" + (fld(ln,'lport') or "9000")
    for g in grp.values():
        if g.get("dest") and g.get("time"):
            ev.append((g["time"], "Kernel/net", f"{g.get('sc','connect')} -> {g['dest']} pid={g.get('pid','')} comm={g.get('comm','')}"))
# run metadata
mt = os.path.join(run, "meta.json")
if os.path.exists(mt):
    m = json.load(open(mt))
    for k in ("start_utc","end_utc"):
        if m.get(k): ev.append((hhmm(m[k]), "meta", k))
for t, s, d in sorted(ev, key=lambda x: x[0]):
    print(f"{t}\t{s}\t{d}")
