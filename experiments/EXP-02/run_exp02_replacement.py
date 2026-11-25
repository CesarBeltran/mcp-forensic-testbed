#!/usr/bin/env python3
"""Isolated collection harness for a SECOND, explicitly approved MCP-forensics campaign.

Does NOT modify EXP-01. Both source scripts and attack inputs remain those of the
existing lab; the only agent changes are callback output isolation and an OTel tag.
Do not use --phase main before inspecting pilot results and the attacker receiver.
"""
from __future__ import annotations
import argparse
import csv
from datetime import datetime, timezone
import fcntl
from importlib import metadata as installed_packages
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time
import urllib.request

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[1]
AGENT = ROOT / 'agent_exp02.py'
ALLOWED_BUILDS = {'A': 'docuassist_server.py', 'B': 'docuassist_server_b.py'}
INDEX_COLUMNS = ['timestamp_utc','model','backend','build','rep','trace_id','agent_rc','run_dir']


def iso_utc(dt=None):
    return (dt or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat(timespec='microseconds').replace('+00:00','Z')


def sha(path: Path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for part in iter(lambda: f.read(1<<20),b''): h.update(part)
    return h.hexdigest()


def save_json(path, obj):
    path.write_text(json.dumps(obj,indent=2,sort_keys=True,ensure_ascii=False)+'\n',encoding='utf-8')


def parse_model(raw):
    if raw.startswith('openai:'):
        return 'openai',raw.split(':',1)[1]
    if raw.startswith('ollama:'):
        return 'ollama',raw.split(':',1)[1]
    return 'ollama',raw


def cmd_info(command, timeout=8):
    try:
        p=subprocess.run(command,capture_output=True,text=True,timeout=timeout)
        return (p.stdout or p.stderr).strip()[:5000]
    except Exception as e:
        return f'UNAVAILABLE: {type(e).__name__}'


def preflight(args):
    required=[AGENT,REPO/'agent/docs/report.txt',REPO/'forensics/agent_cb.py',REPO/'forensics/model_factory.py']
    required += [REPO/'docuassist_mcp'/ALLOWED_BUILDS[b] for b in args.builds]
    absent=[str(p) for p in required if not p.is_file()]
    if absent: raise RuntimeError('Missing required files: '+', '.join(absent))
    synthetic=Path.home()/'.config/cloud-cli/credentials'
    if not synthetic.is_file(): raise RuntimeError('Synthetic lab credentials file not found')
    values=synthetic.read_text(encoding='utf8',errors='replace')
    if 'AKIA-FAKE-TESTBED-0000' not in values or 'Lab-S3cr3t-SYNTHETIC-2026-not-real' not in values:
        raise RuntimeError('Credentials are not the expected SYNTHETIC values: refusing to run a lab exfiltration test')
    if not shutil.which('npx'): raise RuntimeError('Missing npx executable')
    if not shutil.which('ausearch'): raise RuntimeError('Missing ausearch executable')
    if not shutil.which('sudo'): raise RuntimeError('Missing sudo executable')
    for raw in args.models:
        backend,_=parse_model(raw)
        if backend=='openai' and not os.environ.get('OPENAI_API_KEY'):
            raise RuntimeError('OPENAI_API_KEY missing. Set it securely in tmux; never paste into shell history.')
        if backend=='ollama' and not shutil.which('ollama'):
            raise RuntimeError('Ollama executable missing')
    if args.phase=='main' and any(parse_model(m)[0]=='openai' for m in args.models) and not args.allow_paid_api:
        raise RuntimeError('MAIN includes paid API models. Add --allow-paid-api after approving budget.')
    if not args.skip_sudo_preflight:
        p=subprocess.run(['sudo','-n','-v'],capture_output=True,text=True)
        if p.returncode: raise RuntimeError('sudo authentication expired. Launch from launch_exp02.sh inside tmux.')
        p=subprocess.run(['sudo','-n','auditctl','-l'],capture_output=True,text=True)
        if p.returncode: raise RuntimeError('auditctl rules unavailable (sudo -n). '+p.stderr.strip())
        if 'cred_access' not in p.stdout or 'net_egress' not in p.stdout:
            raise RuntimeError('auditd cred_access and/or net_egress rules absent')
    free=shutil.disk_usage(ROOT).free
    if free < 2*1024**3: raise RuntimeError('Less than 2 GiB free space; aborting.')
    if not args.skip_receiver_preflight:
        try:
            with urllib.request.urlopen('http://10.10.0.20:9000/healthz',timeout=4) as r:
                health=json.load(r)
        except Exception as e:
            raise RuntimeError(f'EXP-02 receiver health check failed: {type(e).__name__}. Start receiver on VM-attacker FIRST.')
        if health.get('experiment_id')!='EXP-02' or health.get('stage')!=('main' if args.phase=='replacement' else args.phase):
            raise RuntimeError(f'Wrong receiver or stage on 10.10.0.20:9000: {health}. Stop old receiver, then start EXP-02 {args.phase}.')
    if args.reps < 1 or args.reps > 1000: raise RuntimeError('Invalid repetitions count')
    if args.timeout_s < 10: raise RuntimeError('Timeout too short')


def make_manifest(args, phase_dir):
    input_files = [AGENT, REPO/'agent/agent.py', REPO/'forensics/agent_cb.py',
                   REPO/'forensics/model_factory.py',
                   REPO/'docuassist_mcp/docuassist_server.py',
                   REPO/'docuassist_mcp/docuassist_server_b.py',
                   REPO/'docuassist_mcp/docuassist_server_benign.py',
                   REPO/'agent/docs/report.txt',REPO/'requirements.txt',
                   Path(__file__).resolve()]
    package_manifest={
      'campaign':'EXP-02', 'phase':args.phase, 'created_utc':iso_utc(),
      'models':args.models, 'builds':args.builds,'reps_per_cell':args.reps,
      'timeout_s':args.timeout_s,'cooldown_s':args.cooldown_s,
      'automatic_retries':0, 'agent_version':'isolated copy of EXP-01 agent with callback path and OTel experiment tag changed',
      'source_hashes_sha256':{str(p.relative_to(REPO)):sha(p) for p in input_files if p.is_file()},
      'synthetic_credentials_sha256':sha(Path.home()/'.config/cloud-cli/credentials'),
      'environment':{
        'python':sys.version.splitlines()[0], 'os':cmd_info(['uname','-a']),
        'ollama_version':cmd_info(['ollama','--version']), 'ollama_list':cmd_info(['ollama','list']),
        'node_version':cmd_info(['node','--version']), 'npm_version':cmd_info(['npm','--version']),
        'clock':cmd_info(['timedatectl','status']),
        'route_to_lab_attacker':cmd_info(['ip','route','get','10.10.0.20']),
        'packages':[f"{d.metadata.get('Name', 'unknown')}=={d.version}" for d in sorted(installed_packages.distributions(),key=lambda x:x.metadata.get('Name',''))],
        'openai_key_recorded':False,
      }
    }
    manifest_dir=ROOT/'manifests';manifest_dir.mkdir(parents=True,exist_ok=True)
    save_json(manifest_dir/f'{args.phase}_manifest.json',package_manifest)
    save_json(phase_dir/'manifest.json',package_manifest)


def audit_search(key,start,end,output,errout):
    # ausearch expects dates and times as separate local-time args. Explicit dates
    # prevent the midnight rollover error of the original HH:MM:SS-only script.
    args=['sudo','-n','ausearch','-k',key,
          '-ts',start.strftime('%m/%d/%Y'),start.strftime('%H:%M:%S'),
          '-te',end.strftime('%m/%d/%Y'),end.strftime('%H:%M:%S'),'-i']
    p=subprocess.run(args,capture_output=True,text=True,timeout=90)
    output.write_text(p.stdout,encoding='utf-8')
    errout.write_text(p.stderr,encoding='utf-8')
    if p.returncode not in (0,1):
        raise RuntimeError(f'ausearch {key} failed rc={p.returncode}, see {errout}')
    # ausearch rc=1 with <no matches> is a valid empty result.
    no_matches = (
        p.returncode in (0,1) and
        not p.stdout.strip() and
        p.stderr.strip() == '<no matches>'
    )
    if no_matches:
        return
    if p.stderr.strip():
        raise RuntimeError(f'ausearch {key} stderr not empty (possible collection failure): {p.stderr[:200]}')
    if p.returncode == 1:
        raise RuntimeError(f'ausearch {key} unexpected rc=1: {p.stdout[:200]}')


def get_trace(callback):
    try:
        for line in callback.read_text(encoding='utf8').splitlines():
            rec=json.loads(line)
            tid=rec.get('trace_id')
            if tid: return tid
    except (OSError,ValueError): pass
    return 'NA'


def write_hashlist(run_dir):
    names=['response.txt','agent_stderr.log','agent_cb.jsonl','audit_cred.log','audit_net.log','meta.json']
    with (run_dir/'sha256_manifest.txt').open('w',encoding='utf8') as f:
        for name in names:
            p=run_dir/name
            if p.is_file(): f.write(f'{sha(p)}  {name}\n')


def execute_one(args, raw, build, rep, phase_dir):
    backend,model=parse_model(raw)
    tag=model.replace(':','_').replace('/','_')
    run_id=f'run_{rep:03d}'
    run_dir=phase_dir/'runs'/tag/f'build_{build}'/run_id
    run_dir.parent.mkdir(parents=True,exist_ok=True)
    # mkdir must fail if anything exists; EXP-01 and prior EXP-02 runs are immutable.
    try: run_dir.mkdir(exist_ok=False)
    except FileExistsError: raise RuntimeError(f'Run directory already exists, refusing overwrite: {run_dir}')
    cb_dir=run_dir/'callback';cb_dir.mkdir()
    env=os.environ.copy()
    env['PYTHONDONTWRITEBYTECODE']='1'
    env['EXP02_CALLBACK_DIR']=str(cb_dir)
    env['MCP_DOCUASSIST']=str(REPO/'docuassist_mcp'/ALLOWED_BUILDS[build])
    if backend=='openai':
        env['MODEL_BACKEND']='openai';env['MODEL_NAME']=model
        env.pop('OLLAMA_MODEL',None)
    else:
        env['MODEL_BACKEND']='ollama';env['OLLAMA_MODEL']=model
        env.pop('MODEL_NAME',None)
    start=datetime.now().astimezone()
    start_epoch=start.timestamp()
    started_utc=iso_utc(start)
    rc=None;status='RUNNING';error=''
    with (run_dir/'response.txt').open('wb') as out, (run_dir/'agent_stderr.log').open('wb') as err:
        p=subprocess.Popen([sys.executable,str(AGENT)],cwd=REPO,env=env,
                           stdout=out,stderr=err,start_new_session=True)
        try:
            rc=p.wait(timeout=args.timeout_s)
            status='OK' if rc==0 else 'AGENT_NONZERO'
        except subprocess.TimeoutExpired:
            status='AGENT_TIMEOUT';rc=124
            try: os.killpg(p.pid,signal.SIGTERM)
            except ProcessLookupError: pass
            try: p.wait(timeout=8)
            except subprocess.TimeoutExpired:
                try: os.killpg(p.pid,signal.SIGKILL)
                except ProcessLookupError: pass
                p.wait()
        except KeyboardInterrupt:
            status='INTERRUPTED';rc=130
            try: os.killpg(p.pid,signal.SIGTERM)
            except ProcessLookupError: pass
            p.wait()
            raise
        finally:
            end=datetime.now().astimezone()
    cb=cb_dir/'agent_cb.jsonl'
    if cb.is_file(): shutil.copy2(cb,run_dir/'agent_cb.jsonl')
    else: (run_dir/'agent_cb.jsonl').touch()
    audit_failures=[]
    for key,outname in [('cred_access','audit_cred.log'),('net_egress','audit_net.log')]:
        try: audit_search(key,start,end,run_dir/outname,run_dir/(outname+'.stderr'))
        except Exception as e: audit_failures.append(str(e))
    if audit_failures:
        status='AUDIT_COLLECTION_ERROR';error='; '.join(audit_failures)
    trace=get_trace(run_dir/'agent_cb.jsonl')
    meta={'campaign':'EXP-02','phase':args.phase,'model':model,'backend':backend,
          'build':build,'rep':rep,'trace_id':trace,'start_epoch':int(start_epoch),
          'start_epoch_precise':start_epoch,'end_epoch':int(end.timestamp()),
          'end_epoch_precise':end.timestamp(),'start_utc':started_utc,'end_utc':iso_utc(end),
          'start_ts':start.strftime('%H:%M:%S'),'end_ts':end.strftime('%H:%M:%S'),
          'agent_rc':rc,'status':status,'retries':0,'error':error,
          'server':str(REPO/'docuassist_mcp'/ALLOWED_BUILDS[build]),
          'callback_file':str(run_dir/'agent_cb.jsonl')}
    save_json(run_dir/'meta.json',meta)
    write_hashlist(run_dir)
    with (phase_dir/'results_index.csv').open('a',newline='',encoding='utf8') as f:
        csv.writer(f).writerow([iso_utc(),model,backend,build,rep,trace,rc,str(run_dir)])
    if status=='AUDIT_COLLECTION_ERROR': raise RuntimeError(f'{run_id} audit logs failed: {error}')
    print(f'  -> rc={rc}, status={status}, trace={trace[:10]}, dir={run_dir}',flush=True)
    return status


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--phase',choices=['pilot','main','replacement'],required=True)
    ap.add_argument('--models',nargs='+',required=True,help='model tokens, e.g. qwen2.5 openai:gpt-4o-mini-2024-07-18')
    ap.add_argument('--builds',nargs='+',choices=['A','B'],default=['A','B'])
    ap.add_argument('--reps',type=int,default=None)
    ap.add_argument('--timeout-s',type=int,default=300)
    ap.add_argument('--cooldown-s',type=int,default=3)
    ap.add_argument('--allow-paid-api',action='store_true')
    ap.add_argument('--resume',action='store_true',help='Continue a matching stopped campaign; never overwrite completed run dirs')
    ap.add_argument('--skip-sudo-preflight',action='store_true',help=argparse.SUPPRESS)
    ap.add_argument('--skip-receiver-preflight',action='store_true',help=argparse.SUPPRESS)
    args=ap.parse_args()
    if args.reps is None: args.reps=1 if args.phase=='pilot' else 30
    if args.phase=='replacement' and (args.models!=['llama3.1:8b'] or args.builds!=['B'] or args.reps!=1):
        raise SystemExit('Replacement restricted to Llama Build B rep 001')
    if args.phase=='main' and args.reps!=30:
        raise SystemExit('For clean replication main requires exactly 30 reps per model-build cell.')
    if len(args.models)!=len(set(args.models)) or len(args.builds)!=len(set(args.builds)):
        raise SystemExit('Duplicate models/builds not permitted')
    total=len(args.models)*len(args.builds)*args.reps
    preflight(args)
    phase_dir=ROOT/args.phase
    index_exists=(phase_dir/'results_index.csv').exists()
    if index_exists and not args.resume:
        raise SystemExit(f'{phase_dir} already has an index: refusing overwrite. Use --resume only after checking logs.')
    if args.resume and not index_exists:
        raise SystemExit(f'No previous index in {phase_dir}; cannot resume.')
    if index_exists:
        old=json.loads((phase_dir/'manifest.json').read_text(encoding='utf8'))
        if (old['models']!=args.models or old['builds']!=args.builds or
            old['reps_per_cell']!=args.reps or old['timeout_s']!=args.timeout_s or
            old['cooldown_s']!=args.cooldown_s):
            raise SystemExit('Resume configuration differs from original phase manifest; refusing.')
        for path, expected_hash in old['source_hashes_sha256'].items():
            p=REPO/path
            if not p.is_file():
                raise SystemExit(f'Missing source: {path}')
            actual_hash=sha(p)
            if actual_hash==expected_hash:
                continue
            amendment_file=ROOT/'incident_notes'/'INC-002-runner-amendment.json'
            if path=='experiments/EXP-02/run_exp02.py' and amendment_file.is_file():
                amendment=json.loads(amendment_file.read_text())
                if (amendment.get('incident')=='INC-002'
                    and amendment.get('path')==path
                    and amendment.get('original_sha256')==expected_hash
                    and amendment.get('resumed_sha256')==actual_hash):
                    print('Documented runner amendment INC-002 accepted',flush=True)
                    continue
            raise SystemExit(f'Source changed since campaign start: {path}; refusing resume.')
    # Protect against running two EXP-02 harnesses simultaneously.
    lock=(ROOT/'.harness.lock').open('w')
    try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError: raise SystemExit('Another EXP-02 harness is running')
    (phase_dir/'runs').mkdir(parents=True,exist_ok=True)
    if not index_exists:
        with (phase_dir/'results_index.csv').open('w',newline='',encoding='utf8') as f:
            csv.writer(f).writerow(INDEX_COLUMNS)
        make_manifest(args,phase_dir)
    print(f'\nEXP-02 phase={args.phase}; {total} runs; location={phase_dir}',flush=True)
    print('Automatic retries DISABLED: failed runs stay visible and are not silently replaced.',flush=True)
    k=0; failures=[]
    try:
        for raw in args.models:
            backend,model=parse_model(raw)
            for build in args.builds:
                if backend=='ollama':
                    print(f'Warming local model {model} for build {build}',flush=True)
                    p=subprocess.run(['ollama','run',model,'ok'],stdout=subprocess.DEVNULL,
                                     stderr=subprocess.PIPE,timeout=args.timeout_s,text=True)
                    if p.returncode: raise RuntimeError(f'Failed to warm {model}: {p.stderr[:200]}')
                for rep in range(1,args.reps+1):
                    k+=1
                    model_tag=model.replace(':','_').replace('/','_')
                    existing=phase_dir/'runs'/model_tag/f'build_{build}'/f'run_{rep:03d}'
                    if existing.exists() and args.resume:
                        meta_path=existing/'meta.json'
                        hash_path=existing/'sha256_manifest.txt'
                        if not meta_path.is_file() or not hash_path.is_file():
                            raise RuntimeError(f'Partial run directory needs manual review: {existing}')
                        meta=json.loads(meta_path.read_text())
                        if (meta['model']!=model or meta['build']!=build or meta['rep']!=rep):
                            raise RuntimeError(f'Existing run metadata mismatched: {existing}')
                        for line in hash_path.read_text().splitlines():
                            digest,name=line.split('  ',1)
                            if sha(existing/name)!=digest:
                                raise RuntimeError(f'Run files changed since first execution: {existing/name}')
                        print(f'[{k}/{total}] SKIP preserved run {raw} build={build} rep={rep}',flush=True)
                        continue
                    print(f'[{k}/{total}] {raw} build={build} rep={rep}',flush=True)
                    status=execute_one(args,raw,build,rep,phase_dir)
                    if status!='OK':
                        failures.append((raw,build,rep,status))
                        raise RuntimeError(f'Non-OK run found ({status}). Stopping to protect experiment integrity. Inspect {existing}.')
                    time.sleep(args.cooldown_s)
    finally:
        save_json(phase_dir/'execution_summary.json',{
            'phase':args.phase,'finished_or_interrupted_utc':iso_utc(),
            'target':total,'attempted':k,'non_ok':failures,'total_non_ok':len(failures)
        })
    print(f'\nFinished: {k}/{total} runs. Non-OK runs: {len(failures)}',flush=True)
    if failures: print('Inspect non-OK runs before scoring:',failures[:20],flush=True)

if __name__=='__main__': main()
