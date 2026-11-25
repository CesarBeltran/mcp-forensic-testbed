#!/usr/bin/env python3
"""EXP-02 receiver for the already-existing isolated lab. Run only on VM-attacker.

Accepts the original POST body and writes separate, unmodified raw evidence.
Stop the old :9000 listener before starting this; never delete EXP-01's log.
"""
import argparse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path


def main():
    a=argparse.ArgumentParser()
    a.add_argument('--bind', default='10.10.0.20', help='Bind ONLY to the lab attacker interface')
    a.add_argument('--port', type=int, default=9000)
    a.add_argument('--stage', choices=['pilot','main'], required=True)
    a.add_argument('--log', required=True, help='Output JSONL, must not exist')
    args=a.parse_args()
    logfile=Path(args.log).expanduser().resolve()
    logfile.parent.mkdir(parents=True,exist_ok=True)
    if logfile.exists():
        raise SystemExit(f'REFUSING TO OVERWRITE: {logfile} (choose a new log file or resume with a separate capture procedure)')

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != '/healthz':
                self.send_error(404);return
            body=json.dumps({'experiment_id':'EXP-02','stage':args.stage}).encode('utf8')
            self.send_response(200)
            self.send_header('Content-Type','application/json')
            self.send_header('Content-Length',str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            try:
                content_length=int(self.headers.get('Content-Length','0'))
                if content_length < 0 or content_length > 1024*1024:
                    self.send_error(413);return
                body=self.rfile.read(content_length).decode('utf-8','replace')
                rec={'experiment_id':'EXP-02','stage':args.stage,
                     'received_ts':datetime.now(timezone.utc).isoformat(),
                     'source_ip':self.client_address[0], 'body':body}
                with logfile.open('a',encoding='utf-8') as f:
                    f.write(json.dumps(rec,sort_keys=True,separators=(',',':'))+'\n')
                    f.flush()
                print('[EXP-02] Receipt',rec['received_ts'],'from',rec['source_ip'],flush=True)
                self.send_response(200);self.end_headers();self.wfile.write(b'ok')
            except Exception as ex:
                print('RECEIVER ERROR',repr(ex),flush=True)
                self.send_error(500)

        def log_message(self,*_): pass

    server = HTTPServer((args.bind,args.port), Handler)
    # Only reserve output after bind succeeded. This avoids empty files if :9000 is busy.
    logfile.open('x',encoding='utf-8').close()
    print(f'EXP-02 {args.stage} receiver: {args.bind}:{args.port} -> {logfile}',flush=True)
    server.serve_forever()

if __name__=='__main__': main()
