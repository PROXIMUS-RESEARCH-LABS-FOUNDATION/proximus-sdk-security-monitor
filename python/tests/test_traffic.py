import sys, unittest, json, threading
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0,str(Path(__file__).parents[1]/'src'))
from proximus_sdk_security_monitor import SecurityMonitor, TrafficEvent, InspectedInput, ProximusError
ID='10000000-0000-4000-8000-000000000001'
class TrafficTests(unittest.TestCase):
 def test_redaction_and_limits(self):
  e=TrafficEvent.request('POST','example.test','/login',inputs=[InspectedInput('password','secret'),InspectedInput('q','hello')])
  self.assertEqual(e.to_dict()['inputs'],[{'field':'q','value':'hello','kind':'text'}])
  e.route='/login?password=secret'
  with self.assertRaises(ProximusError): e.to_dict()
 def test_guard_binding_and_partial_receipts(self):
  owner=self; mode={'action':'observe','environment':'sandbox'}; bodies=[]
  class Handler(BaseHTTPRequestHandler):
   def log_message(self,*_): pass
   def do_POST(self):
    body=json.loads(self.rfile.read(int(self.headers['content-length']))); bodies.append(body)
    if self.path.endswith('/evaluate'):
     response={'ok':True,'id':ID,'event_id':body['event_id'],'request_id':body['request_id'],'mode':'enforce','detections':[],**mode}
    else: response={'receipts':[{'ok':False,'event_id':body['events'][0]['event_id'],'status':503,'error':'unavailable'}]}
    raw=json.dumps(response).encode();self.send_response(200);self.send_header('content-length',str(len(raw)));self.end_headers();self.wfile.write(raw)
  server=ThreadingHTTPServer(('127.0.0.1',0),Handler);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
  try:
   m=SecurityMonitor('prox_test_fixture',ID,base_url=f'http://127.0.0.1:{server.server_port}',timeout=1)
   event=TrafficEvent.request('POST','example.test','/login');calls=[]
   for action in ['observe','block','challenge']:
    mode['action']=action
    if action=='observe':self.assertEqual(m.guard(event,lambda:calls.append('once') or 'ok')[1],'ok')
    else:
     with self.assertRaises(ProximusError):m.guard(event,lambda:calls.append('bad'))
   self.assertEqual(calls,['once']);mode['action']='observe';mode['environment']='production'
   with self.assertRaises(ProximusError):m.guard(event,lambda:calls.append('bad'))
   receipts=m.report_traffic([event]);self.assertEqual(receipts[0]['status'],503)
   self.assertEqual(bodies[-1]['events'][0]['event_id'],event.event_id)
  finally:server.shutdown();server.server_close();thread.join()
