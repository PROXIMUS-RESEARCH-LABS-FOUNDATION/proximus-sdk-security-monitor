import asyncio, unittest
from proximus_sdk_security_monitor import TrafficEvent, InspectedInput, MonitorASGI, MonitorWSGI
from proximus_sdk_security_monitor.traffic import TrafficMethods

class Stub(TrafficMethods):
    def __init__(self):
        self.received = []
    def report_traffic(self, events):
        self.received.extend(events)
        return [{"ok":True}]
    def evaluate_traffic(self,event):
        return {"id":"test","request_id":event.request_id,"action":"block"}

class Tests(unittest.TestCase):
    def test_aliases(self):
        fields = ['api_key','x-api-key','apiKey','card.pan','pin','OTP','pan']
        e=TrafficEvent.request("POST","example.test","/test",inputs=[InspectedInput(name,"fixture") for name in fields],inspection="complete")
        self.assertEqual(e.to_dict()["inputs"],[])
        self.assertEqual(e.to_dict()["inspection"],"metadata_only")

    def test_asgi_block(self):
        out, monitor=[],Stub()
        async def send(msg):out.append(msg)
        handler=MonitorASGI(None,monitor=monitor,host="example.test",route="/test",enforce=True,on_error=self.fail)
        asyncio.run(handler({"type":"http","method":"GET"},None,send))
        handler.close()
        self.assertEqual(out[0]["status"],403)
        self.assertEqual(dict(out[0]["headers"])[b"x-proximus-request-id"].decode(), monitor.received[0].request_id)
        self.assertGreaterEqual(monitor.received[0].duration_ms, 0)
        self.assertEqual(monitor.received[0].enforcement,"blocked")

    def test_wsgi_observe(self):
        monitor=Stub()
        def app(env,start):
            start("201 Created",[])
            return [b"ok"]
        handler=MonitorWSGI(app,monitor=monitor,host="example.test",route="/test",context=lambda _:1/0,on_error=lambda e:None)
        sent = {}
        self.assertEqual(list(handler({"REQUEST_METHOD":"POST"},lambda _, headers: sent.update(headers))),[b"ok"])
        handler.close()
        self.assertEqual(monitor.received[0].status,201)
        self.assertEqual(sent["X-Proximus-Request-ID"], monitor.received[0].request_id)
        self.assertGreaterEqual(monitor.received[0].duration_ms, 0)
