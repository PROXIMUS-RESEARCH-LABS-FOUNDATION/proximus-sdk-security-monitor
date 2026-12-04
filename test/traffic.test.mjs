import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createHmac} from 'node:crypto';
import {createTrafficMonitor,createTrafficQueue,withRequestMonitoring,inspectInputs,createLogReceiver,cloudflareEvent,vercelEvent,ProximusError} from '../dist/esm/index.js';
const options={apiKey:'prox_test_local_secret',baseUrl:'http://127.0.0.1:3000',integrationId:'11111111-1111-4111-8111-111111111111'};
const event=()=>({event_id:crypto.randomUUID(),request_id:crypto.randomUUID(),occurred_at:new Date().toISOString(),method:'POST',host:'example.test',route:'/search'});
const decision=(e,action='observe')=>({ok:true,status:200,id:crypto.randomUUID(),event_id:e.event_id,request_id:e.request_id,environment:'sandbox',action,mode:'enforce',detections:[],catalog_version:'2026-12-04.1',detector_version:'2026-12-04.1',policy_revision:1,coverage:{inspection:'metadata_only',window_complete:true,behavior_models:'not_evaluated'},received_at:new Date().toISOString(),replayed:false});
function transport(action='observe',onSend=()=>{}){return async(url,init)=>{const body=JSON.parse(init.body);onSend(body,url);return Response.json(body.events?{receipts:body.events.map(e=>decision(e))}:decision(body,action));};}
test('new monitor APIs bind decisions and exclude sensitive fields',async()=>{
 let captured;const monitor=createTrafficMonitor({...options,fetch:transport('observe',b=>captured=b)});const e=event();e.inputs=[{field:'q',value:"' OR 1=1 --"},{field:'password',value:'secret'},{field:'snippet',value:'code',kind:'code'}];await monitor.evaluate(e);assert.equal(captured.inputs.length,1);assert.equal(captured.phase,'request');assert.equal(captured.enforcement,'none');
 const bad=createTrafficMonitor({...options,fetch:async()=>Response.json({...decision(e),request_id:'different'})});await assert.rejects(bad.evaluate(e),{code:'INVALID_RESPONSE'});
});
test('blocked and challenged requests never execute the protected handler',async()=>{
 for(const action of ['block','challenge']){let executed=0;const sent=[];const monitor=createTrafficMonitor({...options,fetch:transport(action,b=>sent.push(b))});const wrapped=withRequestMonitoring(monitor,()=>{executed++;return new Response('ok');},{route:'/search',enforce:true,onError:assert.fail});const response=await wrapped(new Request('https://example.test/search'));assert.equal(response.status,403);assert.equal(executed,0);assert.equal(sent[1].events[0].enforcement,'blocked');assert.ok(sent[1].events[0].decision_id);}
});
test('a timeout fails closed and records a failed outcome',async()=>{
 let executed=0,errors=0;const monitor=createTrafficMonitor({...options,fetch:async(url,init)=>String(url).endsWith('/evaluate')?new Promise(()=>{}):Response.json({receipts:JSON.parse(init.body).events.map(e=>decision(e))})});
 const response=await withRequestMonitoring(monitor,()=>{executed++;return new Response('ok');},{route:'/search',enforce:true,deadlineMs:5,onError:()=>errors++})(new Request('https://example.test/search'));
 assert.equal(response.status,503);assert.equal(executed,0);assert.equal(errors,1);
});
test('application exceptions cannot cause repeated execution in open mode',async()=>{
 let executed=0;const monitor=createTrafficMonitor({...options,fetch:transport()});const response=await withRequestMonitoring(monitor,()=>{executed++;throw Error('application failure');},{route:'/search',enforce:true,failureMode:'open',onError:()=>{}})(new Request('https://example.test/search'));assert.equal(executed,1);assert.equal(response.status,503);
});
test('redirect responses retain immutable source headers without throwing',async()=>{
 const monitor=createTrafficMonitor({...options,fetch:transport()});const response=await withRequestMonitoring(monitor,()=>Response.redirect('https://example.test/done'),{route:'/search',onError:assert.fail})(new Request('https://example.test/search'));assert.equal(response.status,302);assert.equal(response.headers.get('location'),'https://example.test/done');
});
test('queue enforces capacity, duplicate IDs and bounded shutdown on outages',async()=>{
 const dropped=[],errors=[];let calls=0;const monitor={report:async()=>{calls++;throw new ProximusError('outage','NETWORK_ERROR');}};
 const queue=createTrafficQueue(monitor,{maxEvents:1,onError:e=>errors.push(e),onDrop:(e,reason)=>dropped.push([e.event_id,reason])});const a=event();assert.equal(queue.enqueue(a),true);assert.equal(queue.enqueue(a),false);assert.equal(queue.enqueue(event()),false);await queue.close(30);assert.equal(calls,1);assert.equal(queue.pending,0);assert.ok(dropped.some(([,r])=>r==='SHUTDOWN'));assert.equal(errors.length,1);
});
test('queue retries the same immutable event after backoff',async()=>{
 let calls=0;const ids=[];const queue=createTrafficQueue({report:async events=>{calls++;ids.push(events[0].event_id);return events.map(e=>calls===1?{ok:false,event_id:e.event_id,status:503,error:'outage'}:decision(e));}},{intervalMs:60000,onError:assert.fail,onDrop:assert.fail});const a=event();queue.enqueue(a);a.event_id='changed';await queue.flush();assert.equal(queue.pending,1);await new Promise(r=>setTimeout(r,1150));await queue.flush();assert.equal(queue.pending,0);assert.equal(ids[0],ids[1]);await queue.close();
});
test('Cloudflare normalization strips queries and maps only configured rules',()=>{
 const e=cloudflareEvent({RayID:'abc123',ClientRequestHost:'example.test',ClientRequestMethod:'POST',ClientRequestURI:'/search?password=secret',EdgeStartTimestamp:new Date().toISOString(),ClientIP:'192.0.2.1',SecurityAction:'block',SecurityRuleIDs:['sql-rule'],EdgeResponseStatus:403},{host:'example.test',routeTemplate:()=>'/search',ruleModels:{'sql-rule':{model_id:'tm-application-api-sql-injection',severity:'high'}}});assert.equal(e.enforcement,'blocked');assert.equal(e.provider_detections.length,1);assert.doesNotMatch(JSON.stringify(e),/password|secret/);
 assert.equal(vercelEvent({source:'build',projectId:'prj_1'},{host:'example.test',projectId:'prj_1',routeTemplate:()=>'/'}),null);
});
test('Vercel receiver authenticates the exact raw payload before submitting it',async()=>{
 const secret='x'.repeat(32);let count=0;const monitor={report:async events=>{count+=events.length;return events.map(e=>decision(e));}};
 const receive=createLogReceiver(monitor,{provider:'vercel',secret,host:'example.test',projectId:'prj_1',routeTemplate:()=>'/api/users',onError:assert.fail});
 const body=JSON.stringify([{id:'log1',requestId:'req1',projectId:'prj_1',timestamp:Date.now(),source:'lambda',proxy:{host:'example.test',path:'/api/users?token=secret',method:'GET',statusCode:200,clientIp:'192.0.2.1'}}]);
 assert.equal((await receive(new Request('https://example.test/logs',{method:'POST',body}))).status,401);assert.equal(count,0);
 const response=await receive(new Request('https://example.test/logs',{method:'POST',body,headers:{'x-vercel-signature':createHmac('sha1',secret).update(body).digest('hex')}}));assert.equal(response.status,200);assert.equal(count,1);
});

test('hosted traffic uses the dedicated endpoint and custom endpoints remain explicit',async()=>{
 let url;const monitor=createTrafficMonitor({...options,baseUrl:undefined,fetch:transport('observe',(_body,u)=>url=u)});await monitor.evaluate(event());assert.ok(String(url).startsWith('https://api.v1.proximus.sh/monitor/v1/integrations/'));
});
test('queued response delivery does not wait for a remote report',async()=>{
 let queued;const monitor={report:()=>{throw Error('direct delivery must not run');}};
 const response=await withRequestMonitoring(monitor,()=>new Response('ok'),{route:'/search',queue:{enqueue:e=>{queued=e;return true;}},onError:assert.fail})(new Request('https://example.test/search'));
 assert.equal(response.status,200);assert.equal(queued.phase,'response');assert.equal(queued.request_id,response.headers.get('x-proximus-request-id'));
});
