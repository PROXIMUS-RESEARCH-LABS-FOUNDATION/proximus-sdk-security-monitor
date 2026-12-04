// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PROXIMUS Research Labs Foundation
import { createClient, ProximusError, requestId, type ClientOptions, type RequestOptions } from './core.js';
export const MONITOR_VERSION = '0.3.0-alpha.3';
export type SecuritySignal = 'object_access_denied'|'function_access_denied'|'protected_field_rejected'|'authentication_failed'|'authentication_succeeded'|'session_rejected'|'outbound_destination_blocked'|'upload_quarantined'|'export_limit_exceeded'|'webhook_signature_rejected'|'webhook_replayed'|'cors_rejected'|'csrf_rejected'|'workflow_rejected'|'duplicate_execution_rejected'|'jwt_rejected'|'resource_limit_exceeded';
export interface InspectedInput { field: string; value: string; kind?: 'text'|'code'|'path'|'url' }
export interface EdgeContext {country?:string;asn?:number;tls_version?:'TLSv1'|'TLSv1.1'|'TLSv1.2'|'TLSv1.3'|'unknown';rule_ids?:string[];action?:'allow'|'block'|'challenge'|'log'|'unknown';bot_score?:number;waf_score?:number}
export interface TrafficEvent {
 event_id: string; request_id: string; occurred_at: string; phase?: 'request'|'response';
 source?: 'sdk'|'cloudflare'|'vercel'|'collector'; method: 'GET'|'HEAD'|'POST'|'PUT'|'PATCH'|'DELETE'|'OPTIONS'|'CONNECT'|'OTHER';
 scheme?: 'http'|'https'; host: string; route: string; client_ip?: string; ip_source?: 'trusted_proxy'|'socket'|'unverified'|'unavailable';
 actor_ref?: string; session_ref?: string; key_ref?: string; edge_request_id?: string; trace_id?: string; deployment?: string;
 status?: number; duration_ms?: number; request_bytes?: number; response_bytes?: number; inputs?: InspectedInput[]; signals?: SecuritySignal[];
 edge?:EdgeContext; provider_detections?:{model_id:string;rule_id:string;severity:'medium'|'high'|'critical'}[];
 authentication_subject?: string; enforcement?: 'none'|'observed'|'blocked'|'challenged'|'rate_limited'|'failed'; decision_id?: string;
 inspection?: 'complete'|'metadata_only'|'truncated'|'unsupported'; authorized_test?: boolean;
}
export interface FindingExplanation { title:string; summary:string; evidence:string; impact:string; severity_reason:string; remediation:string[]; verification:string[]; limitation:string }
export interface TrafficDetection { explanation?:FindingExplanation; model_id: string; detector_id: string; detector_version: number; severity: 'medium'|'high'|'critical'; confidence:'medium'|'high'; stage:'attempt'|'reported_control'|'pattern'; evidence: {field?:string;signal?:string;count?:number} }
export interface TrafficDecision {
 ok: true; status: number; id: string; event_id: string; request_id: string; environment: 'sandbox'|'production';
 action: 'observe'|'challenge'|'block'; mode: 'observe'|'enforce'; detections: TrafficDetection[];
 catalog_version: string; detector_version: string; policy_revision: number;
 coverage: {inspection:string;window_complete:boolean;behavior_models:string}; received_at:string; replayed:boolean;
}
export interface TrafficFailure {ok:false;event_id:string;status:number;error:string}
export type TrafficReceipt=TrafficDecision|TrafficFailure;
const identifier=/^[A-Za-z0-9_.:-]{1,128}$/;
const uuid=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
const secret=/password|passwd|secret|token|cookie|authorization|private.?key|seed|mnemonic|card.?number|cvv/i;
const invalid=(message:string):never=>{throw new ProximusError(message,'VALIDATION');};
/** Pass selected public fields only. Credentials and code fields are excluded. */
export function inspectInputs(inputs: readonly InspectedInput[]): InspectedInput[] {
 if(inputs.length>24)invalid('Inspect at most 24 selected fields.');
 return inputs.filter(input=>!secret.test(input.field)&&input.kind!=='code').map(input=>{
  if(!/^[A-Za-z0-9_.\[\]-]{1,100}$/.test(input.field)||typeof input.value!=='string'||input.value.length>4096)invalid('Each inspected value must be a named string of at most 4096 characters.');
  return {field:input.field,value:input.value,kind:input.kind??'text'};
 });
}
function snapshot(event:TrafficEvent):TrafficEvent {
 if(!identifier.test(event.event_id)||!identifier.test(event.request_id)||!Number.isFinite(Date.parse(event.occurred_at))||!/^\/[^?#\r\n]*$/.test(event.route)||event.route.length>512)invalid('Use stable event/request IDs, an ISO timestamp and a route template without query parameters.');
 const value=JSON.parse(JSON.stringify({...event,inputs:inspectInputs(event.inputs??[])})) as TrafficEvent;
 if(new TextEncoder().encode(JSON.stringify(value)).length>60000)invalid('Traffic event exceeds 60,000 bytes.');
 return value;
}
function validateDecision(value:unknown,event:TrafficEvent,environment:string):TrafficDecision {
 const d=value as TrafficDecision;
 if(!d||d.ok!==true||d.event_id!==event.event_id||d.request_id!==event.request_id||!uuid.test(d.id)||d.environment!==environment||!['observe','challenge','block'].includes(d.action)||!['observe','enforce'].includes(d.mode)||!Array.isArray(d.detections)||!d.coverage||typeof d.policy_revision!=='number')throw new ProximusError('Invalid monitoring decision.','INVALID_RESPONSE');
 return d;
}
export function createTrafficMonitor(options:ClientOptions&{integrationId:string}) {
 if(!uuid.test(options.integrationId))invalid('Invalid integration UUID.');
 const client=createClient({...options,baseUrl:options.baseUrl??'https://api.v1.proximus.sh/monitor'});const base=`/v1/integrations/${options.integrationId}`;
 const environment=options.apiKey.startsWith('prox_test_')?'sandbox':'production';
 async function evaluate(event:TrafficEvent,opts?:RequestOptions):Promise<TrafficDecision>{
  const stable=snapshot({...event,phase:'request',enforcement:'none'});
  if(stable.decision_id)invalid('A new evaluation cannot reference a previous decision.');
  return validateDecision(await client.request(`${base}/traffic/evaluate`,'POST',stable,undefined,opts),stable,environment);
 }
 async function report(events:readonly TrafficEvent[],opts?:RequestOptions):Promise<TrafficReceipt[]>{
  if(!events.length||events.length>25||new Set(events.map(e=>e.event_id)).size!==events.length)invalid('Send 1-25 events with unique event IDs.');
  const stable=events.map(snapshot);
  const result=await client.request(`${base}/traffic`,'POST',{events:stable},undefined,opts) as {receipts:TrafficReceipt[]};
  if(!Array.isArray(result?.receipts)||result.receipts.length!==stable.length)throw new ProximusError('Invalid monitoring receipts.','INVALID_RESPONSE');
  return result.receipts.map((r,i)=>{
   const event=stable[i]!;
   if(r.ok)return validateDecision(r,event,environment);
   if(r.ok!==false||r.event_id!==event.event_id||!Number.isInteger(r.status)||r.status<400||r.status>599)throw new ProximusError('Invalid monitoring failure receipt.','INVALID_RESPONSE');
   return r;
  });
 }
 return Object.freeze({evaluate,report,configuration:(opts?:RequestOptions)=>client.request(`${base}/monitoring`,'GET',undefined,undefined,opts)});
}
export type TrafficMonitor=ReturnType<typeof createTrafficMonitor>;

/** Bounded in-memory transport. Use a durable application queue when delivery must survive a process restart. */
export function createTrafficQueue(monitor:TrafficMonitor,options:{maxEvents?:number;intervalMs?:number;maxAttempts?:number;onError:(error:unknown)=>void;onDrop:(event:TrafficEvent,reason:string)=>void}) {
 const capacity=options.maxEvents??500,interval=options.intervalMs??1500,maxAttempts=options.maxAttempts??5;
 if(!Number.isInteger(capacity)||capacity<1||capacity>10000||!Number.isFinite(interval)||interval<100||interval>60000||!Number.isInteger(maxAttempts)||maxAttempts<1||maxAttempts>10||typeof options.onError!=='function'||typeof options.onDrop!=='function')invalid('Provide queue bounds, onError and onDrop callbacks.');
 type Entry={event:TrafficEvent;attempts:number;due:number};let entries:Entry[]=[],active:Promise<void>|undefined,timer:ReturnType<typeof setTimeout>|undefined,closed=false;
 const pendingIds=new Set<string>(),controller=new AbortController();
 const notify=(error:unknown)=>{try{options.onError(error);}catch{/* Observers cannot corrupt the delivery queue. */}};
 const drop=(entry:Entry,reason:string)=>{pendingIds.delete(entry.event.event_id);try{options.onDrop(entry.event,reason);}catch(error){notify(error);}};
 function schedule(){if(!closed&&!timer&&entries.length){const due=Math.min(...entries.map(e=>e.due));timer=setTimeout(()=>{timer=undefined;void flush();},Math.max(interval,due-Date.now()));}}
 async function deliver(){
  const batch:Entry[]=[];let bytes=16;const now=Date.now();
  for(let i=0;i<entries.length&&batch.length<25;){const next=entries[i]!;const size=new TextEncoder().encode(JSON.stringify(next.event)).length+1;if(next.due>now||bytes+size>64000&&batch.length){i++;continue;}bytes+=size;batch.push(entries.splice(i,1)[0]!);}
  if(!batch.length)return;
  const retry=(entry:Entry,reason:string,retryAfter=0)=>{entry.attempts++;if(entry.attempts>=maxAttempts||controller.signal.aborted)drop(entry,reason);else{entry.due=Date.now()+Math.max(retryAfter,Math.min(30000,1000*2**(entry.attempts-1)))*(0.9+Math.random()*0.2);entries.push(entry);}};
  try {
   const receipts=await monitor.report(batch.map(e=>e.event),{signal:controller.signal});
   receipts.forEach((r,i)=>{const entry=batch[i]!;if(r.ok)pendingIds.delete(entry.event.event_id);else if(r.status===429||r.status>=500)retry(entry,`HTTP_${r.status}`);else drop(entry,`HTTP_${r.status}`);});
  }catch(error){notify(error);const transient=error instanceof ProximusError&&(error.status===429||(error.status??0)>=500||['TIMEOUT','ABORTED','NETWORK_ERROR'].includes(error.code));const retryAfter=error instanceof ProximusError?Math.min(300000,Math.max(0,Number(error.retryAfter)||0)*1000):0;for(const e of batch)if(transient)retry(e,'DELIVERY_EXHAUSTED',retryAfter);else drop(e,'DELIVERY_REJECTED');}
 }
 function flush():Promise<void>{if(active)return active;clearTimeout(timer);timer=undefined;active=deliver().finally(()=>{active=undefined;schedule();});return active;}
 return {enqueue(event:TrafficEvent){if(closed)invalid('Queue is closed.');const stable=snapshot(event),entry={event:stable,attempts:0,due:0};if(pendingIds.has(stable.event_id)){try{options.onDrop(stable,'DUPLICATE_EVENT_ID');}catch(error){notify(error);}return false;}if(pendingIds.size>=capacity){drop(entry,'QUEUE_FULL');return false;}pendingIds.add(stable.event_id);entries.push(entry);schedule();return true;},flush,
  async close(maxWaitMs=5000){if(!Number.isFinite(maxWaitMs)||maxWaitMs<1||maxWaitMs>60000)invalid('Shutdown timeout must be 1-60,000 ms.');closed=true;clearTimeout(timer);const end=Date.now()+maxWaitMs;const stop=setTimeout(()=>controller.abort(),maxWaitMs);try{if(active)await active;while(entries.length&&!controller.signal.aborted&&Date.now()<end){await flush();if(entries.length)await new Promise<void>(resolve=>setTimeout(resolve,Math.min(100,Math.max(0,end-Date.now()))));}}finally{clearTimeout(stop);controller.abort();for(const e of entries)drop(e,'SHUTDOWN');entries=[];}},get pending(){return pendingIds.size;}};
}

export interface WebMonitorOptions {
 route:string; enforce?:boolean; deadlineMs?:number; failureMode?:'open'|'closed';
 identify?:(request:Request)=>Promise<Pick<TrafficEvent,'actor_ref'|'session_ref'|'client_ip'|'ip_source'|'authentication_subject'|'edge_request_id'|'request_id'>>|Pick<TrafficEvent,'actor_ref'|'session_ref'|'client_ip'|'ip_source'|'authentication_subject'|'edge_request_id'|'request_id'>;
 inputs?:(request:Request)=>Promise<InspectedInput[]>|InspectedInput[];
 signals?:(request:Request,response:Response)=>Promise<SecuritySignal[]>|SecuritySignal[];
 challenge?:(request:Request,decision:TrafficDecision)=>Promise<Response>|Response;
 schedule?:(work:Promise<void>)=>void;
 queue?:Pick<ReturnType<typeof createTrafficQueue>,'enqueue'>;
 onError:(error:unknown)=>void;
}
/** Wrap a Web Request handler, including Next.js Route Handlers. Identity must come from trusted server context. */
export function withRequestMonitoring(monitor:TrafficMonitor,handler:(request:Request)=>Promise<Response>|Response,options:WebMonitorOptions){
 const deadline=options.deadlineMs??400;if(deadline<1||deadline>10000||!Number.isFinite(deadline))invalid('Use an inline deadline from 1 to 10,000 ms.');
 const notify=(error:unknown)=>{try{options.onError(error);}catch{/* Error observers must not interrupt request handling. */}};
 return async(request:Request):Promise<Response>=>{
  const started=performance.now(),url=new URL(request.url),id=requestId();
  const event:TrafficEvent={event_id:requestId(),request_id:id,occurred_at:new Date().toISOString(),phase:'request',scheme:url.protocol==='http:'?'http':'https',method:(['GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS','CONNECT'].includes(request.method)?request.method:'OTHER') as TrafficEvent['method'],host:url.host,route:options.route,ip_source:'unavailable',inspection:options.inputs?'complete':'metadata_only'};
  let decision:TrafficDecision|undefined,response:Response,enforcement:TrafficEvent['enforcement']='observed';
  try {
   Object.assign(event,await options.identify?.(request));event.inputs=inspectInputs(await options.inputs?.(request.clone())??[]);
   if(options.enforce){decision=await monitor.evaluate(event,{signal:AbortSignal.timeout(deadline)});}
   if(decision?.action==='block'){response=new Response('Request blocked.',{status:403});enforcement='blocked';}
   else if(decision?.action==='challenge'){
    response=options.challenge?await options.challenge(request,decision):new Response('Additional verification required.',{status:403});
    // A configured challenge owns its verification flow. No handler executes here.
    enforcement=options.challenge?'challenged':'blocked';
   }else response=await handler(request);
  }catch(error){
   notify(error);enforcement='failed';
   // Only monitoring failures may use the explicit open fallback. Application
   // exceptions never trigger a second execution of the handler.
   if(options.enforce&&!decision&&(options.failureMode??'closed')==='open')response=await handler(request);
   else response=new Response('Request could not be completed.',{status:503});
  }
  const outcome:TrafficEvent={...event,event_id:requestId(),phase:'response',occurred_at:new Date().toISOString(),inputs:decision?[]:event.inputs,status:response.status,duration_ms:Math.round(performance.now()-started),enforcement,...(decision?{decision_id:decision.id}:{})};
  const delivery=(async()=>{try{outcome.signals=await options.signals?.(request,response)??[];if(options.queue){if(!options.queue.enqueue(outcome))throw new ProximusError('Monitoring queue rejected the outcome.','DELIVERY_FAILED');return;}const receipts=await monitor.report([outcome]);if(!receipts[0]?.ok)throw new ProximusError('Monitoring outcome was not recorded.','DELIVERY_FAILED');}catch(error){notify(error);}})();
  if(options.schedule)options.schedule(delivery);else await delivery;
  const returned=new Response(response.body,{status:response.status,statusText:response.statusText,headers:response.headers});returned.headers.set('x-proximus-request-id',event.request_id);return returned;
 };
}
