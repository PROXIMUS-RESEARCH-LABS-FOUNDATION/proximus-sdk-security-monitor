// SPDX-License-Identifier: Apache-2.0
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { ProximusError } from './core.js';
import {sanitizeTrafficEvent, type TrafficEvent, type TrafficMonitor } from './traffic.js';
type RecordData=Record<string,unknown>;
export interface CollectorOptions {
 provider:'cloudflare'|'vercel'; secret:string; host:string; projectId?:string;
 routeTemplate:(pathname:string)=>string;
 ruleModels?:Record<string,{model_id:string;severity:'medium'|'high'|'critical'}>;
 onError:(error:unknown)=>void;
 onReject?:(failure:{event_id:string;status:number})=>void;
}
const text=(value:unknown)=>typeof value==='string'?value:'';
const number=(value:unknown)=>typeof value==='number'&&Number.isFinite(value)?value:undefined;
const score=(value:unknown)=>{const n=number(value);return n!==undefined&&n>=0&&n<=100?n:undefined;};
const prefixed=(prefix:string,id:string)=>prefix+(id.length<=124?id:createHash('sha256').update(id).digest('hex'));
const uid=(value:unknown)=>{const s=text(value);return /^[A-Za-z0-9_.:-]{1,128}$/.test(s)?s:undefined;};
function time(value:unknown){
 // Configure Cloudflare Logpush timestamps as RFC3339 or Unix milliseconds.
 if(typeof value==='number'&&value>1e14)throw new ProximusError('Use RFC3339 or millisecond Logpush timestamps.','VALIDATION');
 const d=new Date(typeof value==='number'?value:text(value));if(!Number.isFinite(d.getTime()))throw new ProximusError('Invalid collector timestamp.','VALIDATION');return d.toISOString();
}
export function cloudflareEvent(record:RecordData,options:Pick<CollectorOptions,'host'|'routeTemplate'|'ruleModels'>):TrafficEvent{
 if(text(record.ClientRequestHost).toLowerCase()!==options.host.toLowerCase())throw new ProximusError('Unexpected Cloudflare host.','VALIDATION');
 const id=uid(record.RayID);if(!id)throw new ProximusError('Cloudflare RayID is required.','VALIDATION');
 const action=text(record.SecurityAction),rules=Array.isArray(record.SecurityRuleIDs)?record.SecurityRuleIDs.map(uid).filter((r):r is string=>!!r).slice(0,32):[];
 const provider_detections=rules.flatMap(rule=>options.ruleModels?.[rule]?[{...options.ruleModels[rule]!,rule_id:rule}]:[]);
 const method=text(record.ClientRequestMethod).toUpperCase();
 const path=new URL(text(record.ClientRequestURI)||'/',`https://${options.host}`).pathname;
 return {event_id:prefixed('cf_',id),request_id:prefixed('cf_',id),edge_request_id:id,occurred_at:time(record.EdgeStartTimestamp),source:'cloudflare',phase:'response',scheme:'https',method:(['GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS','CONNECT'].includes(method)?method:'OTHER') as TrafficEvent['method'],host:options.host,route:options.routeTemplate(path),client_ip:text(record.ClientIP)||undefined,ip_source:'trusted_proxy',status:(number(record.EdgeResponseStatus)??0)>=100&&(number(record.EdgeResponseStatus)??0)<=599?number(record.EdgeResponseStatus):undefined,request_bytes:number(record.ClientRequestBytes),response_bytes:number(record.EdgeResponseBytes),inspection:'metadata_only',enforcement:action==='block'?'blocked':['challenge','jschallenge','managedChallenge'].includes(action)?'challenged':'observed',provider_detections,edge:{country:/^[A-Z]{2}$/.test(text(record.ClientCountry))?text(record.ClientCountry):undefined,asn:number(record.ClientASN),tls_version:['TLSv1','TLSv1.1','TLSv1.2','TLSv1.3'].includes(text(record.ClientSSLProtocol))?text(record.ClientSSLProtocol) as NonNullable<TrafficEvent['edge']>['tls_version']:'unknown',rule_ids:rules,action:action==='block'?'block':['challenge','jschallenge','managedChallenge'].includes(action)?'challenge':action==='allow'?'allow':'unknown',bot_score:score(record.BotScore),waf_score:score(record.WAFAttackScore)}};
}
export function vercelEvent(record:RecordData,options:Pick<CollectorOptions,'host'|'projectId'|'routeTemplate'>):TrafficEvent|null{
 if(options.projectId&&record.projectId!==options.projectId)throw new ProximusError('Unexpected Vercel project.','VALIDATION');
 if(record.source==='build')return null;
 const proxy=record.proxy&&typeof record.proxy==='object'?record.proxy as RecordData:null;
 if(!proxy)return null; // Runtime messages without proxy metadata are not new requests.
 if(text(proxy.host).toLowerCase()!==options.host.toLowerCase())throw new ProximusError('Unexpected Vercel host.','VALIDATION');
 const id=uid(record.id),request=uid(record.requestId);if(!id||!request)throw new ProximusError('Vercel event and request IDs are required.','VALIDATION');
 const method=text(proxy.method).toUpperCase(),status=number(proxy.statusCode)??number(record.statusCode);
 return{event_id:prefixed('vc_',id),request_id:prefixed('vc_',request),occurred_at:time(proxy.timestamp??record.timestamp),source:'vercel',phase:'response',method:(['GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS','CONNECT'].includes(method)?method:'OTHER') as TrafficEvent['method'],scheme:proxy.scheme==='http'?'http':'https',host:options.host,route:options.routeTemplate(new URL(text(proxy.path)||'/',`https://${options.host}`).pathname),client_ip:text(proxy.clientIp)||undefined,ip_source:'trusted_proxy',status:status!==undefined&&status>=100&&status<=599?status:undefined,trace_id:uid(record.traceId),deployment:uid(record.deploymentId),inspection:'metadata_only',enforcement:record.source==='firewall'?'blocked':'observed'};
}
async function boundedBody(stream:ReadableStream<Uint8Array>|null){
 if(!stream)return new Uint8Array();const reader=stream.getReader();const parts:Uint8Array[]=[];let size=0;
 try{while(true){const {done,value}=await reader.read();if(done)break;size+=value.length;if(size>1048576){await reader.cancel();throw new ProximusError('Collector body exceeds 1 MiB.','VALIDATION',413);}parts.push(value);}}finally{reader.releaseLock();}
 const body=new Uint8Array(size);let offset=0;for(const p of parts){body.set(p,offset);offset+=p.length;}return body;
}
/** An authenticated receiver for provider delivery. Configure the provider's retry policy and alert on non-2xx responses. */
export function createLogReceiver(monitor:TrafficMonitor,options:CollectorOptions){
 if(options.secret.length<32||!options.host||typeof options.routeTemplate!=='function'||typeof options.onError!=='function'||options.provider==='vercel'&&!options.projectId)throw new ProximusError('Provide a 32-character secret, expected host, route mapper, onError and Vercel project ID.','CONFIGURATION');
 const notify=(error:unknown)=>{try{options.onError(error);}catch{/* Delivery status still reaches the provider. */}};
 return async(request:Request)=>{
  if(request.method!=='POST')return new Response('Method not allowed.',{status:405});
  try{
   if(options.provider==='cloudflare'){
    const expected=createHash('sha256').update(`Bearer ${options.secret}`).digest(),actual=createHash('sha256').update(request.headers.get('authorization')??'').digest();
    if(!timingSafeEqual(expected,actual))return new Response('Unauthorized.',{status:401});
   }
   const raw=await boundedBody(request.body);
   if(options.provider==='vercel'){
    const signature=request.headers.get('x-vercel-signature')??'';
    if(!/^[a-f0-9]{40}$/i.test(signature)||!timingSafeEqual(createHmac('sha1',options.secret).update(raw).digest(),Buffer.from(signature,'hex')))return new Response('Unauthorized.',{status:401});
   }
   const encoding=request.headers.get('content-encoding');if(encoding&&encoding!=='gzip'&&encoding!=='identity')return new Response('Unsupported encoding.',{status:415});
   const bytes=encoding==='gzip'?await boundedBody(new Blob([raw]).stream().pipeThrough(new DecompressionStream('gzip'))):raw;
   const body=new TextDecoder('utf-8',{fatal:true}).decode(bytes).trim();
   const records:unknown[]=body.startsWith('[')?JSON.parse(body):body.split('\n').filter(Boolean).map(line=>JSON.parse(line));
   if(!Array.isArray(records)||records.length>1000)return new Response('Send at most 1000 log records.',{status:413});
   const events=records.flatMap(row=>{if(!row||typeof row!=='object'||Array.isArray(row))throw new ProximusError('Invalid provider record.','VALIDATION');const event=options.provider==='cloudflare'?cloudflareEvent(row as RecordData,options):vercelEvent(row as RecordData,options);return event?[event]:[];});
   const batches:TrafficEvent[][]=[];
   let batchBytes=12,batch:TrafficEvent[]=[];
   const seen=new Map<string,string>();
   for(const rawEvent of events){
    const event=sanitizeTrafficEvent(rawEvent);
    const encoded=JSON.stringify(event);
    if(seen.has(event.event_id)){
     if(seen.get(event.event_id)!==encoded)throw new ProximusError('Conflicting event IDs.','VALIDATION');
     continue;
    }
    seen.set(event.event_id,encoded);
    const length=Buffer.byteLength(encoded)+1;
    if(batch.length===25||batchBytes+length>65536){batches.push(batch);batch=[];batchBytes=12;}
    batch.push(event);batchBytes+=length;
   }
   if(batch.length)batches.push(batch);
   let recorded=0,rejected=0,unavailable=0;
   for(const group of batches){
    let pending=group;
    for(let attempt=0;pending.length&&attempt<2;attempt++){
     const receipts=await monitor.report(pending);
     const retry:TrafficEvent[]=[];
     for(const [index,r] of receipts.entries()){
      if(r.ok) recorded++;
      else if(r.status===429||r.status>=500)retry.push(pending[index]!);
      else {
       rejected++;
       notify(new ProximusError('Rejected provider event '+r.event_id,'DELIVERY_REJECTED',r.status));
       try{options.onReject?.({event_id:r.event_id,status:r.status});}catch(error){notify(error);}
      }
     }
     pending=retry;
     if(pending.length&&!attempt)await new Promise(resolve=>setTimeout(resolve,250));
    }
    unavailable+=pending.length;
   }
   if(unavailable)notify(new ProximusError('Retry incomplete log delivery.','DELIVERY_FAILED'));
   return Response.json({ok:!unavailable&&!rejected,received:records.length,recorded,rejected,unavailable},{status:unavailable?503:rejected?207:200});
  }catch(error){notify(error);return new Response('Log delivery could not be processed.',{status:error instanceof ProximusError&&error.code==='VALIDATION'?error.status??400:503});}
 };
}
