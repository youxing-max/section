import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { copyFile, mkdir, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { localFixture } from './local-fixture.mjs';
import { syntheticDemoSnapshot } from '../scripts/demo-fixtures.mjs';
import { reportOwnerKey } from '../lib/report-scope.mjs';
const keyHex='55'.repeat(32);
const customKey='sk-custom-upstream-secret-123';
const customKey2='sk-custom-upstream-secret-456';
test('自定义URL+Key+模型：保存前DNS校验、账号加密存储、真实向自定义端点发流式/非流式请求、换URL必须重填Key', async t => {
  const calls=[];
  const upstream=http.createServer(async(req,res)=>{let raw='';for await(const c of req)raw+=c;let body={};try{body=JSON.parse(raw)}catch{}calls.push({url:req.url,method:req.method,auth:req.headers.authorization,model:body.model,stream:body.stream});
    if(body.stream){res.writeHead(200,{'content-type':'text/event-stream'});res.write('data: '+JSON.stringify({choices:[{delta:{content:'自定义流式'}}]})+'\n\n');res.write('data: '+JSON.stringify({choices:[{delta:{content:'接口返回'}}]})+'\n\n');res.end('data: [DONE]\n\n');}
    else {res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify({choices:[{message:{content:'自定义接口已连通'},finish_reason:'stop'}],usage:{total_tokens:5},model:'upstream-echo'}));}
  });
  await new Promise(r=>upstream.listen(0,'127.0.0.1',r)); t.after(()=>new Promise(r=>upstream.close(r)));
  const upPort=upstream.address().port; const cwd=await localFixture(); await copyFile(new URL('../server.mjs',import.meta.url),join(cwd,'server.mjs')); await mkdir(join(cwd,'data'));
  const child=spawn(process.execPath,['server.mjs'],{cwd,env:{PATH:process.env.PATH||'/usr/bin:/bin',HOST:'127.0.0.1',PORT:'0',SHIPCHECK_MODEL_STORAGE_KEY:keyHex}}); let diag=''; child.stderr.setEncoding('utf8').on('data',s=>{diag+=s});
  try{
    const [ready]=await Promise.race([once(child.stdout,'data',{signal:AbortSignal.timeout(9000)}),once(child,'close').then(([c])=>{throw new Error('server exit '+c+' '+diag)})]); const base=String(ready).trim().split(' ').at(-1);
    const call=async(path,{method='GET',cookie,body}={})=>{const headers={...(cookie?{cookie}:{}),...(body?{'content-type':'application/json'}:{})};const res=await fetch(base+path,{method,headers,body:body?JSON.stringify(body):undefined});const text=await res.text();let json=null;try{json=JSON.parse(text)}catch{}return{status:res.status,json,text,setCookie:res.headers.getSetCookie?.()||[]}};
    const reg=await call('/api/auth/register',{method:'POST',body:{username:'customtester',password:'Custom-test-pass-2026!'}}); assert.equal(reg.status,201); const cookie=reg.setCookie[0].split(';')[0]; const uid=reg.json.user.id;
    const owner=reportOwnerKey({issuer:'section.accounts.v1',subject:uid}); await mkdir(join(cwd,'data/private'),{recursive:true,mode:0o700}); await writeFile(join(cwd,'data/private',owner+'.json'),await syntheticDemoSnapshot(),{mode:0o600});
    const full='http://127.0.0.1:'+upPort+'/v1/chat/completions/';
    const bad=[['http://example.com/v1','public_http'],['https://10.0.0.1/v1','private_https'],['https://user:pass@example.com/v1','userinfo']];
    for(const [baseUrl,label] of bad){const r=await call('/api/model/config',{method:'POST',cookie,body:{provider:'custom',model:'m1',apiKey:customKey,baseUrl}});assert.equal(r.status,400,label);assert.equal(r.json.code,'INVALID_ENDPOINT',label);}
    const fixed=await call('/api/model/config',{method:'POST',cookie,body:{provider:'deepseek',model:'deepseek-chat',apiKey:customKey,baseUrl:full}});assert.equal(fixed.status,400);assert.equal(fixed.json.code,'INVALID_MODEL_CONFIG');
    const saved=await call('/api/model/config',{method:'POST',cookie,body:{provider:'custom',model:'my-local-model',apiKey:customKey,baseUrl:full}}); assert.equal(saved.status,200); assert.equal(saved.json.saved.provider,'custom'); assert.equal(saved.json.saved.baseUrl,'http://127.0.0.1:'+upPort+'/v1'); assert.equal(saved.json.saved.model,'my-local-model'); assert.ok(!saved.text.includes(customKey)); assert.ok(!saved.text.includes('apiKey'));
    const cfgDir=join(cwd,'data/model-configs'); const files=await readdir(cfgDir); assert.equal(files.length,1); const cipher=await readFile(join(cfgDir,files[0]),'utf8'); assert.ok(!cipher.includes(customKey)); assert.ok(!cipher.includes('my-local-model')); assert.ok(!cipher.includes('127.0.0.1:'+upPort));
    const status=await call('/api/ai/status',{cookie}); assert.equal(status.json.authenticated,true); assert.equal(status.json.saved.baseUrl,'http://127.0.0.1:'+upPort+'/v1'); assert.ok(status.json.providers.some(p=>p.id==='custom')); assert.ok(!status.text.includes(customKey));
    const moved=await call('/api/model/config',{method:'POST',cookie,body:{provider:'custom',model:'my-local-model',baseUrl:'http://127.0.0.1:'+upPort+'/v2'}}); assert.equal(moved.status,400); assert.equal(moved.json.code,'API_KEY_REQUIRED'); assert.equal(calls.length,0);
    const ai={source:'personal',provider:'custom',model:'my-local-model'};
    const tested=await call('/api/ai/status',{method:'POST',cookie,body:{ai}}); assert.equal(tested.status,200); assert.equal(tested.json.ok,true); assert.equal(calls.length,1); assert.equal(calls[0].url,'/v1/chat/completions'); assert.equal(calls[0].auth,'Bearer '+customKey); assert.equal(calls[0].model,'my-local-model'); assert.equal(calls[0].stream,false);
    const summary=await call('/api/ai/summary',{method:'POST',cookie,body:{reportId:'demo-current',ai}}); assert.equal(summary.status,200); assert.equal(summary.json.ok,true); assert.match(summary.json.content,/自定义接口已连通/); assert.equal(summary.json.model,'my-local-model'); assert.equal(calls.length,2); assert.equal(calls[1].auth,'Bearer '+customKey);
    const chatRes=await fetch(base+'/api/ai/chat',{method:'POST',headers:{'content-type':'application/json',cookie},body:JSON.stringify({reportId:'demo-current',question:'请总结这项修复。',ai})}); const chatText=await chatRes.text(); assert.equal(chatRes.status,200); assert.match(chatRes.headers.get('content-type')||'',/text\/event-stream/); assert.match(chatText,/event: delta/); assert.match(chatText,/event: done/); assert.match(chatText,/自定义流式接口返回/); assert.equal(calls.length,3); assert.equal(calls[2].stream,true); assert.equal(calls[2].auth,'Bearer '+customKey); assert.ok(!chatText.includes(customKey));
    const changed=await call('/api/model/config',{method:'POST',cookie,body:{provider:'custom',model:'my-v2-model',apiKey:customKey2,baseUrl:'http://127.0.0.1:'+upPort+'/v2/chat/completions'}}); assert.equal(changed.status,200); assert.equal(changed.json.saved.baseUrl,'http://127.0.0.1:'+upPort+'/v2');
    const ai2={source:'personal',provider:'custom',model:'my-v2-model'}; const tested2=await call('/api/ai/status',{method:'POST',cookie,body:{ai:ai2}}); assert.equal(tested2.status,200); assert.equal(tested2.json.ok,true); assert.equal(calls.length,4); assert.equal(calls[3].url,'/v2/chat/completions'); assert.equal(calls[3].auth,'Bearer '+customKey2); assert.equal(calls[3].model,'my-v2-model');
    const deleted=await call('/api/model/config',{method:'DELETE',cookie}); assert.equal(deleted.status,200); assert.deepEqual(await readdir(cfgDir),[]);
  } finally { if(child.exitCode===null){const ended=once(child,'close');child.kill();await ended;} await rm(cwd,{recursive:true,force:true}); }
});
