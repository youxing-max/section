import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { probeOnce, probeChain, UA, COMPAT_UA } from '../lib/probe.mjs';

function listen(server){return new Promise(resolve=>server.listen(0,'127.0.0.1',()=>resolve(server.address().port)));}
function close(server){server.closeAllConnections?.();return new Promise(resolve=>server.close(resolve));}

test('probeOnce sends default UA and per-request compatibility UA', async () => {
  const seen=[];
  const srv=http.createServer((req,res)=>{seen.push(req.headers['user-agent']);res.writeHead(200,{'content-type':'text/plain'});res.end('ok');});
  const port=await listen(srv);
  try {
    const a=await probeOnce('http://127.0.0.1:'+port+'/',{timeout:2000});
    const b=await probeOnce('http://127.0.0.1:'+port+'/',{timeout:2000,userAgent:COMPAT_UA});
    assert.equal(a.ok,true); assert.equal(b.ok,true);
    assert.deepEqual(seen,[UA,COMPAT_UA]);
  } finally { await close(srv); }
});

test('probeChain carries compatibility UA through redirects', async () => {
  const seen=[];
  const srv=http.createServer((req,res)=>{
    seen.push(req.headers['user-agent']);
    if(req.url==='/start'){res.writeHead(302,{location:'/next'});res.end();}
    else {res.writeHead(200,{'content-type':'text/html'});res.end('<html>ok</html>');}
  });
  const port=await listen(srv);
  try {
    const chain=await probeChain('http://127.0.0.1:'+port+'/start',{timeout:2000,userAgent:COMPAT_UA});
    assert.equal(chain.length,2); assert.equal(chain[1].ok,true); assert.equal(chain[1].status,200);
    assert.deepEqual(seen,[COMPAT_UA,COMPAT_UA]);
  } finally { await close(srv); }
});

test('probeOnce resolves ETIMEDOUT even when a server accepts and never writes headers', async () => {
  const sockets=new Set();
  const srv=http.createServer(()=>{});
  srv.on('connection',s=>{sockets.add(s);s.on('close',()=>sockets.delete(s));});
  const port=await listen(srv);
  try {
    const started=Date.now();
    const r=await probeOnce('http://127.0.0.1:'+port+'/',{timeout:180});
    const elapsed=Date.now()-started;
    assert.equal(r.ok,false); assert.equal(r.error,'ETIMEDOUT'); assert.ok(elapsed<2000,'probe should be bounded, took '+elapsed+'ms');
  } finally { for(const s of sockets)s.destroy(); await close(srv); }
});
