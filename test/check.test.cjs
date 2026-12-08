'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const YAML = require('yaml');
const { discoverProfiles, fingerprintRoots, clean, isMetadataNode } = require('../lib/system.cjs');
const { prepareNode, prepareBatch } = require('../lib/isolated.cjs');
const { classify, googleCountry, summarizeService, checkNode } = require('../lib/probes.cjs');
const { args } = require('../check.cjs');

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ai-check-test-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.mkdirSync(path.join(root, 'profiles'));
  const write = (name, data) => fs.writeFileSync(path.join(root, name), YAML.stringify(data));
  return { root, write };
}
test('different suppliers, active overrides, inactive local profiles, cached and inline providers', t => {
  const {root, write} = fixture(t);
  write('profiles.yaml', {current:'a',items:[{uid:'a',name:'Provider A',type:'remote',file:'a.yaml'}, {uid:'b',name:'Unrelated local',type:'local',file:'b.yaml'}, {uid:'merge',type:'merge',file:'merge.yaml'}]});
  write('profiles/a.yaml', {proxies:[{name:'raw',type:'ss'}]});
  write('clash-verge.yaml', {proxies:[{name:'active effective',type:'ss'}]});
  write('cache.yaml', {proxies:[{name:'from cache',type:'vmess'}]});
  write('profiles/b.yaml', {proxies:[{name:'local',type:'trojan'}], 'proxy-providers':{
    cached:{type:'http',url:'https://example.invalid/private-subscription',path:'cache.yaml'},
    inline:{type:'inline',payload:[{name:'inline',type:'vless'}]},
    notDownloaded:{type:'http',url:'https://example.invalid/do-not-fetch',path:'missing.yaml'} }});
  const before = fingerprintRoots([root]);
  const {profiles} = discoverProfiles([root]);
  assert.equal(profiles.length,2);
  assert.deepEqual(profiles[0].proxies.map(x=>x.name), ['active effective']);
  assert.deepEqual(profiles[1].proxies.map(x=>x.name), ['local','from cache','inline']);
  assert.match(profiles[1].warnings.join(' '), /无本地缓存/);
  assert.deepEqual(fingerprintRoots([root]),before);
});
test('isolated core cannot inherit listeners, controller, TUN, rules, periodic providers or persistent cache', () => {
  const node={name:'node',type:'vless',server:'example.com',port:443,uuid:'private-test-value'};
  const profile={root:'/config',proxies:[node],providerNames:{},config:{'mixed-port':7897,'external-controller':'0.0.0.0:9090',secret:'private','tun':{enable:true},rules:['MATCH,DIRECT'],listeners:[{port:7897}], 'proxy-providers':{remote:{url:'https://example.invalid/sub'}}}};
  const before=structuredClone(profile);
  const {config}=prepareNode(profile,node,'physical0',43210,{},'temporary-password');
  assert.equal(config.tun.enable,false);assert.equal(config['external-controller'],'');
  assert.equal(config['mixed-port'],0);assert.equal(config['allow-lan'],false);
  assert.equal(config.listeners.length,1);assert.equal(config.listeners[0].listen,'127.0.0.1');
  assert.equal(config.listeners[0].port,43210);assert.equal(config.listeners[0].proxy,'node');
  assert.equal(config.listeners[0].users[0].password,'temporary-password');
  assert.deepEqual(config.rules,['MATCH,REJECT']); assert.equal(config['proxy-providers'],undefined);
  assert.equal(config.profile['store-selected'],false);assert.equal(config['interface-name'],'physical0');
  assert.deepEqual(profile,before);
});
test('chain dependencies honor known selection without enabling automatic group tests', () => {
  const nodes=[{name:'exit',type:'ss','dialer-proxy':'upstream'},{name:'a',type:'ss'},{name:'b',type:'ss'}];
  const profile={root:'/tmp',proxies:nodes,providerNames:{},config:{'proxy-groups':[{name:'upstream',type:'url-test',proxies:['a','b'],url:'https://test.invalid',interval:30}]}};
  const {config,chained}=prepareNode(profile,nodes[0],'eth0',12345,{upstream:'b'});
  assert.equal(chained,true);assert.deepEqual(config.proxies.map(x=>x.name),['b','exit']);
  assert.equal(config.proxies[1]['dialer-proxy'],'b');assert.deepEqual(config['proxy-groups'],[]);
  nodes[1]['dialer-proxy']='exit'; assert.throws(()=>prepareNode(profile,nodes[0],'eth0',12345,{upstream:'a'}),/循环/);
});
const response=(status,body='',extra={})=>({code:0,status,body,headers:'',finalUrl:'https://gemini.google.com/app',...extra});
test('authentication response is not proof a model can be used',()=>{
  assert.equal(classify(response(401,'{"error":"missing api key"}'),'api').state,'auth');
  assert.equal(classify(response(403,'{"error":"Permission denied on the service."}'),'api').state,'denied');
  assert.equal(classify(response(404),'api').state,'unknown');
});
test('region denial, bot challenge, throttling and transport failures remain distinct',()=>{
  assert.equal(classify(response(403,'User location is not supported for the API use.'),'api').state,'region');
  assert.equal(classify(response(403,'<html><title>Just a moment...</title></html>',{headers:'cf-mitigated: challenge'})).state,'challenge');
  assert.equal(classify(response(429)).state,'rate');
  assert.equal(classify(response(0,'',{code:28})).state,'timeout');
  assert.equal(classify(response(0,'',{code:35})).state,'network');
  assert.equal(classify(response(302,'',{code:47})).state,'redirect');
  assert.equal(classify(response(200,'',{code:63})).state,'partial');
});
test('localized strings in bundled JavaScript do not manufacture a region block',()=>{
  const r=response(200,'<!doctype html><html><script>var messages=["not available in your country"]</script><body>Sign in</body></html>');
  assert.equal(classify(r).state,'reachable');
  r.finalUrl='https://accounts.google.com/v3/signin';assert.equal(classify(r).state,'login');
  assert.match(summarizeService(classify(r),{state:'region'}),/API地区限制/);
});
test('Google detected country is separate from a node name or claimed region',()=>{
  assert.equal(googleCountry('<a>Country version:</a> South Korea <div>Terms</div>'),'South Korea');
  assert.equal(googleCountry('Japan fast server'),'');
});
test('bounded concurrency, safe text, and repeated custom config locations',()=>{
  assert.throws(()=>args(['--concurrency','40']),/并发/);
  assert.throws(()=>args(['--timeout','-1']),/超时/);
  assert.equal(args(['--config','a.yaml','--config','b.yaml']).configs.length,2);
  assert.equal(clean('\u001b[2Jname\nnext').includes('\u001b'),false);
  assert.equal(isMetadataNode({name:'剩余流量：20 TB'}),true);
  assert.equal(isMetadataNode({name:'🇯🇵日本高速01'}),false);
  assert.equal(args([]).concurrency,2);
  assert.equal(args([]).timeout,6);
  assert.equal(args(['--details']).timeout,8);
  assert.equal(args(['--details','--timeout','10']).timeout,10);
});
test('shared batch retains distinct fixed listeners and does not fall back to the current proxy',()=>{
  const nodes=[{name:'Tokyo',type:'ss'},{name:'Seoul',type:'ss'},{name:'broken',type:'ss','dialer-proxy':'missing'}];
  const profile={root:'/tmp',proxies:nodes,providerNames:{},config:{}};
  const batch=prepareBatch(profile,nodes,'eth0',[42001,42002,42003],{},'local-password');
  assert.deepEqual(batch.config.listeners.map(l=>[l.name,l.proxy,l.port]),[['node-check-0','Tokyo',42001],['node-check-1','Seoul',42002]]);
  assert.equal(batch.config.listeners.every(l=>l.listen==='127.0.0.1'&&l.users[0].password==='local-password'),true);
  assert.equal(batch.errors.length,1);assert.equal(batch.errors[0].node.name,'broken');
  assert.equal(batch.config.tun.enable,false);assert.deepEqual(batch.config.rules,['MATCH,REJECT']);
  assert.throws(()=>prepareBatch(profile,nodes,'eth0',[42001,42001,42003]),/无效/);
});
function mockProbe(calls, traceFails=false) {
  return async url=>{
    calls.push(url);
    if(url.includes('cdn-cgi/trace'))return traceFails?response(0,'',{code:28}):response(200,'ip=203.0.113.7\nloc=JP\n');
    if(url.includes('ipwho.is'))return response(200,JSON.stringify({success:true,ip:'203.0.113.7',country_code:'JP'}));
    if(url.includes('ipinfo.io'))return response(200,JSON.stringify({ip:'203.0.113.7',country:'JP'}));
    if(url.includes('policies.google.com'))return response(200,'<a>Country version:</a> Japan <div>Terms</div>');
    if(url.includes('googleapis.com')||url.includes('api.anthropic.com'))return response(401,'{"error":"missing api key"}');
    return response(200,'<!doctype html><html>Sign in</html>',{finalUrl:url});
  };
}
test('fast mode makes three probes and never labels untested APIs as passed',async()=>{
  const calls=[];const result=await checkNode({details:false},mockProbe(calls));
  assert.equal(calls.length,3);assert.equal(result.requestCount,3);
  assert.equal(result.mode,'quick');assert.equal(result.country,'JP');
  assert.equal(result.gemini.api.state,'not_checked');assert.equal(result.claude.api.state,'not_checked');
  assert.equal(result.modelVerified,false);
  assert.equal(calls.some(x=>/googleapis|api.anthropic|policies/.test(x)),false);
});
test('fast mode attempts one geo fallback, while detailed mode retains all checks',async()=>{
  const quick=[];const fallback=await checkNode({details:false},mockProbe(quick,true));
  assert.equal(quick.length,4);assert.equal(fallback.country,'JP');
  const full=[];const detailed=await checkNode({details:true},mockProbe(full));
  assert.equal(full.length,7);assert.equal(detailed.mode,'detailed');assert.equal(detailed.googleCountry,'Japan');
  assert.equal(detailed.gemini.api.state,'auth');assert.equal(detailed.claude.api.state,'auth');
});
