// Independent DOM/SDK doubles only. No network or real provider execution.
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const source=fs.readFileSync(require('node:path').join(__dirname,'../src/widget.js'),'utf8');
function fixture({invisible=false,state='loading',origin='https://discord.com'}={}){
 const calls=[],replies=[],nodes=[],events={},windowEvents={},timers=new Map();let seq=0,renderOptions,stopCount=0;
 const setTimeout=(fn,ms)=>{timers.set(++seq,{fn,ms});return seq;};const clearTimeout=id=>timers.delete(id);
 function node(tag){const n={tag,style:{},children:[],append(...c){this.children.push(...c);},replaceChildren(){this.children=[];}};nodes.push(n);return n;}
 const document={readyState:state,documentElement:node('html'),head:node('head'),body:node('body'),createElement:node,addEventListener(e,f){events[e]=f;}};
 const window={stop(){stopCount++;},addEventListener(e,f){windowEvents[e]=f;},webkit:{messageHandlers:{captcha:{postMessage(s){replies.push(JSON.parse(s));}}}}};window.top=window;
 const sdk={render(n,opts){calls.push('render');renderOptions=opts;return 42;},setData(id,data){assert.equal(id,42);assert.equal(data.rqdata,'synthetic-rqdata');calls.push('data');},execute(id){assert.equal(id,42);calls.push('execute');}};
 const config={version:1,nonce:'a'.repeat(43),sitekey:'synthetic',rqdata:'synthetic-rqdata',serve_invisible:invisible};
 vm.runInNewContext(source.replace('__CONFIG__',JSON.stringify(config)),{window,document,location:{origin},hcaptcha:sdk,setTimeout,clearTimeout,URL});
 return {calls,replies,nodes,events,windowEvents,window,document,timers,get options(){return renderOptions;},get stopCount(){return stopCount;},fire(ms){for(const [id,t]of [...timers])if(t.ms===ms){timers.delete(id);t.fn();}},boot(){document.readyState='interactive';events.DOMContentLoaded?.();}};
}
for(const invisible of [false,true]){
 const f=fixture({invisible});assert.equal(f.stopCount,0);assert.equal(f.nodes.filter(n=>n.tag==='script').length,0,'do not stop parsing before DOM-ready');f.boot();assert.equal(f.stopCount,1);
 const script=f.nodes.find(n=>n.tag==='script');assert(script.src.includes('onload=nativeCaptchaReady'));
 script.onload();assert.deepEqual(f.calls,[],'script load is not SDK readiness');
 const button=f.nodes.find(n=>n.textContent==='Iniciar desafio');assert(button.disabled);assert.equal(f.replies.length,0);
 f.window.nativeCaptchaReady();assert.deepEqual(f.calls,['render','data']);assert.equal(f.options.size,invisible?'invisible':'normal');
 f.window.nativeCaptchaReady();assert.deepEqual(f.calls,['render','data'],'SDK callback initializes once');
 f.fire(15000);f.fire(30000);assert.equal(f.replies.length,0,'ready cancels loading deadlines');
 if(invisible){assert.equal(button.disabled,false);button.onclick();assert.deepEqual(f.calls,['render','data','execute']);button.onclick();assert.equal(f.calls.length,3);}
 else{assert.equal(f.nodes.find(n=>n.id==='human-captcha').style.pointerEvents,'auto');assert(button.hidden);}
 f.options.callback('synthetic-human-proof');f.options.callback('must-not-resubmit');assert.equal(f.replies.length,1);assert.equal(f.replies[0].token,'synthetic-human-proof');
}
for(const state of ['interactive','complete']){const f=fixture({state});f.fire(0);assert.equal(f.stopCount,1);assert(f.window.nativeCaptchaReady);}
for(const [scenario,code] of [['load','provider_load'],['load-timeout','provider_load_timeout'],['ready-timeout','provider_ready_timeout'],['csp','provider_csp'],['script','provider_script']]){
 const f=fixture();f.boot();const script=f.nodes.find(n=>n.tag==='script');
 if(scenario==='load')script.onerror();
 if(scenario==='load-timeout')f.fire(30000);
 if(scenario==='ready-timeout'){script.onload();f.fire(15000);}
 if(scenario==='csp')f.events.securitypolicyviolation({blockedURI:'https://newassets.hcaptcha.com/secret?data=must-not-leak',disposition:'enforce'});
 if(scenario==='script')f.windowEvents.error({filename:'https://js.hcaptcha.com/1/api.js',message:'must-not-leak',error:Error('must-not-leak')});
 assert.equal(f.replies[0].error,code);assert(!JSON.stringify(f.replies).includes('must-not-leak'));f.window.nativeCaptchaReady();assert.deepEqual(f.calls,[],'failed bootstrap must not render');
}
{const f=fixture();f.boot();f.events.securitypolicyviolation({blockedURI:'https://hcaptcha.com',disposition:'report'});f.events.securitypolicyviolation({blockedURI:'https://other.invalid',disposition:'enforce'});f.windowEvents.error({filename:'https://other.invalid/script.js'});assert.equal(f.replies.length,0);}
{const f=fixture({origin:'http://localhost'});assert.equal(f.nodes.filter(n=>n.tag==='script').length,0);assert.equal(f.stopCount,0);}
console.log('WIDGET_OFFLINE_CONTRACT_OK: manual normal/invisible, DOM-ready, SDK readiness, loading deadlines, sanitized failures');
