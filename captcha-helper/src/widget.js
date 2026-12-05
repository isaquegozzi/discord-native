// Independent manual widget. The document is a genuine HTTPS navigation;
// no fabricated base URL, provider responses or browser fingerprint are used.
(()=>{
  if(window.top!==window||location.origin!=='https://discord.com')return;
  const c=__CONFIG__;let sent=false,loadTimer;
  const stopLoadingTimer=()=>{if(loadTimer!==undefined){clearTimeout(loadTimer);loadTimer=undefined;}};
  const send=(token,error)=>{if(sent)return;sent=true;stopLoadingTimer();window.webkit.messageHandlers.captcha.postMessage(JSON.stringify({version:1,nonce:c.nonce,token,error}));};
  let started=false;
  const boot=()=>{
    if(started)return;
    // Wait for DOM-ready before taking over the document. Keep SDK
    // initialization separate from the page parser and resource cancellation.
    if(document.readyState==='loading')return;
    if(!document.documentElement||!document.head)return;
    started=true;window.stop();
    if(!document.body){document.documentElement.append(document.createElement('body'));}
    document.body.replaceChildren();
    const style=document.createElement('style');style.textContent='body{background:#1e1f22;color:#f2f3f5;font:16px sans-serif;margin:28px}h1{font-size:23px}p{line-height:1.5;color:#b5bac1}button{font:inherit;padding:10px 18px;background:#5865f2;color:white;border:0;border-radius:4px;margin:12px 12px 0 0}button:disabled{opacity:.5}';document.head.append(style);
    const title=document.createElement('h1');title.textContent='Verificação de segurança';
    const note=document.createElement('p');note.textContent='Resolva o desafio do hCaptcha. Esta janela fecha ao enviar a resposta; o Discord ainda precisa confirmar o login.';
    const widget=document.createElement('div');widget.id='human-captcha';widget.style.pointerEvents='none';
    const status=document.createElement('p');status.textContent='Baixando componente de verificação…';
    const begin=document.createElement('button');begin.textContent='Iniciar desafio';begin.disabled=true;begin.hidden=!c.serve_invisible;
    const cancel=document.createElement('button');cancel.textContent='Cancelar';cancel.onclick=()=>send(null,'cancelled');
    document.body.append(title,note,widget,status,begin,cancel);
    let ready=false;
    document.addEventListener('securitypolicyviolation',event=>{
      try {
        const host=new URL(event.blockedURI).hostname;
        if(event.disposition!=='report'&&(host==='hcaptcha.com'||host.endsWith('.hcaptcha.com')))send(null,'provider_csp');
      } catch(_) {}
    });
    const providerSource=source=>{try{const host=new URL(source).hostname;return host==='hcaptcha.com'||host.endsWith('.hcaptcha.com');}catch(_){return false;}};
    // Only a fixed failure code crosses the pipe. Never forward exception
    // messages, stack traces, blocked URLs, sitekey or enterprise data.
    window.addEventListener('error',event=>{if(!ready&&providerSource(event.filename))send(null,'provider_script');});
    loadTimer=setTimeout(()=>send(null,'provider_load_timeout'),30000);
    // Script element onload is not SDK readiness. hCaptcha's documented onload
    // callback runs after its initialization; never render or setData sooner.
    window.nativeCaptchaReady=()=>{
      if(ready||sent)return;ready=true;stopLoadingTimer();
      try {
        const id=hcaptcha.render(widget,{sitekey:c.sitekey,size:c.serve_invisible?'invisible':'normal',theme:'dark',callback:token=>send(token,null),'expired-callback':()=>send(null,'expired'),'error-callback':()=>send(null,'provider_error')});
        if(c.rqdata){hcaptcha.setData(id,{rqdata:c.rqdata});}
        if(c.serve_invisible){
          begin.disabled=false;
          begin.onclick=()=>{if(sent||begin.disabled)return;begin.disabled=true;try{hcaptcha.execute(id);}catch(_){send(null,'provider_init');}};
          status.textContent='Clique em Iniciar desafio e conclua a verificação.';
        } else {
          widget.style.pointerEvents='auto';
          status.textContent='Conclua a verificação acima.';
        }
      } catch(_) {send(null,'provider_init');}
    };
    const sdk=document.createElement('script');sdk.src='https://js.hcaptcha.com/1/api.js?onload=nativeCaptchaReady&render=explicit&recaptchacompat=off';sdk.async=true;sdk.defer=true;
    sdk.onload=()=>{
      if(ready||sent)return;
      status.textContent='Inicializando componente de verificação…';
      stopLoadingTimer();loadTimer=setTimeout(()=>send(null,'provider_ready_timeout'),15000);
    };
    sdk.onerror=()=>send(null,'provider_load');
    document.head.append(sdk);
  };
  if(document.readyState==='loading'){
    document.addEventListener('DOMContentLoaded',boot,{once:true});
  } else {setTimeout(boot,0);}
})();
