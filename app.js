(() => {
  'use strict';
  const config=JSON.parse(document.getElementById('repo-data').textContent);
  const $=id=>document.getElementById(id);
  const repo='https://api.github.com/repos/'+config.repo;
  const update=(id,value)=>{if(typeof value==='string'||typeof value==='number')$(id).textContent=String(value)};
  const fmt=value=>{const d=new Date(value);return Number.isFinite(d.getTime())?d.toISOString().slice(0,10):null};
  const get=async url=>{const r=await fetch(url,{headers:{Accept:'application/vnd.github+json'},cache:'no-store',credentials:'omit',signal:AbortSignal.timeout(8000)});if(!r.ok)throw Error(String(r.status));return r.json()};
  async function refresh() {
    const results=await Promise.allSettled([get(repo),get(repo+'/releases/latest'),get(repo+'/commits/'+encodeURIComponent(config.branch))]);
    if(results[0].status==='fulfilled'){
      const v=results[0].value;update('stars',v.stargazers_count);update('forks',v.forks_count);
      if(typeof v.default_branch==='string'&&v.default_branch.length<120) $('latest-source').href='https://github.com/'+config.repo+'/tree/'+encodeURIComponent(v.default_branch);
    }
    if(results[1].status==='fulfilled'){
      const v=results[1].value;update('release',v.tag_name);
    }
    if(results[2].status==='fulfilled'){
      const v=results[2].value;if(/^[a-f0-9]{40}$/.test(v.sha)){update('head',v.sha.slice(0,8));$('head-link').href='https://github.com/'+config.repo+'/commit/'+v.sha}
      const date=fmt(v.commit?.committer?.date);if(date)update('changed',date);
    }
    const count=results.filter(x=>x.status==='fulfilled').length;
    update('freshness',count===3?'Live repository metadata · refreshed '+new Date().toISOString().slice(0,10):count===0?'GitHub unavailable or rate limited. Showing publication snapshot.':'Partially refreshed; unavailable fields retain publication snapshot.');
  }
  $('copy').addEventListener('click',async()=>{
    try{await navigator.clipboard.writeText($('command').textContent);update('copy-status','Copied source commands.')}
    catch{update('copy-status','Select the commands below to copy manually.')}
  });
  refresh();
})();
(() => {
  const buttons = [...document.querySelectorAll('[data-view]')];
  const panels = [...document.querySelectorAll('[data-panel]')];
  buttons.forEach(button => button.addEventListener('click', () => {
    buttons.forEach(b => b.setAttribute('aria-pressed', String(b === button)));
    panels.forEach(p => {
      p.hidden = p.dataset.panel !== button.dataset.view;
      if (!p.hidden && !matchMedia('(prefers-reduced-motion: reduce)').matches) p.animate([{opacity:.65,transform:'translateY(5px)'},{opacity:1,transform:'translateY(0)'}],{duration:230,easing:'ease-out'});
    });
  }));
})();
(() => {
  const buttons=[...document.querySelectorAll('[data-path]')];
  const edges=[...document.querySelectorAll('[data-edge]')];
  const nodes=[...document.querySelectorAll('[data-vertex]')];
  const paths={
    all:[[],[],'All four paths are modeled from the fictional report, not observed network connections.'],
    external:[['ext-prd'],['EXTERNAL','PRD'],'The fictional report models a one-hop external relationship into PRD, classified as gateway-register.'],
    qa:[['qa-prd'],['QAS','PRD'],'The fictional report models a one-hop QAS relationship into PRD, classified as stored-logon-rfc.'],
    sandbox:[['sbx-prd'],['SBX','PRD'],'The fictional report models a one-hop sandbox relationship into PRD, classified as stored-logon-rfc.'],
    dev:[['dev-qa','qa-prd'],['DEV','QAS','PRD'],'The fictional report models a two-hop DEV relationship via QAS into PRD, classified as stored-logon-rfc.']
  };
  function filter(id){
    const [activeEdges,activeNodes,summary]=paths[id];
    buttons.forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.path===id)));
    edges.forEach(e=>e.classList.toggle('dim',id!=='all'&&!activeEdges.includes(e.dataset.edge)));
    nodes.forEach(n=>n.classList.toggle('dim',id!=='all'&&!activeNodes.includes(n.dataset.vertex)));
    document.querySelector('#path-summary').textContent=summary;
    if (window.gsap&&!matchMedia('(prefers-reduced-motion: reduce)').matches) {
      const active=edges.filter(e=>!e.classList.contains('dim'));
      window.gsap.killTweensOf(edges);
      window.gsap.fromTo(active,{strokeDasharray:'6 12'},{strokeDasharray:'1000 0',duration:.32,ease:'power2.out',clearProps:'strokeDasharray'});
    }
  }
  buttons.forEach(b=>b.addEventListener('click',()=>filter(b.dataset.path)));
})();
