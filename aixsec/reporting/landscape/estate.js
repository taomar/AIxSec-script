  // Estate map. Deterministic territories drawn on Canvas. Microsoft icons stay unaltered; status lives in the ring.
  const meMountSprite=()=>{if(!document.getElementById('az-sprite'))document.body.insertAdjacentHTML('afterbegin',AZ_SPRITE)};
  const meNeutral='<rect x="2.6" y="2.6" width="12.8" height="12.8" rx="2.6" fill="#fff" stroke="#6b7785" stroke-width="1.3" stroke-dasharray="2.3 1.7"/><path d="M6.4 9h5.2" stroke="#6b7785" stroke-width="1.3" stroke-linecap="round"/>';
  function meArmType(id,keep=false){
    const raw=String(id||'').trim().replace(/\/+$/,''),at=raw.toLowerCase().lastIndexOf('/providers/');
    if(at<0)return '';
    const segs=raw.slice(at+11).split('/'),parts=[segs[0]];
    for(let i=1;i<segs.length;i+=2)parts.push(segs[i]);
    const type=parts.join('/');return keep?type:type.toLowerCase();
  }
  function meIconKey(n){
    if(!n)return null;
    if(n.az!==undefined)return n.az;
    let key=null;
    if(n.kind==='tenant')key=AZ_ICONS.scopes.tenant;
    else if(n.kind==='group')key=n.type==='Management group'?AZ_ICONS.scopes['management group']:null;
    else if(n.kind==='sub')key=AZ_ICONS.scopes.subscription;
    else if(n.kind==='scope')key=n.type==='Resource group'?AZ_ICONS.scopes['resource group']:null;
    else if(n.kind==='identity'){
      const r=n.review;
      const token=r?`${armKey(r.principal_type)}|${armKey(r.principal_subtype||'')}`:
        ({User:'user|',Group:'group|','Service principal (managed identity)':'serviceprincipal|managedidentity'})[n.type];
      key=AZ_ICONS.principals[token]||null;
    }else{
      const type=armKey(n.inv?.type||meArmType(n.id)),kinds=AZ_ICONS.kinds[type];
      key=kinds?(kinds[armKey(n.inv?.kind||'')]??null):(AZ_ICONS.types[type]||null);
      if(kinds&&!n.inv)key=null;
    }
    return n.az=key;
  }
  function meTypeName(n){
    if(n.inv?.hosted_application)return n.inv.resource_family;
    const key=meIconKey(n);
    if(key)return ({mg:'Management group',sub:'Subscription',rg:'Resource group',project:'Foundry project',
      users:'User',groups:'Group',mi:'Managed identity',entapp:'Enterprise application',pe:'Private endpoint',
      apim:'API Management service',search:'Azure AI Search',law:'Log Analytics workspace',kv:'Key Vault',
      storage:'Storage account',formrec:'Form Recognizer',acr:'Container registry',aks:'Kubernetes service'})[key]||AZ_ICONS.names[key];
    if(n.kind==='identity')return n.type||'Identity';
    if(n.id==='/')return 'Root scope /';
    return n.inv?.type?`${n.inv.type}${n.inv.kind?' · kind '+n.inv.kind:''}`:meArmType(n.id,true)||n.type||'Unmapped type';
  }
  function meGlyph(n,cls=''){
    const key=meIconKey(n);
    return key?`<svg class="az ${cls}" viewBox="0 0 18 18" aria-hidden="true" focusable="false"><use href="#az-${key}" width="18" height="18"/></svg>`:
      `<svg class="az az-x ${cls}" viewBox="0 0 18 18" aria-hidden="true" focusable="false">${meNeutral}</svg>`;
  }
  const meImages=new Map();
  function meImage(key){
    if(meImages.has(key))return meImages.get(key);
    const sym=key&&document.getElementById('az-'+key);
    const img=new Image();img.onload=()=>meDraw();
    img.src='data:image/svg+xml;charset=utf-8,'+encodeURIComponent(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="${sym?sym.getAttribute('viewBox'):'0 0 18 18'}" width="96" height="96">${sym?sym.innerHTML:meNeutral}</svg>`);
    meImages.set(key,img);return img;
  }

  const meSev={CRITICAL:8,HIGH:5,MEDIUM:3,LOW:1,INFO:.4};
  const meWeight={FAIL:1,UNKNOWN:.75,REVIEW:.5,INFO:.05,PASS:0,NOT_APPLICABLE:0};
  const meScore=fs=>{let t=0;for(const f of fs)t+=(meSev[severityOf(f)]??1)*(meWeight[f.status]??0);return t};
  const meClamp=(v,a,b)=>Math.max(a,Math.min(b,v));
  const meLenses={risk:'Risk',work:'Workloads',people:'Identities',logs:'Logging',net:'Network'};
  const meLensNote={
    risk:'Top workload by weighted findings. Select a count for details.',
    work:'Lines: recorded dependencies — private endpoints, gateway backends, linked resources',
    people:'Assignments by tier and scope. Access does not establish use.',
    logs:'Lines: diagnostic routes to destinations. Solid: delivery confirmed · Dashed: configured, not confirmed',
    net:'Red: public network access enabled (configuration, not traffic) · Teal: private endpoints'
  };
  const meFamilies={people:new Set(['Identity and access']),logs:new Set(['Logging and telemetry','Detection and response']),net:new Set(['Network and gateways'])};
  const meStates={
    'permanent-active':['Permanent active','Active, with no end date reported.'],
    'standing-active':['Standing active','Active, with no matching readable PIM schedule — classified as standing.'],
    'active-time-bound':['Time-bound','Active, with a reported end date.'],
    'active-duration-unknown':['Duration unknown','Schedule evidence was conflicting, partial or unverified.']
  };
  const meTiers=[['standing-high','Standing · high-impact roles','High-impact standing',''],['standing','Standing · other roles','Other standing',''],['unknown','Duration unknown or not recorded','Duration unknown',''],['bound','Time-bound only','Time-bound only',''],['none','No assignment in this report','No assignment','']];
  const meStanding=a=>a.pim_state==='permanent-active'||a.pim_state==='standing-active';
  function meTier(n){
    const roles=n.review?.assignments||[];
    if(!roles.length)return 'none';
    const standing=roles.filter(meStanding);
    if(standing.some(a=>a.high_impact_permissions?.length))return 'standing-high';
    if(standing.length)return 'standing';
    return roles.every(a=>a.pim_state==='active-time-bound')?'bound':'unknown';
  }
  const mePublic=n=>n.fs.some(f=>f.control==='AI network exposure'&&f.status!=='PASS'&&/^enabled$/i.test(String(field(f,'public_network_access')??'')));
  const meKeys=n=>n.fs.some(f=>f.control==='AI key access'&&f.status!=='PASS'&&field(f,'local_auth_disabled')===false);
  const meLogGap=n=>n.fs.some(f=>mxFamily(f)==='Logging and telemetry'&&(f.status==='FAIL'||f.status==='UNKNOWN'));
  const meStand=n=>n.kind==='identity'&&(n.review?.assignments||[]).some(meStanding);
  const meGlyphs=[
    ['pub',mePublic,'Public network access enabled','M12 3a9 9 0 1 0 0 18 9 9 0 1 0 0-18M3 12h18M12 3c-3 3-3 15 0 18m0-18c3 3 3 15 0 18','Public access'],
    ['key',meKeys,'Local key authentication enabled','M14.5 9.5a4.5 4.5 0 1 1-9 0 4.5 4.5 0 1 1 9 0M13 12.5l7 7m-3-3 2-2','Local keys'],
    ['log',meLogGap,'Logging gap (fail or not verifiable)','M5 4h10l4 4v12H5zM8 12h8M8 16h5M4 21 20 3','Logging gap'],
    ['std',meStand,'Standing privileged assignment','M12 4a3.5 3.5 0 1 1 0 7 3.5 3.5 0 1 1 0-7M5 20a7 6 0 0 1 14 0M18 3v4l2 1','Standing access']
  ];

  let meM=null;
  const meHubTypes=new Set(['microsoft.cognitiveservices/accounts','microsoft.machinelearningservices/workspaces','microsoft.search/searchservices','microsoft.apimanagement/service']);
  function meModel(){
    if(meM)return meM;
    const typeOf=n=>armKey(n.inv?.type||meArmType(n.id));
    const isSink=n=>n.kind==='dest'||typeOf(n)==='microsoft.operationalinsights/workspaces';
    const top=n=>{let h=n;while(h.parent?.kind==='res')h=h.parent;return h};
    const res=mNodes.filter(n=>n.kind==='res'||n.kind==='dest');
    const sinks=res.filter(isSink),sinkKids=new Map(sinks.map(n=>[n,[]]));
    const rest=[];
    for(const n of res){if(isSink(n))continue;const t=top(n);if(sinkKids.has(t))sinkKids.get(t).push(n);else rest.push(n)}
    const hubOf=new Map();
    for(const n of rest)if(n.parent?.kind!=='res')hubOf.set(n,n);
    const deps=['microsoft.apimanagement/service','microsoft.search/searchservices','microsoft.machinelearningservices/workspaces','microsoft.keyvault/vaults','microsoft.storage/storageaccounts'];
    const order=[...hubOf.keys()].sort((a,b)=>Number(typeOf(a)==='microsoft.network/privateendpoints')-Number(typeOf(b)==='microsoft.network/privateendpoints'));
    const resolve=n=>{let h=n;for(let i=0;i<9&&hubOf.get(h)&&hubOf.get(h)!==h;i++)h=hubOf.get(h);return h};
    for(const n of order){
      const t=typeOf(n);let partners=[];
      if(t==='microsoft.network/privateendpoints')partners=n.links.filter(e=>e.kind==='pe'&&e.a===n).map(e=>top(e.b));
      else if(deps.includes(t))partners=n.links.filter(e=>(e.kind==='backend'||e.kind==='linked')&&mOther(e,n).kind==='res').map(e=>top(mOther(e,n))).filter(p=>typeOf(p)==='microsoft.cognitiveservices/accounts');
      partners=uniq(partners.map(resolve)).filter(p=>p!==n&&hubOf.get(p)===p&&p.sub===n.sub);
      if(partners.length===1)hubOf.set(n,partners[0]);
    }
    const groups=new Map(),at=new Map(),items=[];
    for(const n of rest){
      const h=resolve(top(n));
      if(!groups.has(h))groups.set(h,{n:h,sats:[]});
      if(h!==n)groups.get(h).sats.push(n);
    }
    const satRank=n=>meIconKey(n)==='project'?0:meIconKey(n)==='pe'?1:2;
    const terrs=[],subT=new Map(),gT=new Map();
    const terr=(node,kind,name)=>{const t={node,kind,name,hubs:[],support:[],kids:[],fs:[],sinks:0};terrs.push(t);return t};
    for(const n of mSubs)subT.set(n,terr(n,'sub',n.name));
    const other=terr(null,'sub','Outside scanned subscriptions');
    const add=(n,role,attrs={})=>{const it={n,role,...attrs};items.push(it);if(n)at.set(n,it);return it};
    const hubs=[];
    for(const g of groups.values()){
      const home=subT.get(mByKey.get(mSub(g.n.sub)))||other;
      if(!g.sats.length&&!meHubTypes.has(typeOf(g.n))){home.support.push(g.n);continue}
      g.sats.sort((a,b)=>satRank(a)-satRank(b)||meScore(b.fs)-meScore(a.fs)||a.name.localeCompare(b.name));
      g.score=meScore(g.n.fs)+g.sats.reduce((t,s)=>t+meScore(s.fs),0);
      const hub=add(g.n,'hub',{t:home,h:g});
      for(const s of g.sats)add(s,'sat',{t:home,hub});
      home.hubs.push(g);hubs.push(g);
    }
    for(const n of sinks){const t=subT.get(mByKey.get(mSub(n.sub)));if(t)t.sinks++}
    const addFs=(t,fs)=>{for(const f of fs)t.fs.push(f)};
    for(const t of terrs){
      t.hubs.sort((a,b)=>b.score-a.score||a.n.name.localeCompare(b.n.name));
      t.support.sort((a,b)=>meScore(b.fs)-meScore(a.fs)||a.name.localeCompare(b.name));
      if(t.node)addFs(t,t.node.fs);
      for(const h of t.hubs){addFs(t,h.n.fs);for(const s of h.sats)addFs(t,s.fs)}
      for(const n of t.support){addFs(t,n.fs);add(n,'sup',{t})}
      t.score=meScore(t.fs);t.empty=!t.hubs.length&&!t.support.length;
      t.members=t.hubs.flatMap(h=>[h.n,...h.sats]).concat(t.support);
    }
    const roots=[];
    const groupTerr=g=>{if(!gT.has(g)){const t={node:g,kind:'group',name:g.name,kids:[],fs:[]};gT.set(g,t)}return gT.get(g)};
    function attach(t,parent){
      if(!parent||parent.kind!=='group'){if(!roots.includes(t))roots.push(t);return}
      const p=groupTerr(parent);
      if(!p.kids.includes(t))p.kids.push(t);
      t.parent=p;
      if(!p.attached){p.attached=true;attach(p,parent.parent)}
    }
    for(const t of terrs)if(t.node||t.hubs.length||t.support.length)attach(t,t.node?.parent);
    const sum=t=>{if(t.kind!=='group')return;t.kids.forEach(sum);t.fs=t.kids.flatMap(k=>k.fs);if(t.node)addFs(t,t.node.fs);t.score=meScore(t.fs);t.kids.sort((a,b)=>b.score-a.score||a.name.localeCompare(b.name))};
    roots.forEach(sum);
    roots.sort((a,b)=>b.score-a.score||a.name.localeCompare(b.name));
    for(const t of [...gT.values(),...terrs])t.counts=mCases.map(k=>t.fs.filter(f=>f.status===k).length);
    const identities=mNodes.filter(n=>n.kind==='identity');
    const tiers=meTiers.map(([key,label,a,b])=>({key,label,lines:[a,b],list:[]}));
    for(const n of identities)tiers.find(t=>t.key===meTier(n)).list.push(n);
    for(const t of tiers)t.list.sort((a,b)=>meScore(b.fs)-meScore(a.fs)||a.name.localeCompare(b.name));
    const used=tiers.filter(t=>t.list.length);
    for(const tier of used)for(const n of tier.list)add(n,'idn',{tier});
    for(const n of sinks){
      const hub=add(n,'sink',{h:{sats:sinkKids.get(n)}});
      for(const s of sinkKids.get(n))add(s,'sat',{hub});
      hub.routes=n.links.filter(e=>e.kind==='logs'&&e.b===n);
    }
    sinks.sort((a,b)=>at.get(b).routes.length-at.get(a).routes.length||a.name.localeCompare(b.name));
    const exposed=items.filter(it=>(it.role==='hub'||it.role==='sat'||it.role==='sup')&&mePublic(it.n));
    const anchor=exposed.length?add(null,'anchor',{name:'Public network'}):null;
    const tenant=add(mTenant,'tenant');
    const routeOf=new Map(mRoutes.filter(r=>r.edge).map(r=>{
      const stop=r.stops.find(x=>x.st!=='CONFIGURED');return [r.edge,stop?stop.st:'CONFIGURED'];
    }));
    const leaves=[];
    function visit(t){
      if(t.kind==='sub'){leaves.push(t);return}
      for(const child of t.kids)if(child.kind==='group')visit(child);
      for(const child of t.kids)if(child.kind==='sub')visit(child);
    }
    roots.forEach(visit);
    meM={items,at,terrs,subT,gT,roots,tiers:used,anchor,tenant,exposed,sinks,leaves,hubs,routeOf,
      edges:{
        pub:anchor?exposed.map(it=>({a:null,b:it.n,kind:'pub',confirmed:true})):[],
        grant:mEdges.filter(e=>e.kind==='grant'),logs:mEdges.filter(e=>e.kind==='logs'),
        dep:mEdges.filter(e=>e.kind==='pe'||e.kind==='backend'||e.kind==='linked')
      }};
    return meM;
  }

  let meCam=null,meCanvas=null,meCtx=null,meSize={w:0,h:0},meHits=[],meHover=null,meObs=null,meRaf=0,meLast=0;
  let meTween=null,meLens0=null,meLensT=1,meDrag=null,meStyleKey='',meStyleMap=null,meStyleOld=null,meFilterKey=null;
  const meColors={};
  const meCol=k=>meColors[k]||(meColors[k]=getComputedStyle(document.documentElement).getPropertyValue(mStatuses[k][1]).trim()||'#6b7785');
  const meFont=(w,px)=>`${w} ${px}px "Segoe UI Variable Text","Segoe UI",system-ui,sans-serif`;
  const meMapLens=l=>meLenses[l]?l:'risk';
  function meLensFs(n,lens,ok){
    const fam=meFamilies[lens],out=[];
    for(const f of n.fs)if((!fam||fam.has(mxFamily(f)))&&(!ok||ok.has(f)))out.push(f);
    return out;
  }
  function meStyles(s,lens){
    const sel=mSelection(s),key=lens+'|'+sel.key;
    if(key===meStyleKey&&meStyleMap)return meStyleMap;
    const ok=mFilter(s)?new Set(sel.fs):null,dir=mFilter(s)?new Set(sel.directory):null,map=new Map();
    for(const it of meModel().items){
      if(!it.n)continue;
      const fs=meLensFs(it.n,lens,ok),counts=mCases.map(k=>0);
      for(const f of fs)counts[mCases.indexOf(f.status)]++;
      const worst=mCases.find((k,i)=>counts[i]);
      map.set(it,{counts,total:fs.length,worst,on:!dir||dir.has(it.n),lit:!!fs.length||lens==='risk'||lens==='work'});
    }
    meStyleKey=key;meStyleMap=map;return map;
  }
  function meFit(b,pad=0,maxK=Infinity){
    const f=meModel().bounds;
    if(!b||!f)return {x:0,y:0,k:1};
    const k=Math.max(1,Math.min(maxK,(f.w-2*pad)/Math.max(b.w,1),(f.h-2*pad)/Math.max(b.h,1)));
    if(k===1)return {x:0,y:0,k};
    return {k,x:b.x+b.w/2-(f.x+f.w/2)/k,y:b.y+b.h/2-(f.y+f.h/2)/k};
  }
  const meFitK=()=>meFit().k;
  function meBox(points,pad=90){
    if(!points.length)return meModel().bounds;
    let x1=Infinity,y1=Infinity,x2=-Infinity,y2=-Infinity;
    for(const p of points){x1=Math.min(x1,p.x);y1=Math.min(y1,p.y);x2=Math.max(x2,p.x);y2=Math.max(y2,p.y)}
    return {x:x1-pad,y:y1-pad,w:x2-x1+pad*2,h:y2-y1+pad*2};
  }
  const meScreen=(x,y)=>[(x-meCam.x)*meCam.k,(y-meCam.y)*meCam.k];
  const meWorld=(sx,sy)=>[sx/meCam.k+meCam.x,sy/meCam.k+meCam.y];
  function meTerrOf(n){
    const M=meModel(),it=M.at.get(n);
    if(it?.t)return it.t;
    if(n.kind==='sub')return M.subT.get(n);
    if(n.kind==='group')return M.gT.get(n);
    if(n.kind==='scope'||n.kind==='res')return M.subT.get(mByKey.get(mSub(n.sub)));
    return null;
  }
  function mePoint(n){
    const M=meModel();
    if(!n||!M.bounds)return null;
    const t=meTerrOf(n);
    return t?{x:t.cx,y:t.cy}:null;
  }
  const meNeighbors=n=>uniq([...n.links.filter(e=>e.kind!=='scope').map(e=>mOther(e,n)),...(meModel().anchor&&mePublic(n)?[null]:[])]);
  function meExact(n){
    if(!n)return meModel().edges.pub;
    const own=n.links.filter(e=>e.kind!=='scope');
    return mePublic(n)?[...own,{a:null,b:n,kind:'pub',confirmed:true}]:own;
  }
  function meLensEdges(lens){
    const E=meModel().edges;
    return lens==='people'?E.grant:lens==='logs'?E.logs:lens==='work'?E.dep:lens==='net'?[...E.pub,...E.dep.filter(e=>e.kind==='pe')]:[...E.pub,...E.grant,...E.logs];
  }
  function meEdgeColor(e){
    if(e.kind==='pub')return meCol('FAIL');
    if(e.kind==='grant')return '#0a6e93';
    if(e.kind==='logs'){const st=meModel().routeOf.get(e);return st==='GET_EVIDENCE'?meCol('UNKNOWN'):st==='FIX_NOW'?meCol('FAIL'):st==='VERIFY_DECIDE'?meCol('REVIEW'):st==='CONFIGURED'?meCol('PASS'):'#5b6875'}
    if(e.kind==='pe')return '#13808f';
    return '#5b6875';
  }

  function meResize(){
    const stage=$('me-stage');if(!stage||!meCanvas)return;
    const r=stage.getBoundingClientRect(),dpr=devicePixelRatio||1;
    const f=$('me-field').getBoundingClientRect(),M=meModel();
    const area={x:f.left-r.left,y:f.top-r.top,w:f.width,h:f.height};
    const changed=!M.bounds||Object.keys(area).some(k=>M.bounds[k]!==area[k]);
    meSize={w:r.width,h:r.height};
    meCanvas.width=Math.round(r.width*dpr);meCanvas.height=Math.round(r.height*dpr);
    meCanvas.style.width=r.width+'px';meCanvas.style.height=r.height+'px';
    meCtx.setTransform(dpr,0,0,dpr,0,0);
    if(changed){
      M.bounds=area;
      const n=Math.max(1,M.leaves.length);
      let cols=1,score=-Infinity;
      for(let c=1;c<=n;c++){
        const rows=Math.ceil(n/c),fit=Math.min(area.w/c/178,area.h/rows/154);
        const weight=fit*Math.sqrt(n/(rows*c));
        if(weight>score){score=weight;cols=c}
      }
      const rows=Math.ceil(n/cols),dy=area.h/rows;
      for(const g of M.gT.values()){g.x=g.y=Infinity;g.right=g.bottom=-Infinity}
      M.leaves.forEach((t,i)=>{
        const row=Math.floor(i/cols),step=area.w/Math.min(cols,n-row*cols);
        t.x=area.x+(i%cols)*step;t.y=area.y+row*dy;t.w=step;t.h=dy;
        t.cx=t.x+step/2;t.cy=t.y+dy/2;t.col=i%cols;t.row=row;
        for(let g=t.parent;g;g=g.parent){
          g.x=Math.min(t.x,g.x);g.y=Math.min(t.y,g.y);g.right=Math.max(t.x+step,g.right);g.bottom=Math.max(t.y+dy,g.bottom);
          g.w=g.right-g.x;g.h=g.bottom-g.y;g.cx=g.x+g.w/2;g.cy=g.y+g.h/2;
        }
      });
      meCam=null;meTween=null;
    }
    if(!meCam)meCam=meFit();
    meDraw();
  }
  function meRing(ctx,x,y,r,st,alpha=1){
    const lw=Math.max(2,Math.min(5,r*.2));
    ctx.save();ctx.globalAlpha*=alpha;
    if(!st||!st.total){ctx.beginPath();ctx.arc(x,y,r,0,Math.PI*2);ctx.lineWidth=1.3;ctx.strokeStyle='#a9b6c2';ctx.stroke();ctx.restore();return}
    let a=-Math.PI/2;
    const gaps=st.counts.filter(Boolean).length>1;
    st.counts.forEach((v,i)=>{
      if(!v)return;
      const arc=Math.PI*2*v/st.total;
      ctx.beginPath();ctx.arc(x,y,r,a,a+arc-(gaps?Math.min(arc/4,.06):0));ctx.lineWidth=lw;ctx.strokeStyle=meCol(mCases[i]);ctx.stroke();a+=arc;
    });
    ctx.restore();
  }
  function meDisc(ctx,it,x,y,r,st,old,t,dim){
    if(dim){ctx.beginPath();ctx.arc(x,y,Math.max(2,r*.45),0,Math.PI*2);ctx.fillStyle='#d3dbe2';ctx.fill();return}
    if(r<3.2){ctx.beginPath();ctx.arc(x,y,Math.max(1.6,r),0,Math.PI*2);ctx.fillStyle=st?.worst?meCol(st.worst):'#a9b6c2';ctx.fill();return}
    ctx.beginPath();ctx.arc(x,y,r,0,Math.PI*2);ctx.fillStyle='#fff';ctx.fill();
    if(old&&t<1)meRing(ctx,x,y,r,old,1-t);
    meRing(ctx,x,y,r,st,old&&t<1?t:1);
    if(r>=5.5){
      const img=meImage(it.n?meIconKey(it.n):'');
      const size=it.role==='hub'?Math.max(32,r*1.3):r*(r>=12?1.18:1.32);
      if(img.complete&&img.naturalWidth)ctx.drawImage(img,x-size/2,y-size/2,size,size);
    }
  }
  function meWrap(ctx,text,maxW,lines=2){
    let s=String(text||'').trim();
    const out=[],fits=t=>ctx.measureText(t).width<=maxW;
    while(s&&out.length<lines){
      if(fits(s)){out.push(s);break}
      const last=out.length===lines-1;
      let i=0,j=s.length;
      while(i+1<j){const mid=(i+j)>>1;if(fits(s.slice(0,mid)+(last?'…':'')))i=mid;else j=mid}
      if(last){out.push(s.slice(0,i).trimEnd()+'…');break}
      const word=s.slice(0,i).search(/[\s\-_.\/·][^\s\-_.\/·]*$/)+1;
      if(word>0&&(fits(s.slice(word))||word>i*.72))i=word;
      out.push(s.slice(0,Math.max(1,i)).trimEnd());s=s.slice(Math.max(1,i)).trimStart();
    }
    return out;
  }
  function meStrip(ctx,x,y,w,counts,h=3){
    const total=counts.reduce((a,b)=>a+b,0);if(!total)return;
    let at=x;
    counts.forEach((v,i)=>{if(!v)return;const ww=w*v/total;ctx.fillStyle=meCol(mCases[i]);ctx.fillRect(at,y,ww,h);at+=ww});
  }
  function meBubble(ctx,t,st){
    const [x,y]=meScreen(t.cx,t.cy);
    const r=Math.max(2,Math.min(Math.min(t.w,t.h)*meCam.k*.42,meClamp(10+1.1*Math.sqrt(t.score||0),10,24)));
    const counts=t.counts,total=counts.reduce((a,b)=>a+b,0);
    if(r<4.5){ctx.beginPath();ctx.arc(x,y,r,0,Math.PI*2);const worst=mCases.find((k,i)=>counts[i]);ctx.fillStyle=worst?meCol(worst):'#a9b6c2';ctx.fill();meHits.push({type:'terr',t,x,y,r:Math.max(r,4)});return [x,y,r]}
    ctx.beginPath();ctx.arc(x,y,r,0,Math.PI*2);ctx.fillStyle='#fff';ctx.fill();
    meRing(ctx,x,y,r,{counts,total});
    if(r>=11){const img=meImage(meIconKey(t.node)||(t.kind==='group'?'mg':'sub'));const s=Math.min(r*.95,20);if(img.complete&&img.naturalWidth)ctx.drawImage(img,x-s/2,y-s/2,s,s)}
    meHits.push({type:'terr',t,x,y,r});
    return [x,y,r];
  }
  function meChips(nodes){
    const groups=new Map();
    for(const n of nodes){
      const type=meArmType(n.id)==='microsoft.cognitiveservices/accounts/deployments'?'deployment':
        ({project:'project',pe:'private endpoint',apim:'gateway'})[meIconKey(n)]||meTypeName(n);
      if(!groups.has(type))groups.set(type,[]);
      groups.get(type).push(n);
    }
    return [...groups].map(([type,list])=>({label:plural(list.length,type),list})).sort((a,b)=>b.list.length-a.list.length);
  }
  function meScene(M,styles,selected,marked,lens){
    const area=M.bounds,k=meCam.k,tiles=[],mini=[],heads=[],points=new Map(),ports=new Map(),groups=new Map();
    const stage=meCanvas.getBoundingClientRect();
    for(const el of $('me-stage').querySelectorAll('[data-port]')){
      const box=el.getBoundingClientRect(),side=el.dataset.side;
      const y=box.top+box.height/2-stage.top;
      if(side!=='top'&&(y<area.y-16||y>area.y+area.h))continue;
      ports.set(el.dataset.port,{x:side==='left'?area.x+area.w+20:side==='right'?area.x-35:box.left+box.width/2-stage.left,
        y:side==='top'?box.bottom-stage.top:y});
    }
    const title=(t,x,y,w,height)=>{const a={t,x,y,w,height};heads.push(a);return a};
    for(const t of M.leaves){
      const [left,top]=meScreen(t.x,t.y),width=t.w*k,height=t.h*k;
      if(left+width<=area.x||top+height<=area.y||left>=area.x+area.w||top>=area.y+area.h)continue;
      if(width<152||height<140){
        mini.push(t);
        const [x,y]=meScreen(t.cx,t.cy);points.set(t,{x,y});
        continue;
      }
      const g=t.parent,groupName=g&&(g!==M.roots[0]||M.roots.length!==1)?g:null;
      const margin=width>230?10:6,header=groupName?22:0;
      const box={t,x:left+margin,y:top+header+9,w:width-2*margin,h:height-header-14,items:[],chips:[]};
      const {x,y,w,h}=box;
      if(groupName){
        const key=t.row+':'+g.node.i;
        if(!groups.has(key))groups.set(key,title(g,x,top+1,w,19));else groups.get(key).w=x+w-groups.get(key).x;
      }
      const room=w-31;
      meCtx.font=meFont(650,12.5);
      box.name=meWrap(meCtx,t.name,room);
      box.headH=box.name.length*14+9;
      const usable=h-box.headH,cols=Math.max(1,Math.floor(w/180)),rows=Math.max(1,Math.floor((usable-19)/90));
      const weight=g=>Number(g.n===selected||g.sats.includes(selected))*32+Number(marked.has(g.n))*8+
        Number(styles.get(M.at.get(g.n))?.on)*4+Number(lens==='net'?mePublic(g.n)||g.sats.some(n=>meIconKey(n)==='pe'):lens==='logs'?g.n.links.some(e=>e.kind==='logs'):false)*2;
      const hubs=selected||marked.size||mFilter(state)||lens==='net'||lens==='logs'?
        t.hubs.map(h=>[h,weight(h)]).sort((a,b)=>b[1]-a[1]).map(a=>a[0]):t.hubs;
      const shown=hubs.slice(0,cols*rows);
      box.more=hubs.length-shown.length;
      const foot=box.more||t.support.length?19:0;
      const rowH=Math.min(124,(usable-foot)/Math.max(1,Math.ceil(shown.length/cols)));
      const base=y+box.headH;
      shown.forEach((hub,i)=>{
        const col=i%cols,row=Math.floor(i/cols),cw=w/Math.min(cols,shown.length-row*cols),xx=x+col*cw,yy=base+row*rowH;
        const it=M.at.get(hub.n),chips=meChips(hub.sats),r=24+Math.min(4,Math.max(0,(rowH-74)*.3),Math.sqrt(meScore(hub.n.fs))*.62);
        const cy=yy+Math.min(Math.max(28,rowH*.37),39),cx=xx+34;
        const cell={it,hub,x:xx,y:yy,cx,cy,r,w:cw,h:rowH,chips};
        box.items.push(cell);points.set(hub.n,{x:cx,y:cy});
        for(const n of hub.sats)points.set(n,{x:cx,y:Math.min(cy+r+16,yy+rowH-4)});
      });
      box.foot=foot;
      box.spare=usable-foot-Math.ceil(shown.length/cols)*rowH;
      points.set(t,{x,y:y+box.headH+Math.min(24,usable/2),right:x+w,top:y,bottom:y+h,center:x+w/2,channel:top+header+3});
      tiles.push(box);
    }
    for(const a of heads)points.set(a.t,{x:a.x,y:a.y+9,right:a.x+a.w,top:a.y,channel:a.y});
    return {ports,tiles,mini,heads,points};
  }
  function meLinks(ctx,scene,edges,alpha,exact=false){
    const M=meModel(),area=M.bounds,{ports,points}=scene,bundles=new Map();
    const target=n=>{
      if(!n)return ports.get('public');
      if(n===mTenant)return ports.get('tenant');
      if(n.id==='/')return ports.get('root');
      if(exact&&points.has(n))return points.get(n);
      const it=M.at.get(n);
      if(it?.role==='idn')return (exact&&ports.get('id'+n.i))||ports.get(it.tier.key);
      if(it?.role==='sink'||it?.hub?.role==='sink')return ports.get('sink'+(it.hub||it).n.i);
      return points.get(meTerrOf(n))||ports.get('group'+n.i);
    };
    const activeTier=meHover?.tier||meExpanded,selection=mFilter(state)?meStyles(state,meMapLens(state.lens)):null;
    for(const e of edges){
      if(e.kind==='grant'&&selection&&!selection.get(M.at.get(e.a))?.on)continue;
      const a=target(e.a),b=target(e.b);
      if(!a||!b)continue;
      const tier=M.at.get(e.a)?.tier;
      let p=a,q=b;
      if(e.kind==='pub'&&b.top!=null)q={x:b.center,y:b.top,top:b.top};
      if(e.kind==='logs'&&a.right!=null)p={x:a.right,y:a.y,channel:a.channel};
      if(a===b){
        if(!['pe','backend','linked'].includes(e.kind)||!b.right)continue;
        p={x:b.center-14,y:b.bottom};q={x:b.center+14,y:b.bottom};
      }
      const id=[p.x,p.y,q.x,q.y,e.kind].join(':');
      if(!bundles.has(id))bundles.set(id,{p,q,e,n:0,confirmed:true,tier,local:a===b});
      const bundle=bundles.get(id);bundle.n++;bundle.confirmed&&=e.confirmed!==false;
    }
    ctx.save();ctx.lineJoin='round';ctx.lineCap='round';
    const totals=new Map(),signals=[];
    for(const {p,q,e,n,confirmed,tier,local} of bundles.values()){
      const color=meEdgeColor(e),active=tier&&tier===activeTier;
      const dx=q.x-p.x,dy=q.y-p.y;
      if(Math.hypot(dx,dy)<3)continue;
      const path=new Path2D();path.moveTo(p.x,p.y);
      if(local)path.bezierCurveTo(p.x,p.y+8,q.x,q.y+8,q.x,q.y);
      else if(!exact&&e.kind==='grant'&&q.channel!=null){
        const lane=area.x-10+M.tiers.indexOf(tier)*2,turn=q.x-5;
        path.bezierCurveTo(lane,p.y,lane,q.channel,lane+6,q.channel);
        path.lineTo(turn,q.channel);path.lineTo(turn,q.y);path.lineTo(q.x,q.y);
      }else if(!exact&&e.kind==='logs'&&p.channel!=null){
        const lane=area.x+area.w+6;
        path.lineTo(p.x+4,p.y);path.lineTo(p.x+4,p.channel+2);path.lineTo(lane,p.channel+2);
        path.bezierCurveTo(lane+5,p.channel,lane,q.y,q.x,q.y);
      }else if(!exact&&e.kind==='logs'&&p===ports.get('tenant')){
        const lane=area.x+area.w+10;
        path.lineTo(p.x,area.y-5);path.lineTo(lane,area.y-5);path.lineTo(lane,q.y);path.lineTo(q.x,q.y);
      }else if(!exact&&e.kind==='pub'&&q.top!=null){
        const lane=q.x<area.x+area.w/2?area.x-3:area.x+area.w+3;
        path.lineTo(p.x,area.y-2);path.lineTo(lane,area.y-2);
        path.lineTo(lane,q.y-7);path.lineTo(q.x,q.y-7);path.lineTo(q.x,q.y);
      }else{
        const ax=e.kind==='pub'?p.x:p.x+dx*.45,ay=e.kind==='pub'?p.y+dy*.45:p.y;
        const bx=e.kind==='pub'?q.x:q.x-dx*.45,by=e.kind==='pub'?q.y-dy*.45:q.y;
        path.bezierCurveTo(ax,ay,bx,by,q.x,q.y);
        if(exact&&confirmed)signals.push(`M${p.x} ${p.y} C${ax} ${ay} ${bx} ${by} ${q.x} ${q.y}`);
      }
      ctx.globalAlpha=active&&!exact ? .95 : activeTier&&!exact&&e.kind==='grant' ? .12 : alpha;
      ctx.strokeStyle=color;ctx.lineWidth=(exact||active?1.65:.88)+Math.min(1.1,Math.log2(n)*.23);
      ctx.setLineDash(confirmed?[]:[4,3]);ctx.stroke(path);ctx.setLineDash([]);
      const endpoint=e.kind==='logs'?p:q;
      if(!local&&!exact){
        ctx.beginPath();ctx.arc(endpoint.x,endpoint.y,2.8,0,2*Math.PI);ctx.fillStyle=color;ctx.fill();
      }
      if(!exact&&e.kind==='grant'&&meMapLens(state.lens)==='people')totals.set(p,(totals.get(p)||0)+n);
    }
    for(const [p,n] of totals){
      const label=mFmt(n);ctx.font=meFont(650,11);const width=ctx.measureText(label).width+6;
      if(p.x+width>=area.x)continue;
      ctx.globalAlpha=1;ctx.fillStyle='#e2f2fa';ctx.beginPath();ctx.roundRect(p.x,p.y-9,width,18,5);ctx.fill();
      ctx.textBaseline='middle';ctx.textAlign='left';ctx.fillStyle='#075a79';ctx.fillText(label,p.x+3,p.y);
    }
    ctx.restore();
    return signals;
  }
  let meTight;
  let meExpanded=null,meRailOverride=null,meChoice=-1;
  const meClosed=s=>meRailOverride??(s.me==null&&s.mp==null&&meTight.matches);
  const meBadge=(ctx,x,y,g)=>{
    ctx.beginPath();ctx.arc(x,y,7.5,0,Math.PI*2);ctx.fillStyle='#122435';ctx.fill();
    ctx.save();ctx.translate(x-5.6,y-5.6);ctx.scale(.47,.47);ctx.strokeStyle='#fff';ctx.lineWidth=2.4;ctx.lineCap='round';ctx.lineJoin='round';ctx.stroke(new Path2D(g[3]));ctx.restore();
  };
  function meDraw(){
    if(!meCanvas?.isConnected||!meCam)return;
    const ctx=meCtx,M=meModel(),s=state,lens=meMapLens(s.lens),area=M.bounds;
    const styles=meStyles(s,lens),old=meLensT<1?meStyleOld:null,ease=1-(1-meLensT)**3;
    const selected=mNodes[s.me],focus=meHover?.n||selected,near=focus?new Set([focus,...meNeighbors(focus)]):null;
    const prio=s.mp!=null?PRIO.items.find(p=>p.rank===s.mp):null;
    const marked=new Set(prio?prio.fs.filter(f=>mMatch(s,f)).map(mSource):[]);
    const scene=meScene(M,styles,selected,marked,lens);
    ctx.clearRect(0,0,meSize.w,meSize.h);meHits=[];
    const base=focus||meHover?.role==='anchor' ? .14 : lens==='risk' ? .43 : .75;
    if(old)meLinks(ctx,scene,meLensEdges(meMapLens(meLens0)),base*(1-ease));
    meLinks(ctx,scene,meLensEdges(lens),base*ease);
    const clip=()=>{ctx.save();ctx.beginPath();ctx.rect(area.x,area.y,area.w,area.h);ctx.clip()};
    const text=(s,x,y,font,color='#172a3a')=>{ctx.textAlign='left';ctx.textBaseline='middle';ctx.font=font;ctx.fillStyle=color;ctx.fillText(s,x,y)};
    const rect=(x,y,w,h,c,r=0)=>{ctx.fillStyle=c;ctx.beginPath();ctx.roundRect(x,y,w,h,r);ctx.fill()};
    const icon=(key,x,y,size)=>{const img=meImage(key);if(img.complete&&img.naturalWidth)ctx.drawImage(img,x,y,size,size)};
    const hit=(obj,x,y,w,h)=>{
      if(x+w<area.x||x>area.x+area.w||y+h<area.y||y>area.y+area.h)return;
      meHits.push({...obj,x1:x,y1:y,x2:x+w,y2:y+h});
    };
    clip();
    for(const t of scene.mini)meBubble(ctx,t);
    for(const {t,x,y,w,height} of scene.heads){
      rect(x,y,w,height,'#e4eef5',4);icon('mg',x+5,y+2,15);
      ctx.font=meFont(650,12);
      text(meWrap(ctx,t.name,w-30,1)[0],x+25,y+height/2,ctx.font);
      hit({type:'head',t},x,y,w,height);
    }
    for(const box of scene.tiles){
      const {t,x,y,w,h,headH,name,items,more,foot}=box;
      const strong=t.node===focus||t.members.some(n=>n===focus||marked.has(n));
      rect(x,y,w,h,strong?'#5f99b9':'#c8d9e4',5);
      rect(x+1,y+1,w-2,h-2,'#fff',4);
      rect(x+1,y+1,w-2,headH-1,strong?'#e6f4fb':'#edf3f7',3);
      if(t.node)icon('sub',x+6,y+(headH-16)/2,16);
      name.forEach((v,i)=>text(v,x+24,y+headH/2+(i-(name.length-1)/2)*14,meFont(650,12.5)));
      meStrip(ctx,x+5,y+headH-1,w-10,t.counts,2.5);
      hit({type:'head',t},x,y,w,headH);
      if(!items.length){
        const label=inventoryUnknownFor(t.node?.sub)?'Workload count unknown':t.members.length?plural(t.members.length,'supporting resource'):t.sinks?plural(t.sinks,'log destination'):'No workload in inventory';
        ctx.font=meFont(500,12);meWrap(ctx,label,w-16).forEach((v,i)=>text(v,x+9,y+headH+21+i*15,ctx.font,'#476172'));
      }
      if(foot){
        const a=more?`+${more} workload${more===1?'':'s'}`:'',b=t.support.length?`${t.support.length} supporting`:'';
        const label=[a,b].filter(Boolean).join(' · ');
        ctx.font=meFont(600,11.5);
        text(ctx.measureText(label).width<=w-24?label:`${more+t.support.length} more resources`,x+9,y+h-11,ctx.font,'#075a79');
        text('›',x+w-14,y+h-12,meFont(650,16),'#075a79');
        const visible=new Set(items.map(cell=>cell.hub));
        hit({type:'more',t,list:t.hubs.filter(g=>!visible.has(g)).map(g=>g.n).concat(t.support),label:t.name},x,y+h-foot,w,foot);
      }
      if(box.spare>=23&&t.support.length){
        const lineH=25,limit=Math.min(t.support.length,Math.floor(box.spare/lineH));
        t.support.slice(0,limit).forEach((n,i)=>{
          const py=y+h-foot-(limit-i)*lineH+lineH/2;
          icon(meIconKey(n),x+10,py-8,16);
          ctx.font=meFont(500,12);text(meWrap(ctx,n.name,w-45,1)[0],x+32,py,ctx.font);
          hit({type:'node',it:M.at.get(n)},x+5,py-11,w-10,22);
        });
      }
    }
    ctx.restore();
    const signals=focus?meLinks(ctx,scene,meExact(focus),.85,true):
      meHover?.role==='anchor'?meLinks(ctx,scene,M.edges.pub,.88,true):[];
    $('me-signals').innerHTML=signals.map(d=>`<i style="offset-path:path('${d}')"></i>`).join('');
    clip();
    for(const box of scene.tiles)for(const cell of box.items){
      const {it,hub,x,y,cx,cy,r,w,h,chips}=cell,n=it.n,st=styles.get(it);
      const active=n===focus||marked.has(n),faded=near&&!near.has(n)||!st.on;
      const flags=meGlyphs.filter(g=>g[1](n));
      meDisc(ctx,it,cx,cy,r,faded?null:st,faded?null:old?.get(it),ease,false);
      if(active){
        ctx.beginPath();ctx.arc(cx,cy,r+4,0,2*Math.PI);
        ctx.strokeStyle='#075a79';ctx.lineWidth=1.6;ctx.stroke();
      }
      const tx=x+69,rw=w-74;
      ctx.font=meFont(650,12);
      const lines=meWrap(ctx,n.name,rw),titleY=cy-(lines.length===2?14:7);
      if(focus)rect(tx-1,titleY-7,rw+1,14*(lines.length+1),'#fff',2);
      lines.forEach((v,i)=>text(v,tx,titleY+i*14,meFont(650,12),faded?'#536b7c':'#0e2636'));
      ctx.font=meFont(450,11);
      const short=({apim:'API Management',ml:'Azure ML'})[meIconKey(n)]||meTypeName(n);
      text(meWrap(ctx,short,rw,1)[0],tx,titleY+lines.length*14,ctx.font,'#486071');
      flags.forEach((g,i)=>meBadge(ctx,cx+(i-(flags.length-1)/2)*16,cy+r,g));
      const below=cy+r+9,room=y+h-below;
      hit({type:'node',it},x+2,y+1,w-4,Math.min(h,below-y));
      if(chips.length&&room>=10){
        let xx=x+6,yy=below;const rows=Math.floor((room+2)/18)||1;
        ctx.font=meFont(600,11);
        for(let j=0;j<chips.length;j++){
          const chip=chips[j],rest=chips.slice(j),all=rest.flatMap(c=>c.list);
          const label=meCam.k>1.5&&chip.list.length===1&&ctx.measureText(chip.list[0].name).width<w-28?chip.list[0].name:chip.label;
          let size=ctx.measureText(label).width+10;
          if(xx+size>x+w-5&&yy+18<below+rows*18){xx=x+6;yy+=18}
          const spill=xx+size+(j<chips.length-1&&yy+18>=below+rows*18?31:0)>x+w-4;
          const txt=spill?(j?`+${all.length}`:`${all.length} linked`):label;
          size=ctx.measureText(txt).width+10;
          if(xx+size>x+w-3)break;
          const link=chip.list.some(s=>s.links.some(e=>e.kind==='pe'&&e.b===n));
          rect(xx,yy,size,16,link&&lens==='net'?'#cceae7':'#e8f3f9',4);text(txt,xx+5,yy+8,ctx.font,'#075a79');
          hit({type:'more',t:box.t,list:spill?all:chip.list,label:`${n.name} · ${spill?'Linked resources':chip.label}`},xx,yy,size,16);
          xx+=size+4;
          if(spill)break;
        }
      }
    }
    ctx.restore();
    if(meChoice>=0&&meChoice<meHits.length){
      const a=meHits[meChoice];
      ctx.strokeStyle='#075a79';ctx.lineWidth=2;
      if(a.r)ctx.strokeRect(a.x-a.r,a.y-a.r,2*a.r,2*a.r);
      else ctx.strokeRect(a.x1,a.y1,a.x2-a.x1,a.y2-a.y1);
    }
  }
  function meKick(){
    if(meRaf||!meCanvas?.isConnected)return;
    meRaf=requestAnimationFrame(meTick);
  }
  function meTick(now){
    meRaf=0;
    const dt=meLast?Math.min(64,now-meLast):0;meLast=now;
    const busy=mxBusy();
    let active=false;
    if(!busy){
      if(meLensT<1){meLensT=Math.min(1,meLensT+dt/420);active=true}
      if(meTween){
        meTween.t+=dt;const u=meClamp(meTween.t/meTween.d,0,1),e=u<.5?4*u*u*u:1-Math.pow(-2*u+2,3)/2;
        const {from:a,to:b}=meTween,lk=Math.log(a.k)+(Math.log(b.k)-Math.log(a.k))*e,kk=Math.exp(lk);
        const ca=[a.x+meSize.w/2/a.k,a.y+meSize.h/2/a.k],cb=[b.x+meSize.w/2/b.k,b.y+meSize.h/2/b.k];
        const cx=ca[0]+(cb[0]-ca[0])*e,cy=ca[1]+(cb[1]-ca[1])*e;
        meCam={k:kk,x:cx-meSize.w/2/kk,y:cy-meSize.h/2/kk};
        if(u>=1)meTween=null;else active=true;
      }
    }
    meDraw();
    if(active&&!busy)meKick();else meLast=0;
  }
  function meFly(cam,d=800){
    if(mQuiet.matches||mxPaused){meTween=null;meCam=cam;meDraw();return}
    meTween={from:{...meCam},to:cam,t:0,d};meKick();
  }
  function meRationale(){
    const M=meModel(),root=M.roots.length===1&&M.roots[0].kind==='group'?M.roots[0].node:null;
    return `<button data-m="pick-${mTenant.i}" data-port="tenant" data-side="top" title="${esc(mTenant.name)} · Microsoft Entra ID">${meGlyph(mTenant)}<b>${esc(mTenant.name)}</b></button>
      ${root?`<span>›</span><button data-m="pick-${root.i}" data-port="group${root.i}" data-side="top" title="${esc(root.name)} · Management group">${meGlyph(root)}<b>${esc(root.name)}</b></button>`:''}
      ${mLookup('/')&&state.lens==='people'?`<span>·</span><button data-m="pick-${mLookup('/').i}" data-port="root" data-side="top" title="Assignments at Azure root scope /">Root /</button>`:''}`;
  }

  function meSideBands(s){
    const M=meModel(),dir=mFilter(s)?new Set(mSelection(s).directory):null;
    const tiers=M.tiers.map((tier,i)=>{
      const visible=dir?tier.list.filter(n=>dir.has(n)):tier.list;
      tier.visible=visible;
      if(!visible.length)return '';
      const counts=mCases.map(()=>0);
      for(const n of visible)for(const f of n.fs)if(mMatch(s,f))counts[mCases.indexOf(f.status)]++;
      const desc=counts.map((v,j)=>v?mNames(mCases[j],v):'').filter(Boolean).join(', ')||'No direct findings';
      const assignments=visible.reduce((n,v)=>n+(v.review?.assignments?.length||0),0);
      return `<section class="me-tier"><button data-m="tier-${i}" id="me-tier-${i}" data-tier="${i}" data-port="${tier.key}" data-side="right" aria-expanded="false" aria-controls="me-roster" title="${esc(tier.label+' · '+desc)}">
        <span class="me-tier-head"><b>${mFmt(visible.length)}</b>${tier.lines[0]}${mIcon('next')}</span>
        <span class="me-bar" role="img" aria-label="${esc(desc)}">${counts.map((v,j)=>v?`<i style="flex:${v};background:var(${mStatuses[mCases[j]][1]})"></i>`:'').join('')}</span>
        <small>${assignments?s.lens==='people'?'Assignments by scope →':plural(assignments,'assignment'):'Finding subjects only'}</small></button>
        ${visible.slice(0,Math.max(2,Math.floor(6/M.tiers.length))).map(n=>meNameButton(n)).join('')}</section>`;
    }).join('');
    const total=M.tiers.reduce((v,t)=>v+t.visible.length,0);
    const sinks=M.sinks.map(n=>{
      const it=M.at.get(n),routes=it.routes;
      const rule=meArmType(n.id)==='microsoft.eventhub/namespaces/authorizationrules';
      const label=rule?n.id.split('/').at(-3):n.name;
      const service=rule?'Event Hubs':({law:'Log Analytics',storage:'Storage'})[meIconKey(n)]||meTypeName(n);
      const glyph=rule?{az:AZ_ICONS.types['microsoft.eventhub/namespaces']}:n;
      const count=plural(routes.length,'route');
      return `<button class="me-sink" data-port="sink${n.i}" data-side="left" data-peer="${n.i}" data-m="pick-${n.i}" title="${esc([label,service,rule?n.name:null,count,n.id].filter(Boolean).join(' · '))}">
        ${meGlyph(glyph)}<span><b>${esc(label)}</b>${rule?`<span>${esc(n.name)}</span>`:''}<small>${esc(service)} · ${esc(count)}</small></span></button>`;
    }).join('');
    const note=total?'<p class="me-tier-note">Each identity appears once, by strongest assignment state. Totals include all its assignments, not just standing ones.</p>':'';
    return `<aside class="me-people" aria-label="Identity tiers"><h3>Identities <b>${mFmt(total)}</b></h3><div id="me-tiers">${note}${tiers||'No matching identities'}</div><div id="me-roster" hidden></div></aside>
      <div id="me-field"></div>
      <aside class="me-dests" aria-label="Log destinations"><h3>Log destinations <b>${mFmt(M.sinks.length)}</b></h3><div id="me-sinks">${sinks||'None recorded'}</div></aside>`;
  }
  const meNameButton=(n,attrs='')=>`<button class="me-person" data-peer="${n.i}" data-m="pick-${n.i}" ${attrs} title="${esc(n.name+' · '+meTypeName(n))}">${meGlyph(n)}<span>${esc(n.name)}</span></button>`;
  function meShowTier(tier,focus=true){
    const M=meModel(),panel=$('me-roster'),rows=$('me-tiers'),previous=meExpanded;
    meExpanded=tier?.visible.length?tier:null;meHover=null;
    rows.hidden=!!meExpanded;panel.hidden=!meExpanded;panel.innerHTML='';
    for(const b of rows.querySelectorAll('[data-tier]'))b.setAttribute('aria-expanded',M.tiers[b.dataset.tier]===meExpanded);
    if(!meExpanded){
      if(previous&&focus)$('me-tier-'+M.tiers.indexOf(previous))?.focus();
      meDraw();return;
    }
    const list=tier.visible,rowH=52;
    panel.innerHTML=`<button data-m="tiers" data-port="${tier.key}" data-side="right">${mIcon('prev')} ${tier.lines[0]} (${mFmt(list.length)})</button>
      <div id="me-scroll" role="listbox" tabindex="0" aria-label="${esc(tier.label)}"><div style="height:${list.length*rowH}px"></div></div>`;
    const el=$('me-scroll');let current=Math.max(0,list.indexOf(mNodes[state.me]));
    function render(){
      const from=Math.max(0,Math.floor(el.scrollTop/rowH)-2),to=Math.min(list.length,Math.ceil((el.scrollTop+el.clientHeight)/rowH)+2);
      el.firstElementChild.innerHTML=list.slice(from,to).map((n,i)=>meNameButton(n,`tabindex="-1" role="option" id="me-opt${from+i}" aria-setsize="${list.length}" aria-posinset="${from+i+1}" aria-selected="${n.i===state.me}" data-port="id${n.i}" data-side="right" style="top:${(from+i)*rowH}px;height:${rowH}px"`)).join('');
      if(current>=from&&current<to){el.setAttribute('aria-activedescendant','me-opt'+current);$('me-opt'+current).classList.add('me-current')}else el.removeAttribute('aria-activedescendant');
      meDraw();
    }
    function jump(i){
      current=meClamp(i,0,list.length-1);
      if(current*rowH<el.scrollTop)el.scrollTop=current*rowH;
      else if((current+1)*rowH>el.scrollTop+el.clientHeight)el.scrollTop=(current+1)*rowH-el.clientHeight;
      render();
    }
    el.onscroll=render;
    el.onkeydown=e=>{
      const next={Home:0,End:list.length-1,ArrowUp:current-1,ArrowDown:current+1}[e.key];
      if(next!=null){e.preventDefault();jump(next);meHover=M.at.get(list[current]);meDraw()}
      if(e.key==='Enter'||e.key===' '){e.preventDefault();$('me-opt'+current)?.click()}
      if(e.key==='Escape'){e.stopPropagation();meShowTier(null)}
    };
    jump(current);if(focus)el.focus();
  }
  let meRosterItems;
  function meRoster(title,list){
    const visible=mFilter(state)?new Set(mSelection(state).directory):null;
    meRosterItems=uniq(list).filter(n=>!visible||visible.has(n));
    return `<h3 class="me-h3">${esc(title)} · ${mFmt(meRosterItems.length)}</h3><div id="me-resources"></div>`;
  }
  let meList=null;
  function meRail(s){
    if(meList&&meList.key!==mSelection(s).key)meList=null;
    if(meList)return `<div class="me-railhead"><button data-m="me-close" id="me-list-back">${mIcon('prev')} Fix first</button></div>${meRoster(meList.label,meList.list)}`;
    const n=s.me!=null?mNodes[s.me]:null;
    if(n)return meCard(s,n);
    const items=PRIO.items.filter(p=>p.fs.some(f=>mMatch(s,f)));
    const chosen=s.mp!=null?items.find(p=>p.rank===s.mp):null;
    const lensNote=s.lens==='people'?`<section class="me-def"><h3>Assignment states</h3><dl>${Object.values(meStates).map(([a,b])=>`<dt>${a}</dt><dd>${b}</dd>`).join('')}</dl>
      <p>Tiers use the strongest state across an identity’s assignments. ${mButton('roles','Assignment register'+mIcon('next'),'Open the assignment register','ghost')}</p></section>`:'';
    if(chosen){
      const fs=chosen.fs.filter(f=>mMatch(s,f)),subjects=uniq(fs.map(mSource));
      return `<div class="me-railhead"><button data-m="prio-clear">${mIcon('prev')}Fix first</button></div>
        <article class="me-prio-card"><span class="me-rank">${chosen.rank}</span><h2>${esc(chosen.control)}</h2>
        <div class="me-sev">${esc(SEV_LABEL[chosen.severity]||chosen.severity)} · ${plural(subjects.length,'subject')} · ${plural(fs.length,'finding')}</div>
        <p>${pathText(pluralize(chosen.action))}</p>
        ${mFindingLink(fs,`Priority ${chosen.rank} · ${chosen.control}`,'Open in Findings')}</article>
        ${meRoster('Subjects',subjects)}${lensNote}`;
    }
    const page=mPage(items.length,s.page,7);
    return `<div class="me-railhead"><h2>Fix first</h2><span>Scanner priority order · ${plural(items.length,'priority','priorities')}</span></div>
      <ol class="me-prio">${items.slice(page.from,page.to).map(p=>{
        const subjects=uniq(p.fs.filter(f=>mMatch(s,f)).map(mSource));
        return `<li><button data-m="prio-${p.rank}" id="me-p${p.rank}"><span class="me-rank" data-band="${esc(p.band||'')}">${p.rank}</span><span class="me-pt"><b>${esc(p.control)}</b>
          <small>${esc(SEV_LABEL[p.severity]||p.severity)} · ${subjects.slice(0,2).map(x=>esc(x.name)).join(', ')}${subjects.length>2?` +${mFmt(subjects.length-2)}`:''}</small>
          <span>${esc(p.action)}</span></span></button></li>`}).join('')||'<li class="m-muted">No priority matches the filters.</li>'}</ol>${mPager('page',page)}${lensNote}`;
  }
  function meCard(s,n){
    const it=meModel().at.get(n),linked=it?.h?.sats||meTerrOf(n)?.node===n&&meTerrOf(n).members;
    const fs=n.fs.filter(f=>mMatch(s,f)).sort(mxOrder),f=fs[0],g=f&&gd(f);
    const sub=n.kind==='res'||n.kind==='dest'||n.kind==='scope'?mByKey.get(mSub(n.sub)):null;
    const glyphs=meGlyphs.filter(([,test])=>test(n));
    const roles=n.review?.assignments||[];
    const byState=new Map();for(const a of roles)byState.set(a.pim_state||'not-recorded',(byState.get(a.pim_state||'not-recorded')||0)+1);
    const own=n.links.filter(e=>e.kind!=='scope');
    const kinds=[['grant','role assignment'],['pe','private endpoint link'],['logs','diagnostic route'],['backend','gateway backend reference'],['linked','linked resource']]
      .map(([k,w])=>{const xs=own.filter(e=>e.kind===k);return xs.length?`${plural(xs.length,w)}${xs.some(e=>!e.confirmed)?` (${xs.filter(e=>!e.confirmed).length} not confirmed)`:''}`:''}).filter(Boolean);
    return `<div class="me-railhead"><button data-m="me-close">${mIcon('prev')}Fix first</button></div>
      <article class="me-card"><div class="me-id">${meGlyph(n,'me-big')}<div><h2 id="me-title" tabindex="-1">${esc(n.name)}</h2><span>${esc(meTypeName(n))}${sub?' · '+esc(sub.name):''}</span></div></div>
      <div class="me-counts">${mCounts(n.fs.filter(f=>mMatch(s,f))).map(([k,v])=>`<span>${gl(mStatuses[k][2])}${mStatuses[k][0]} <b>${mFmt(v)}</b></span>`).join('')||'<span>No direct findings</span>'}</div>
      ${glyphs.length?`<ul class="me-flags">${glyphs.map(([k,,label])=>`<li><i data-g="${k}"></i>${label}</li>`).join('')}</ul>`:''}
      ${n.kind==='identity'?`<div class="me-roles"><h3>${esc(meTiers.find(t=>t[0]===meTier(n))[1])}</h3>${[...byState].map(([k,v])=>`<p><b>${mFmt(v)} ${esc(meStates[k]?.[0]||'State not recorded')}</b> — ${esc(meStates[k]?.[1]||'No assignment state recorded.')}</p>`).join('')}<small>Permission does not establish use.</small></div>`:''}
      ${kinds.length?`<p class="me-conn">${kinds.join(' · ')}</p>`:''}
      ${n.inv?.hosted_application?`<p class="me-conn">${esc(n.inv.classification)} · ${esc(n.inv.hosted_application.ingress)}</p>`:''}
      ${own.filter(e=>e.a===n&&(n.inv?.hosted_application||e.b.inv?.hosted_application)).map(e=>`<p class="me-conn">${esc(e.label)}: ${esc(e.b.name)}</p>`).join('')}
      ${f?`<div class="me-top"><div class="mx-result">${gl(mStatuses[f.status][2])}${esc(g.customer_status_label||mStatuses[f.status][0])}<span>#${f._no}${f.priority_number?' · Priority '+f.priority_number:''}</span></div><h3>${esc(f.control)}</h3>
        <dl><dt>${({FAIL:'What’s missing',UNKNOWN:'Could not verify',REVIEW:'What to verify'})[f.status]||'Result'}</dt><dd>${pathText(pluralize(g.customer_missing_summary||g.concrete_result||f.title))}</dd>
        ${g.customer_short_action?`<dt>Next step</dt><dd>${pathText(pluralize(g.customer_short_action))}</dd>`:''}</dl></div>`:''}
      <div class="me-foot">${mButton('me-explore','Explore neighborhood'+mIcon('next'),'Explore '+n.name,'')}${f?`<a class="m-fl" href="${esc(evHref(f,{f:{ids:idsOf(fs),label:n.name}}))}">Evidence #${f._no}</a>`:''}${fs.length>1?mFindingLink(fs,n.name,`All ${mFmt(fs.length)}`):''}</div>
      ${linked?.length?meRoster(it?.h?'Linked resources':'Resources',linked):''}
      ${identifier(n.ref)}</article>`;
  }
  function meKey(){
    const M=meModel(),keys=new Map();
    for(const it of M.items)if(it.n){const k=meIconKey(it.n)||'';if(!keys.has(k))keys.set(k,it.n)}
    for(const t of M.terrs)if(t.node&&!keys.has('sub'))keys.set('sub',t.node);
    if(M.gT.size)keys.set('mg',[...M.gT.keys()][0]);
    if(M.sinks.some(n=>meArmType(n.id)==='microsoft.eventhub/namespaces/authorizationrules'))keys.set('eventhub',{az:'eventhub'});
    const rows=[...keys].sort((a,b)=>(a[0]?0:1)-(b[0]?0:1)||meTypeName(a[1]).localeCompare(meTypeName(b[1]))).map(([k,n])=>`<li>${meGlyph(n)}<span>${esc(k?AZ_ICONS.names[k]:'Unmapped type (exact type shown on the item)')}</span></li>`).join('');
    return `<details class="me-icons"><summary>Icon key (${keys.size})</summary><div class="me-pop"><ul>${rows}</ul><p>Microsoft Azure and Entra icons, unaltered (Azure Public Service Icons V25; Entra Oct 2023 for the tenant). The dashed square is an AIxSec glyph for types without an official icon.</p></div></details>`;
  }
  const meViewToggle=list=>`<span class="me-view"><span role="group" aria-label="View">${[['map','mesh','Map',!list],['list','list','List',list]].map(([k,icon,t,on])=>`<button type="button" class="me-tog" data-m="view-${k}" id="me-view-${k}" aria-pressed="${on}">${mIcon(icon)}${t}</button>`).join('')}</span><button data-m="directory">${mIcon('search')}Browse all</button></span>`;
  function meEstate(s){
    const lens=meMapLens(s.lens);
    const M=meModel();
    return `<div id="mesh" class="me-estate">${mFilterBar(s)}
      <nav class="mx-nav me-lenses" aria-label="Color and link the map by">${Object.entries(meLenses).map(([k,t])=>`<button id="mx-${k}" data-m="lens-${k}" aria-pressed="${lens===k}">${t}</button>`).join('')}
        <span class="me-note">${esc(meLensNote[lens])}</span>
        ${meViewToggle(false)}</nav>
      <div class="me-body"><div class="me-stage" id="me-stage">
        <canvas id="me-canvas" tabindex="0" role="img" aria-describedby="me-help" aria-label="${esc(`Estate map: ${plural(mSubs.length,'subscription')}, ${unknownResources?'workload count unknown':plural(M.hubs.length,'workload')}, ${plural(M.tiers.reduce((a,t)=>a+t.list.length,0),'identity','identities')}, ${plural(M.sinks.length,'log destination')}. Use the Fix first list, Browse all or List view to reach every item.`)}"></canvas>
        <div id="me-signals" aria-hidden="true"></div><div class="me-barline">
          <div class="me-caption" id="me-caption">${meRationale()}</div>
          ${M.anchor?`<button id="me-public" data-port="public" data-side="top" data-m="lens-net" title="Public network access enabled in configuration, not observed traffic"><i data-g="pub"></i> Public access enabled · ${mFmt(M.exposed.length)}</button>`:''}
          <div class="me-zoom">${mButton('zoom-in','+','Zoom in','ghost')}${mButton('zoom-out','−','Zoom out','ghost')}${mButton('zoom-fit','Fit','Fit the whole estate','ghost')}</div>
        </div>
        ${meSideBands(s)}
        <div class="me-tip" id="me-tip" hidden></div>
        <p id="me-help" class="sr">Use arrows to browse, Enter to open, Shift and arrows to pan, plus and minus to zoom, zero to fit. Double-click a workload to explore its neighborhood. Bars show the mix of finding statuses.</p>
        <div class="me-legend"><span><i class="me-r"></i>Finding mix</span><span><i class="me-s"></i>Weighted findings</span>
          ${meGlyphs.map(([k,,label,,short])=>`<span title="${esc(label)}"><i data-g="${k}"></i>${short}</span>`).join('')}<span><i class="me-l"></i>Confirmed</span><span><i class="me-l me-d"></i>Not confirmed</span>${meKey()}</div>
      </div><aside class="me-rail${meClosed(s)?' me-shut':''}" aria-label="Fix first and selection">
      <button id="me-fold" data-m="fold" aria-expanded="${!meClosed(s)}" aria-controls="me-content" title="${meClosed(s)?'Expand':'Collapse'} Fix first">${mIcon(meClosed(s)?'prev':'next')}<span>Fix first</span></button>
      <div id="me-content" ${meClosed(s)?'hidden':''}>${meRail(s)}</div></aside></div>
      <div class="sr" id="m-live" role="status"></div></div>`;
  }
  function meMount(s){
    const stage=$('me-stage');
    if(!stage)return;
    meCanvas=$('me-canvas');meCtx=meCanvas.getContext('2d');
    if($('me-resources'))mRows($('me-resources'),meRosterItems,{label:'Matching subjects',height:50,row:mMemberRow,search:'Filter by name or ID',activate:n=>meAction('pick-'+n.i,s)});
    const lens=meMapLens(s.lens);
    if(meLens0&&meLens0!==lens&&!mQuiet.matches){meStyleOld=meStyles({...s,lens:meLens0},meMapLens(meLens0));meStyleKey='';meLensT=0}else meLensT=1;
    meStyles(s,lens);
    meObs=new ResizeObserver(meResize);meObs.observe(stage);meObs.observe($('me-field'));
    meResize();
    if(meExpanded)meShowTier(meExpanded,false);
    $('me-sinks').onscroll=meDraw;
    $('me-tiers').onscroll=meDraw;
    if(meLensT<1)meKick();
    const sel=s.me!=null?mNodes[s.me]:null;
    if(sel){
      const p=mePoint(sel);
      if(p){const [x,y]=meScreen(p.x,p.y);if(x<20||y<20||x>meSize.w-20||y>meSize.h-20||p.r&&p.r*meCam.k<10)meFly(meFit(meBox([p],140),26,Math.max(meCam.k,1.6)),600)}
    }
    const fk=mSelection(s).key;
    if(meFilterKey!==fk){
      const was=meFilterKey;meFilterKey=fk;
      if(was!==null){
        const pts=mFilter(s)?mSelection(s).directory.map(mePoint).filter(Boolean):[];
        meFly(pts.length?meFit(meBox(pts,90),26,Math.max(meFitK(),1.2)):meFit(),600);
      }
    }
    meWire(stage);
    $('m-live').textContent=`Estate map · ${meLenses[lens]} lens · ${plural(mSelection(s).fs.length,'finding')}`;
  }
  function meUnmount(){
    meObs?.disconnect();meObs=null;cancelAnimationFrame(meRaf);meRaf=0;meLast=0;meTween=null;
    meCanvas=null;meHover=null;meChoice=-1;
  }
  function meHit(sx,sy){
    for(let i=meHits.length-1;i>=0;i--){
      const h=meHits[i];
      if(h.r!=null&&Math.hypot(sx-h.x,sy-h.y)<=h.r+2)return h;
      if(h.x1!=null&&sx>=h.x1&&sx<=h.x2&&sy>=h.y1&&sy<=h.y2)return h;
    }
    return null;
  }
  function meTip(h,sx,sy){
    const tip=$('me-tip');if(!tip)return;
    if(!h){tip.hidden=true;return}
    let html='';
    if(h.type==='node'){
      const n=h.it.n,st=meStyles(state,meMapLens(state.lens)).get(h.it);
      const counts=st?.total?st.counts.map((v,i)=>v?`${mFmt(v)} ${mStatuses[mCases[i]][0].toLowerCase()}`:'').filter(Boolean).join(' · '):'No findings in this lens';
      const sub=meTerrOf(n);
      html=`<div class="me-tid">${meGlyph(n)}<div><b>${esc(n.name)}</b><span>${esc(meTypeName(n))}${sub&&sub.kind==='sub'?' · '+esc(sub.name):''}</span></div></div><p>${counts}</p>${meGlyphs.filter(([,t])=>t(n)).map(([,,l])=>`<p class="me-tflag">${l}</p>`).join('')}`;
      const sats=h.it.h?.sats;
      if(sats?.length)html+=`<p>${meChips(sats).map(g=>esc(g.label)).join(' · ')}</p><p>${sats.slice(0,3).map(x=>esc(x.name)).join(' · ')}${sats.length>3?' · View all on selection':''}</p>`;
    }else if(h.type==='more'){
      html=`<b>${esc(h.label)}</b><p>${h.list.slice(0,4).map(n=>esc(n.name)).join('<br>')}</p><p>Select for all ${mFmt(h.list.length)}</p>`;
    }else if(h.type==='terr'||h.type==='head'){
      const t=h.t,c=t.counts.map((v,i)=>v?`${mFmt(v)} ${mStatuses[mCases[i]][0].toLowerCase()}`:'').filter(Boolean).join(' · ');
      html=`<div class="me-tid">${t.node?meGlyph(t.node):''}<div><b>${esc(t.name)}</b><span>${t.kind==='group'?'Management group':'Subscription'}</span></div></div><p>${c||'No findings'}</p><p>${h.type==='terr'?'Select to zoom in':'Select to inspect this scope'}</p>`;
    }else if(h.type==='tier')html=`<b>${esc(h.tier.label)}</b><p>${plural(h.tier.list.length,'identity','identities')} · zoom in for names</p>`;
    else if(h.type==='anchor')html=`<b>Public network</b><p>${plural(meModel().exposed.length,'service')} with public network access enabled in configuration. Not observed traffic.</p>`;
    tip.innerHTML=html;tip.hidden=false;
    const W=meSize.w;tip.style.left=Math.min(sx+14,W-tip.offsetWidth-8)+'px';tip.style.top=Math.max(8,sy-tip.offsetHeight-12)+'px';
  }
  function meWire(stage){
    const c=meCanvas;
    const peer=el=>el?.closest?.('[data-peer],[data-tier],#me-public');
    const highlight=el=>{
      const h=peer(el),M=meModel();
      const next=!h?null:h.id==='me-public'?M.anchor:h.dataset.tier!=null?{tier:M.tiers[h.dataset.tier]}:M.at.get(mNodes[h.dataset.peer]);
      if(meHover!==next){meHover=next;meDraw()}
    };
    for(const event of ['pointerover','focusin'])stage.addEventListener(event,e=>{if(peer(e.target))highlight(e.target)});
    for(const event of ['pointerout','focusout'])stage.addEventListener(event,e=>{if(peer(e.target)&&peer(e.target)!==peer(e.relatedTarget))highlight(e.relatedTarget)});
    const pos=e=>{const r=c.getBoundingClientRect();return [e.clientX-r.left,e.clientY-r.top]};
    c.onpointerdown=e=>{meChoice=-1;meTween=null;c.setPointerCapture(e.pointerId);meDrag={x:e.clientX,y:e.clientY,cam:{...meCam},moved:false}};
    c.onpointermove=e=>{
      const [sx,sy]=pos(e);
      if(meDrag){
        const dx=e.clientX-meDrag.x,dy=e.clientY-meDrag.y;
        if(Math.abs(dx)+Math.abs(dy)>3)meDrag.moved=true;
        if(meDrag.moved){meTween=null;meCam={...meDrag.cam,x:meDrag.cam.x-dx/meCam.k,y:meDrag.cam.y-dy/meCam.k};meTip(null);meDraw();return}
      }
      const h=meHit(sx,sy);
      const next=h?.type==='node'?h.it:h?.type==='head'&&h.t.node?{n:h.t.node}:null;
      c.style.cursor=h?'pointer':'grab';
      if(next!==meHover){meHover=next;meChoice=-1;meDraw()}
      meTip(h,sx,sy);
    };
    c.onpointerleave=()=>{if(meHover){meHover=null;meDraw()}meTip(null)};
    c.onpointerup=e=>{
      const drag=meDrag;meDrag=null;
      if(drag?.moved)return;
      const [sx,sy]=pos(e),h=meHit(sx,sy);
      meClick(h,sx,sy);
    };
    c.ondblclick=e=>{const [sx,sy]=pos(e),h=meHit(sx,sy);if(h?.type==='node'&&h.it.n)meExplore(h.it.n,sx,sy)};
    c.onwheel=e=>{
      e.preventDefault();meTween=null;
      const [sx,sy]=pos(e);meZoom(Math.exp(-e.deltaY*.0016),sx,sy);
    };
    c.onblur=()=>{meChoice=-1;meHover=null;meTip(null);meDraw()};
    c.onkeydown=e=>{
      const step=60/meCam.k;
      const moves={ArrowLeft:[-step,0],ArrowRight:[step,0],ArrowUp:[0,-step],ArrowDown:[0,step]};
      if(moves[e.key]&&!e.shiftKey&&meHits.length){
        e.preventDefault();
        const dir=Math.sign(moves[e.key][0]||moves[e.key][1]);
        meChoice=meChoice<0?dir>0?0:meHits.length-1:(meChoice+dir+meHits.length)%meHits.length;
        const a=meHits[meChoice];meHover=a.it||null;meDraw();
        meTip(a,a.x??(a.x1+a.x2)/2,a.y??a.y1);$('m-live').textContent=$('me-tip').innerText;
      }
      else if(e.key==='Enter'&&meHits[meChoice]){e.preventDefault();meClick(meHits[meChoice])}
      else if(moves[e.key]){e.preventDefault();meCam={...meCam,x:meCam.x+moves[e.key][0],y:meCam.y+moves[e.key][1]};meDraw()}
      else if(e.key==='+'||e.key==='='){e.preventDefault();meZoom(1.25)}
      else if(e.key==='-'){e.preventDefault();meZoom(.8)}
      else if(e.key==='0'){e.preventDefault();meFly(meFit(),500)}
      else if(e.key==='Escape'&&state.me!=null){e.preventDefault();e.stopPropagation();mRun({...state,me:null},{replace:true,focus:'#me-canvas'})}
    };
  }
  function meZoom(f,sx=meSize.w/2,sy=meSize.h/2){
    meTween=null;
    const fit=meFitK(),k=meClamp(meCam.k*f,fit,Math.max(4,fit*60));
    if(k===fit){meCam=meFit();meDraw();return}
    const [wx,wy]=meWorld(sx,sy);
    meCam={k,x:wx-sx/k,y:wy-sy/k};meDraw();
  }
  function meClick(h,sx,sy){
    meList=null;
    if(!h){if(state.me!=null||state.mp!=null)mRun({...state,me:null,mp:null,page:null},{replace:true,focus:'#me-canvas'});return}
    if(h.type==='terr'){meFly(meFit({x:h.t.x,y:h.t.y,w:h.t.w,h:h.t.h},34),650);return}
    meRailOverride=false;
    if(h.type==='more'){
      meList={...h,key:mSelection(state).key};
      mRun({...state,me:null,mp:null,roster:null},{replace:true,focus:'#me-list-back'});return;
    }
    if(h.type==='anchor'){mRun({...state,lens:'net',me:null,mp:null},{replace:true,focus:'#mx-net'});meLens0=meMapLens(state.lens);return}
    if(h.type==='head'&&h.t.node){mRun({...state,me:h.t.node.i,mp:null,page:null,roster:null},{replace:true,focus:'#me-title'});return}
    if(h.type==='node'&&h.it.n)mRun({...state,me:h.it.n.i,mp:null,page:null,roster:null},{replace:true,focus:'#me-title'});
  }
  function meExplore(n,sx,sy){
    mPlace=sx!=null?{x:sx/meSize.w,y:sy/meSize.h}:null;
    mMove(n);
  }
  function meAction(k,s){
    if(k==='reset'||k==='homeAll'){meCam=null;meFilterKey=null;meRailOverride=null;meList=null;meExpanded=null;return false}
    if(!$('me-stage'))return k==='view-map'?(mRun({...s,list:false,lens:meMapLens(s.lens),a1:null,a2:null,a3:null,a4:null},{replace:true,focus:'#mx-'+meMapLens(s.lens)}),true):false;
    const [type,a]=k.split('-');
    if(k==='fold'){
      meRailOverride=!meClosed(s);
      mRun(s,{replace:true,focus:'#me-fold'});return true;
    }
    if(type==='tier'||k==='tiers'){meShowTier(meModel().tiers[+a]);return true}
    if(type==='pick'||k==='me-close'||type==='prio'||type==='lens'||type==='view')meList=null;
    if(type==='lens'){meLens0=meMapLens(s.lens);mRun({...s,lens:a},{replace:true,focus:'#mx-'+a});return true}
    if(k==='view-list'){const l=mxHeads[s.lens]?s.lens:'risk';mRun({...s,list:true,lens:l,me:null,mp:null},{replace:true,focus:'#mx-'+l});return true}
    if(k==='view-map')return true;
    if(type==='prio'){
      if(a==='clear'){mRun({...s,mp:null,page:null},{replace:true,focus:'#me-p'+s.mp});return true}
      const p=PRIO.items.find(x=>x.rank===+a);if(!p)return true;
      const pts=uniq(p.fs.filter(f=>mMatch(s,f)).map(mSource)).map(mePoint).filter(Boolean);
      meFly(meFit(meBox(pts,110),26,Math.max(meFitK(),1.3)),650);
      mRun({...s,mp:p.rank,me:null,page:null},{replace:true,focus:'.me-prio-card h2'});return true;
    }
    if(type==='pick'){meRailOverride=false;mRun({...s,me:+a,mp:null,page:null,roster:null},{replace:true,focus:'#me-title'});return true}
    if(k==='me-close'){mRun({...s,me:null,page:null},{replace:true,focus:'#me-canvas'});return true}
    if(k==='me-explore'){const n=mNodes[s.me];if(n){const p=mePoint(n),[x,y]=p?meScreen(p.x,p.y):[null,null];meExplore(n,x,y)}return true}
    if(k==='zoom-in'){meZoom(1.35);return true}
    if(k==='zoom-out'){meZoom(.74);return true}
    if(k==='zoom-fit'){meFly(meFit(),500);return true}
    return false;
  }
