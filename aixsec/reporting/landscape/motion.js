  const mxByFinding=new Map();
  for(const c of mCourses)for(const f of c.route?.fs||[c.f]){
    if(!mxByFinding.has(f))mxByFinding.set(f,[]);
    const matches=mxByFinding.get(f);
    if(!matches.some(t=>t.route===c.route))matches.push(c);
  }
  function mxIdentityPaths(f,routes){
    return [...routes.values()].map(({d,br})=>{
      const route=mRoutes.find(r=>r.identity?.delivery===f&&tenantRouteKey(r.setting,r.dest?.id,r.identity.destinationType)===tenantRouteKey(d.setting_id,d.workspace_id,d.destination_type));
      if(!route)return miniPath(logHeads.map(h=>unknownStop(h,'Not verified')))+detailsGrid(decisionHtml({br},'',true));
      const nodes=route.stops.map(n=>({...n}));
      nodes[0].id=route.setting;nodes[2].id=route.dest?.id;
      return miniPath(nodes)+detailsGrid(decisionHtml({br},'',true));
    }).join('');
  }
  function mxChapters(s){
    const selection=mSelection(s);
    return selection.chapters??=mCourses.filter(t=>mEligible(s,t));
  }
  // One selected finding owns the panel, diagram, evidence link and eligible routes.
  const mxReadings=new WeakMap();
  function mxReading(s){
    if(mxReadings.has(s))return mxReadings.get(s);
    const n=mFocus(s),c=mCurrentStep(s);
    if(!n)return {};
    const direct=n.fs.filter(f=>mMatch(s,f)),related=n.related.filter(f=>mMatch(s,f));
    const isRelated=!c&&(s.rel??(!direct.length&&!!related.length));
    const all=isRelated?related:direct;
    const f=c?mStepFinding(s,c):all.find(t=>t._no===s.no)||all[0];
    const paths=(mxByFinding.get(f)||[]).filter(t=>t.source===mSource(f));
    const course=c||paths[s.trail]||paths[0];
    const reading={direct,related,isRelated,all,f,paths,course};
    mxReadings.set(s,reading);
    return reading;
  }
  function mxCurrentTrace(s){
    const {f,course}=mxReading(s);
    if(!f)return '';
    const model=course?mStageModel(course,f):{nodes:[]};
    return model.nodes.length?mTrace(s,course,{...model,f,note:course.route?.desc}):'';
  }
  function mxPathNav(s){
    const {paths,course}=mxReading(s);
    if(s.step!=null||paths.length<2||course.route?.identity)return '';
    return mChoice('trail','Route',paths.map((t,i)=>[i,`${i+1}. ${lastSeg(t.route?.setting)||t.f.control} · ${t.route?.dest?.name||'Destination not recorded'}`]),paths.indexOf(course));
  }
  function mxStart(s){
    const {f,course}=mxReading(s);
    const dlg=document.createElement('dialog');
    dlg.className='mx-directory mx-explain';
    const steps=mxChapters(s);
    const title=f?`#${f._no} · ${f.control}`:'Reading the estate map';
    dlg.innerHTML=`<form method="dialog"><h2>${esc(title)}</h2>
      ${f?`<p>${esc(mSource(f).name)}</p><p>${pathText(pluralize(gd(f).customer_status_reason||gd(f).customer_missing_summary||f.title))}</p>
      ${course?.route?.desc?`<p>${esc(course.route.desc)}</p>`:''}`:
      '<p>Rings show the mix of findings. Lines show recorded relationships, not traffic. Select a workload to inspect its findings.</p>'}
      <p>Motion stays on the current evidence. Choosing a chapter opens that finding.</p>
      <label>Available chapters<select aria-label="Available chapters"><option value="">Choose a finding</option>
      ${steps.map(t=>{const a=mStepFinding(s,t);return `<option value="${t.i}">#${a._no} · ${esc(a.control)} · ${esc(t.source.name)}${t.route?.setting?' / '+esc(lastSeg(t.route.setting)):''}</option>`}).join('')}</select></label>
      <div><button class="btn ghost" value="cancel" autofocus>Close</button><button class="btn" value="open" disabled>Open chapter</button></div></form>`;
    const pick=dlg.querySelector('select');
    pick.onchange=()=>{dlg.querySelector('[value="open"]').disabled=!pick.value};
    dlg.onkeydown=e=>e.stopPropagation();
    dlg.onclose=()=>{dlg.remove();if(dlg.returnValue==='open'&&pick.value&&s===state)mExplain(+pick.value)};
    document.body.appendChild(dlg);dlg.showModal();
  }

  const mxButtons=()=>`<span class="mx-motion"><button type="button" class="btn ghost" id="mx-motion"></button><button type="button" class="btn ghost" id="mx-replay" aria-label="Replay current graphic" title="Replay current graphic">${mIcon('reset')}</button></span>`;
  let mxPaused=false,mxObserver=null,mxSize=null;
  const mxVisible=new Set(),mxBusy=()=>mxPaused||mQuiet.matches||document.hidden;
  function mxSync(){
    const busy=mxBusy();
    if(busy&&meCanvas){
      meTween=null;meLensT=1;meDraw();
    }
    document.body.classList.toggle('mx-still',busy);
    for(const el of mxVisible){
      el.classList.toggle('mx-running',!busy);
      if(el.matches('.mini,tr'))for(const a of el.getAnimations({subtree:true})){
        if(a.id!=='mx-trace')continue;
        if(busy)a.pause();else a.play();
      }
    }
    if(!busy&&meCanvas&&(meTween||meLensT<1))meKick();
    const btn=$('mx-motion');
    if(!btn)return;
    btn.disabled=$('mx-replay').disabled=mQuiet.matches;
    btn.dataset.mode=mQuiet.matches?'off':mxPaused?'resume':'pause';
    btn.innerHTML=mQuiet.matches?'Motion off':mxPaused?mIcon('play')+'Resume':mIcon('pause')+'Pause';
    btn.title=mQuiet.matches?'Reduced motion is on':mxPaused?'Resume this graphic':'Pause motion';
  }
  function mxClearInline(el){
    for(const a of el.getAnimations({subtree:true}))if(a.id==='mx-trace')a.cancel();
    el.querySelectorAll('.mx-inline').forEach(dot=>dot.remove());
  }
  function mxUnmount(){
    mxObserver?.disconnect();mxObserver=null;
    mxSize?.disconnect();mxSize=null;
    for(const el of mxVisible)if(el.matches('.mini,tr'))mxClearInline(el);
    mxVisible.clear();
  }
  function mxDot(board,path,j){
    const el=document.createElement('i');
    el.className='mx-dot';el.style.offsetPath=`path('${path}')`;el.style.animationDelay=`${(j-1)*.84+.28}s`;
    board.appendChild(el);
  }
  function mxInline(el){
    mxClearInline(el);
    if(mQuiet.matches||!el.isConnected)return;
    const dots=[...el.querySelectorAll(':scope > .nd > .node')];
    const duration=Math.max(3800,dots.length*600+900);
    for(const [i,node] of dots.entries()){
      const g=node.querySelector('.g'),next=dots[i+1];
      const delay=i*600;
      if(!next||!g?.classList.contains('CONFIGURED')||node.parentElement.classList.contains('cut')){
        node.animate([{opacity:1},{opacity:.62,offset:.08},{opacity:1,offset:.18},{opacity:1}],{id:'mx-trace',delay,duration,iterations:Infinity});
        break;
      }
      const to=next.getBoundingClientRect(),from=node.getBoundingClientRect(),dx=to.left-from.left;
      if(Math.abs(to.top-from.top)>16||dx<10)break;
      const dot=document.createElement('i');dot.className='mx-inline';node.appendChild(dot);
      dot.animate([{transform:'translateX(0)',opacity:0},{opacity:1,offset:80/duration},{opacity:1,offset:490/duration},
        {transform:`translateX(${dx}px)`,opacity:0,offset:600/duration},{opacity:0}],{id:'mx-trace',duration,delay,iterations:Infinity,fill:'both'});
    }
    if(mxBusy())for(const a of el.getAnimations({subtree:true}))if(a.id==='mx-trace')a.pause();
  }
  function mxMount(s){
    const inline=s.v==='findings'||s.v==='logs';
    if(inline&&document.querySelector('.mini,.lpt .nd')){
      const host=$('top').querySelector('.tools')||$('top');host.insertAdjacentHTML('beforeend',mxButtons());
    }
    if(!$('mx-motion'))return;
    if(s.v==='landscape'){mxDraw(s);meMount(s)}
    if(inline)mxSize=new ResizeObserver(entries=>{
      for(const {target} of entries)if(mxVisible.has(target))mxInline(target);
    });
    mxObserver=new IntersectionObserver(entries=>{
      if(s!==state)return;
      for(const {target:el,isIntersecting} of entries){
        if(!el.isConnected)continue;
        if(isIntersecting){
          mxVisible.add(el);el.classList.toggle('mx-running',!mxBusy());
          if(inline)mxSize.observe(el);
        }else{
          mxVisible.delete(el);el.classList.remove('mx-running');
          if(inline){mxSize.unobserve(el);mxClearInline(el)}
        }
      }
    });
    const watch=inline?'.mini,.lpt tbody tr:has(> .nd)':'.m-plot,.m-trace,.mx-board,#me-stage';
    document.querySelectorAll(watch).forEach(el=>mxObserver.observe(el));
    $('mx-motion').onclick=()=>{mxPaused=!mxPaused;mxSync()};
    $('mx-replay').onclick=()=>{
      mxPaused=false;mxSync();
      for(const el of mxVisible)for(const a of el.getAnimations({subtree:true})){
        if(a.id==='mx-trace'||a.effect?.getTiming().iterations===Infinity)a.currentTime=0;
      }
    };
    mxSync();
  }
