  const mxLabels={risk:'Risk areas',work:'Workloads',people:'Identities',scope:'Azure scope'};
  const mxTitles=row=>row.scores.map((count,i)=>count?mNames(mCases[i],mFmt(count)):'').filter(Boolean).join(' · ');
  const mxHeads={
    risk:['Review area','Control','Affected subject'],
    work:['Service type','Workload or resource','Resource hierarchy'],
    people:['Permission profile','Identity','Role at exact scope'],
    scope:['Management path','Subscription','Resources']
  };
  const mxLens=s=>mxHeads[s.lens]?s.lens:'risk';
  const mxRank=f=>f?.priority_number||Number.MAX_SAFE_INTEGER;
  const mxOrder=(a,b)=>mxRank(a)-mxRank(b)||mCases.indexOf(a.status)-mCases.indexOf(b.status)||byOrder(a,b);
  const mxFamily=f=>gd(f).customer_action_family||'Unclassified';
  const mxRow=(name,n=null,note='')=>({name,n,note,fs:[],children:new Map(),scores:mCases.map(()=>0)});
  function mxChild(p,k,...args){
    if(!p.children.has(k))p.children.set(k,mxRow(...args));
    return p.children.get(k);
  }
  function mxAdd(row,fs){
    for(const f of fs){
      row.fs.push(f);row.scores[mCases.indexOf(f.status)]++;
      if(!row.top||mxOrder(f,row.top)<0)row.top=f;
    }
  }
  const mxScopeName=n=>mByKey.get(mSub(n.sub))?.name||n.shortType;
  const mxTrail=n=>{const a=[];for(let x=n;x&&x.kind==='group';x=x.parent)a.unshift(x);return a};
  const mxState=a=>[a.pim_state?.replaceAll('-',' ')||'State not recorded',a.pim_eligibility_observed?'eligibility observed':''].filter(Boolean).join(' · ');
  function mxProfile(n,roles){
    if(!n.review)return 'No access review';
    if(!roles.length)return 'No assignment in scope';
    const high=roles.some(r=>r.high_impact_permissions?.length);
    return high?'High-impact permissions':roles.every(a=>a.role_definition_state==='READABLE')?'Other permissions':'Other or unresolved';
  }
  function mxModel(s){
    const scope=mSelection(s),lens=mxLens(s);
    if(scope.atlas?.lens===lens)return scope.atlas;
    const root=mxRow(''),profileCounts=new Map();
    const direct=new Map();
    for(const f of scope.fs){
      const n=mSource(f);
      if(!direct.has(n))direct.set(n,[]);
      direct.get(n).push(f);
    }
    if(lens==='risk'){
      for(const f of scope.fs){
        const n=mSource(f),family=mxFamily(f);
        const a=mxChild(root,family,family),b=mxChild(a,f.control,f.control);
        const c=mxChild(b,n,n.name,n,n.kind==='res'?mxScopeName(n):n.shortType);
        for(const row of [root,a,b,c])mxAdd(row,[f]);
      }
    }else if(lens==='work'){
      for(const n of scope.directory){
        if(n.kind!=='res'&&n.kind!=='dest')continue;
        let hub=n;while(hub.parent?.kind==='res')hub=hub.parent;
        const a=mxChild(root,hub.type,hub.type),b=mxChild(a,hub,hub.name,hub,mxScopeName(hub));
        const c=mxChild(b,n,n===hub?'Direct checks':n.name,n,n.shortType);
        for(const row of [root,a,b,c])mxAdd(row,direct.get(n)||[]);
      }
    }else if(lens==='people'){
      const inScope=a=>!s.mu||mSid(a.scope)===s.mu||(a.observed_at_scopes||[]).some(x=>typeof x==='string'&&mSid(x)===s.mu);
      for(const n of mIdentities){
        const roles=(n.review?.assignments||[]).filter(inScope);
        if(!direct.has(n)&&(s.ms||s.mc||s.mu&&!roles.length||s.mq&&!n.search.includes(s.mq.trim().toLowerCase())))continue;
        const tier=mxProfile(n,roles);
        const a=mxChild(root,tier,tier);
        const b=mxChild(a,n,n.name,n,`${n.shortType} · ${plural(roles.length,'assignment')}`);
        for(const row of [root,a,b])mxAdd(row,direct.get(n)||[]);
        for(const role of roles){
          const dest=mLookup(role.scope);
          const c=mxChild(b,role,role.role_name||'Role not recorded',dest,dest?.name||role.scope);
          c.assignment=role;
          const state=role.pim_state||'State not recorded';
          profileCounts.set(state,(profileCounts.get(state)||0)+1);
          a.assignments=(a.assignments||0)+1;
        }
      }
    }else if(lens==='scope'){
      const subs=new Map();
      for(const n of scope.directory){
        const sub=n.kind==='sub'?n:n.kind==='res'||n.kind==='scope'||n.kind==='dest'?mByKey.get(mSub(n.sub)):null;
        if(!sub)continue;
        if(!subs.has(sub)){
          const chain=mxTrail(sub.parent),group=chain.at(-1);
          const a=mxChild(root,group,group?.name||'No group recorded',group,chain.slice(0,-1).map(g=>g.name).join(' › '));
          const b=mxChild(a,sub,sub.name,sub);
          subs.set(sub,[a,b]);
        }
        const [a,b]=subs.get(sub),fs=direct.get(n)||[];
        for(const row of [root,a,b])mxAdd(row,fs);
        if(n===sub)b.own=fs;
        else mxAdd(mxChild(b,n,n.name,n,n.shortType),fs);
      }
    }
    function sort(row,level=0){
      row.items=[...row.children.values()];delete row.children;
      for(const item of row.items)sort(item,level+1);
      row.items.sort((a,b)=>{
        if(level===0&&lens==='people'&&a.name!==b.name)return Number(b.name==='High-impact permissions')-Number(a.name==='High-impact permissions')||b.fs.length-a.fs.length;
        if(a.assignment&&b.assignment)return Number(!!b.assignment.high_impact_permissions?.length)-Number(!!a.assignment.high_impact_permissions?.length)||a.name.localeCompare(b.name)||a.note.localeCompare(b.note);
        return mxRank(a.top)-mxRank(b.top)||b.scores[0]-a.scores[0]||b.scores[1]-a.scores[1]||b.fs.length-a.fs.length||a.name.localeCompare(b.name);
      });
      if(level===3||row.own) (row.own||row.fs).sort(mxOrder);
    }
    sort(root);
    return scope.atlas={root,lens,profileCounts};
  }
  function mxBranch(s){
    const {lens,root,profileCounts}=mxModel(s),cols=[];
    let row=root;
    for(let j=1;j<=3;j++){
      const items=row?.items||[],index=Math.min(s['a'+j]||0,Math.max(0,items.length-1));
      row=items[index];cols.push({items,index,row});
    }
    const [a,b,c]=cols.map(x=>x.row);
    const selected=lens==='people'?b:c||b;
    const fs=selected?.own||selected?.fs||[],f=fs[s.a4||0]||fs[0];
    return {lens,root,cols,a,b,c,n:selected?.n,f,fs,profileCounts};
  }
  function mxNav(s){
    const lens=mxLens(s);
    return `<nav class="mx-nav" aria-label="Group list by">${Object.entries(mxLabels).map(([k,t])=>`<button id="mx-${k}" data-m="lens-${k}" aria-pressed="${lens===k}">${t}</button>`).join('')}
      <span>${lens==='scope'?`<button data-m="node-${mTenant.i}">Tenant checks · ${mTenant.fs.filter(f=>mMatch(s,f)).length}</button>`:''}
      ${lens==='people'?'<button data-m="roles">Assignment register</button>':''}</span>${meViewToggle(true)}</nav>`;
  }
  function mxRowText(v,j,lens){
    if(lens==='people'&&j===0)return `${plural(v.items.length,'identity','identities')} · ${mFmt(v.assignments||0)} assignments`;
    if(lens==='scope'&&j===1)return `${v.own?.length||0} direct · ${inventoryUnknownFor(v.n?.sub)?'resource count unknown':mFmt(v.items.length)+' resources'}`;
    if(v.note)return v.note;
    const metrics=v.scores.map((v,i)=>v?`${mFmt(v)} ${mStatuses[mCases[i]][0].toLowerCase()}`:'').filter(Boolean);
    return metrics.slice(0,2).join(' · ')||plural(v.items.length,'subject');
  }
  function mxColumn(s,branch,col,j){
    const {items,index}=col,{lens}=branch;
    const size=Math.max(3,Math.floor((innerHeight-346)/(innerHeight<815?57:61)));
    const page=mPage(items.length,Math.floor(index/size),size);
    const arrow=(k,icon,label,disabled)=>`<button type="button" data-m="row-${j}-${k}" aria-label="${label} ${mxHeads[lens][j]}" ${disabled?'disabled':''}>${mIcon(icon)}</button>`;
    const pager=page.last?`<div class="mx-page">${arrow(page.from-1,'prev','Previous',!page.i)}${page.from+1}–${page.to} / ${mFmt(items.length)}${arrow(page.to,'next','Next',page.i===page.last)}</div>`:'';
    return `<section class="mx-col"><h2>${mxHeads[lens][j]} <span>${mFmt(items.length)}</span></h2>
      <div class="mx-choices">${items.slice(page.from,page.to).map((v,i)=>{
        const k=page.from+i,txt=mxRowText(v,j,lens),on=k===index;
        const detail=[v.name,txt,v.assignment?mxState(v.assignment):mxTitles(v),v.n?.id].filter(Boolean).join(' · ');
        const leaf=v.n&&!v.assignment&&(lens==='risk'&&j===2||lens==='work'&&j>0||lens==='people'&&j===1||lens==='scope'&&j>0);
        const symbol=v.assignment?mIcon('group'):leaf?meGlyph(v.n,'mx-az'):mFmt(v.fs.length);
        return `<button data-m="row-${j}-${k}" id="mx-r${j}-${k}" data-i="${k}" aria-pressed="${on}" aria-label="${esc(detail)}" title="${esc(detail)}">
          <span class="mx-disc ${v.assignment?'mx-icon':leaf?'mx-icon mx-azd':v.fs.length>=1000?'mx-long':''}">${symbol}</span><span class="mx-label"><b>${esc(v.name)}</b><small>${esc(leaf&&!v.note?meTypeName(v.n)+' · '+txt:txt)}</small></span>
        </button>`}).join('')||`<p>${lens==='people'?'No saved assignment in this selection.':unknownResources?'No matching records in the partial inventory.':'No resources in this selection.'}</p>`}</div>${pager}</section>`;
  }
  function mxDetail(s,{lens,n,c,b,f,fs}){
    if(!n)return '';
    const role=c?.assignment,g=f&&gd(f),score=f&&mStatuses[f.status];
    const result=f?`<div class="mx-result">${gl(score[2])}${esc(g.customer_status_label||score[0])}</div>
      <h3>${esc(f.control)}</h3>
      <dl><dt>${({FAIL:'What’s missing',UNKNOWN:'Could not verify',REVIEW:'What to verify'})[f.status]||'Result'}</dt>
      <dd>${pathText(pluralize(g.customer_missing_summary||g.concrete_result||f.title))}</dd>
      ${g.customer_short_action?`<dt>Next step</dt><dd>${pathText(pluralize(g.customer_short_action))}</dd>`:''}</dl>`:'<p>No matching direct findings.</p>';
    const roles=role?`<div class="mx-grant"><b>${esc(role.role_name||'Role not recorded')}</b><p>${esc(mxState(role))}</p>
      <p>Assigned at ${c.n?`<button data-m="node-${c.n.i}">${esc(c.n.name)}</button>`:pathText(role.scope)}</p>
      ${identifier({name:role.role_name,id_label:'Assignment ID',id:role.assignment_id})}
      <small>Permission does not establish use.</small></div>`:'';
    const pos=fs.indexOf(f);
    const marker=fs.length>1?`<span class="mx-page">${mButton('result-'+(pos-1),mIcon('prev'),'Previous finding','ghost',pos===0)}${pos+1} / ${mFmt(fs.length)}${mButton('result-'+(pos+1),mIcon('next'),'Next finding','ghost',pos===fs.length-1)}</span>`:'';
    const provenance=lens==='risk'?'Finding':lens==='people'?'Direct identity finding':'Direct finding';
    return `<aside class="mx-detail" aria-label="Selected evidence">
      <div class="mx-info" tabindex="-1"><div class="mx-title">${meGlyph(n,'mx-hz')}<h2>${esc(n.name)}</h2><span>${esc(meTypeName(n))}${n.kind==='res'&&mByKey.has(mSub(n.sub))?' · '+esc(mxScopeName(n)):''}</span>${identifier(n.ref)}</div>
      ${roles}
      <div class="mx-no">${f?`${provenance} #${f._no}${f.priority_number?' · Priority '+f.priority_number:''}`:'Direct findings'}${marker}</div>${result}</div>
      <div class="mx-foot">${mButton('drill','Explore item'+mIcon('next'),'Explore '+n.name,'')}${f?`<a class="m-fl" href="${esc(evHref(f,{f:{ids:[f.finding_id],label:f.control}}))}">Evidence #${f._no}</a>`:''}</div></aside>`;
  }
  function mxAtlas(s){
    const branch=mxBranch(s),{lens,root,cols,n,b,profileCounts}=branch;
    const subtitle={
      risk:`${mFmt(root.fs.length)} findings · ${mFmt(new Set(root.fs.map(mSource)).size)} subjects · scanner priorities first`,
      work:'Direct findings by ARM hierarchy. Open an item for linked services and access.',
      scope:'Subscription and resource findings only. Management paths show direct subscriptions.',
      people:'Assignments by state: '+([...profileCounts].map(([k,num])=>`${mFmt(num)} ${(meStates[k]?.[0]||k.replaceAll('-',' ')).toLowerCase()}`).join(' · ')||'None in this selection')
    }[lens];
    const defs=lens==='people'?`<span class="mx-defs">${Object.values(meStates).map(([a,b])=>`<span><b>${a}:</b> ${b}</span>`).join('')}</span>`:'';
    const scopes=lens==='scope'&&b?`<span class="mx-lineage">${[...mxTrail(b.n.parent),b.n].map(n=>`<button title="${esc(n.id)}" data-m="node-${n.i}">${esc(n.name)}</button>`).join(mIcon('next'))}</span>`:'';
    return `<div id="mesh" class="mx-atlas">${mFilterBar(s)}${mxNav(s)}
      <div class="mx-caption"><span>${esc(subtitle)}</span>${scopes}</div>${defs}
      ${n?`<div class="mx-frame"><div class="mx-board" id="mx-board"><canvas aria-hidden="true" id="mx-lines"></canvas>
        ${cols.map((col,j)=>mxColumn(s,branch,col,j)).join('')}</div>${mxDetail(s,branch)}</div>`:
        `<div class="m-empty"><h2>No matching ${lens==='risk'?'findings':lens==='people'?'identities':'resources'}</h2><p>Change the filters or open an item from the directory.</p>${mButton('homeAll','Clear filters')}</div>`}
      <div class="m-legend"><div>${mCounts(root.fs).map(([k,num])=>`<span>${gl(mStatuses[k][2])}${mStatuses[k][0]} <b>${mFmt(num)}</b></span>`).join('')}</div>
      <span>Rings count findings · Lines show grouping, not traffic</span></div>
      <div class="sr" id="m-live" role="status"></div></div>`;
  }
  function mxDraw(s){
    const board=$('mx-board');if(!board)return;
    const {cols}=mxBranch(s),canvas=$('mx-lines'),ctx=canvas.getContext('2d');
    const palette=mCases.map(k=>getComputedStyle(board).getPropertyValue(mStatuses[k][1]).trim());
    const render=()=>{
      const rect=board.getBoundingClientRect(),dpr=devicePixelRatio;
      canvas.width=Math.round(rect.width*dpr);canvas.height=Math.round(rect.height*dpr);
      ctx.setTransform(dpr,0,0,dpr,0,0);
      let last;
      board.querySelectorAll('.mx-col').forEach((col,j)=>{
        let chosen;
        for(const btn of col.querySelectorAll('[data-i]')){
          const v=cols[j].items[+btn.dataset.i],on=cols[j].row===v;
          const box=btn.querySelector('.mx-disc').getBoundingClientRect();
          const x=box.left+box.width/2-rect.left,y=box.top+box.height/2-rect.top,r=box.width/2-3;
          if(last){
            const x2=x-r-2,mid=(last.x+x2)/2;
            ctx.strokeStyle=on?'#076988':'#b8cbd6';ctx.lineWidth=on?2.3:1.2;
            ctx.beginPath();ctx.moveTo(last.x,last.y);ctx.bezierCurveTo(mid,last.y,mid,y,x2,y);ctx.stroke();
            if(on)mxDot(board,`M ${last.x} ${last.y} C ${mid} ${last.y} ${mid} ${y} ${x2} ${y}`,j);
          }
          if(on)chosen={x:btn.getBoundingClientRect().right-rect.left,y};
          if(v.assignment)continue;
          let start=-Math.PI/2;
          ctx.beginPath();ctx.arc(x,y,r,0,Math.PI*2);ctx.fillStyle='white';ctx.fill();ctx.lineWidth=3;ctx.strokeStyle='#d4e0e7';ctx.stroke();
          v.scores.forEach((num,i)=>{
            if(!num)return;
            const arc=2*Math.PI*num/v.fs.length;
            ctx.beginPath();ctx.arc(x,y,r,start,start+arc-Math.min(arc/4,num===v.fs.length?0:.054));
            ctx.strokeStyle=palette[i];ctx.stroke();start+=arc;
          });
        }
        last=chosen;
      });
    };
    mResize=new ResizeObserver(()=>{board.querySelectorAll('.mx-dot').forEach(el=>el.remove());render()});
    mResize.observe(board);
  }
  function mxAction(k,s){
    if(meAction(k,s))return true;
    const [type,a,b]=k.split('-');
    const choose=(change,focus)=>mRun({...s,...change},{replace:true,focus});
    if(type==='lens')choose({lens:a,a1:null,a2:null,a3:null,a4:null},'#mx-'+a);
    else if(type==='row'){
      const j=+a,index=+b,row=mxBranch(s).cols[j];
      if(index===row.index&&j===2)return mxAction('drill',s);
      const reset={a4:null};for(let i=j+2;i<=3;i++)reset['a'+i]=null;
      choose({...reset,['a'+(j+1)]:index},`#mx-r${j}-${index}`);
    }else if(type==='result')choose({a4:+a},'.mx-detail .mx-info');
    else if(k==='drill'){
      const {n,f}=mxBranch(s);
      if(n)mRun(mPlain(s,{path:[n],no:f?._no,rel:false}),{focus:'#m-detail'});
    }else if(k==='directory'){
      const el=document.createElement('dialog'),items=mSelection(s).directory;
      el.className='mx-directory';
      el.innerHTML=`<h2>Browse all</h2><div id="m-directory-rows"></div><button class="btn ghost">Cancel</button>`;
      el.onkeydown=e=>e.stopPropagation();
      el.querySelector('button').onclick=()=>el.close();
      el.onclose=()=>el.remove();
      document.body.append(el);el.showModal();
      mRows($('m-directory-rows'),items,{label:'All matching subjects',height:50,row:mMemberRow,search:'Filter by name or ID',activate:n=>{el.close();mMove(n)}});
      el.querySelector('input').focus();
    }else if(k==='start')mxStart(s);
    else return false;
    return true;
  }
