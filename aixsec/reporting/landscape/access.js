  function mKeyGrants(s,f){
    const grants=[];
    for(const a of field(f,'matching_assignments') || []){
      const e=mGrants.get(armKey(a.assignment_id));
      if(e&&e.a===mByKey.get(mPrincipal(a.principal_id))&&e.b===mLookup(a.assignment_scope))grants.push(e);
    }
    return {grants,page:mPage(grants.length,0,grants.length||1)};
  }
  function mGrantPanel(s,f){
    const {grants}=mKeyGrants(s,f);
    return grants.length?`<details class="m-fold" id="m-grants"><summary>Matching assignments (${mFmt(grants.length)})</summary>
      <p>These permissions do not prove key use.</p><div></div></details>`:'';
  }
  function mIdentityContext(n){
    const entries=n.ref.context?[n.ref.context]:(n.review?.identity_context||[]);
    return entries.map(ctx=>{
      const label=ctx.label||({USER_ASSIGNED_IDENTITY:'User-assigned identity resource',POLICY_ASSIGNMENT:'Identity of policy assignment',RESOURCE:'Identity of resource'})[ctx.kind];
      const proof=ctx.evidence_label||({ARM_CONFIRMED:'ARM-confirmed',GRAPH_REPORTED:'Microsoft Graph-reported, not ARM-confirmed'})[ctx.evidence];
      if(!label||!proof||!ctx.id||!ctx.name)return '';
      return `<div class="ma-context">${esc(label)}: ${esc(ctx.name)}<br>${esc(proof)}${identifier({...ctx,id_label:ctx.id_label||'Reference ID'})}</div>`;
    }).join('');
  }
  function mNodeContext(n){
    let context=mIdentityContext(n);
    if(n.subjectLabel)context+=`<p class="ma-context">Report label: ${esc(n.subjectLabel)}</p>`;
    if(n.kind==='dest')context+=`<p class="ma-context">Referenced by ID only${n.qualifier?' · '+esc(n.qualifier):''}. Not an inventory record.</p>`;
    if(n.ref.parent_name)context+=`<p class="ma-context">Parent: ${esc(n.ref.parent_name)}</p>`;
    if(n.review)context+=`<p class="ma-context">${n.review.assignments?plural(n.review.assignments.length,'role assignment'):'Assignments not recorded'} · permission is not evidence of use</p>`;
    if(n.inv?.ai_gateway_relationship?.relationship_state==='UNRESOLVED')context+='<p class="ma-context">AI backend unresolved. No matching resource ID proves a route.</p>';
    if(n.inv?.hosted_application)context+=`<p class="ma-context">${esc(n.inv.classification)} · ${esc(n.inv.hosted_application.ingress)} ${esc(n.inv.boundary)}</p>`;
    if(n.icon==='pe')context+='<p class="ma-context">Approval is shown only when recorded. It does not establish connectivity or isolation.</p>';
    return context;
  }
  const mIdentities=mNodes.filter(n=>n.kind==='identity').sort((a,b)=>b.fs.length-a.fs.length||a.name.localeCompare(b.name));
  const mRoles=mIdentities.flatMap(n=>(n.review?.assignments||[]).map(a=>({n,a,scope:mLookup(a.scope)})));
  const mEventRows=R.access_events||[];
  const mDenied=mEventRows.filter(e=>e.explicit_denial===true).length;
  const mReviewCount=mIdentities.filter(n=>n.review).length;
  const mIdentityFs=mIdentities.reduce((sum,n)=>sum+n.fs.length,0);
  const mBookDefs={
    identities:{
      name:'Identities',rows:mIdentities,columns:['Identity','Directory type','Assignments','Direct findings','Status by finding'],
      intro:`${mReviewCount} reviewed principals · ${mIdentities.length-mReviewCount} additional identities named by findings. Counts are direct findings, not role assignments.`,
      buckets:[['reviewed','With an access review'],['direct','With direct findings'],['roleonly','Review, no findings'],['unresolved','Name unavailable']],
      match:(n,b)=>!b||b==='reviewed'&&n.review||b==='direct'&&n.fs.length||b==='roleonly'&&n.review&&!n.fs.length||b==='unresolved'&&n.review&&!n.review.principal_name,
      search:n=>[n.name,n.id,n.type,n.ref.context?.name,...(n.review?.identity_context||[]).map(ctx=>ctx.name)],
      cells:n=>[mIdCell(n)+mIdentityContext(n),esc(n.shortType),n.review?.assignments?mButton('rolesof-'+n.i,String(n.review.assignments.length),'Show assignments for '+n.name):n.review?'Not recorded':'Not in reviews',
        `${n.fs.length}`,mCounts(n.fs).map(([k,v])=>`<span class="ma-stat">${gl(mStatuses[k][2])}${mStatuses[k][0]} <b>${v}</b></span>`).join('')||'No direct findings']
    },
    roles:{
      name:'Role assignments',rows:mRoles,columns:['Identity','Role','Exact assignment scope','Assignment state'],
      intro:`${mReviewCount} reviewed principals. An assignment shows potential permission, not evidence that the role was used.`,
      buckets:uniq(mRoles.map(r=>r.a.assignment_scope_display?.type)).sort().map(k=>[k,k]),
      match:(r,b)=>!b||b===r.a.assignment_scope_display?.type,
      search:({n,a,scope})=>[n.name,n.id,a.role_name,a.scope,scope?.name,a.assignment_id],
      cells:({n,a,scope})=>[mIdCell(n),`${esc(a.role_name)}${identifier({id:a.assignment_id,id_label:'Assignment ID',name:a.role_name})}`,
        `${scope?mIdCell(scope):pathText(a.scope)}<small>${esc(a.assignment_scope_display?.type)}</small>`,esc(a.pim_state||'Not recorded')]
    },
    events:{
      name:'Access records',rows:mEventRows,columns:['Observed (UTC)','Source','Assessment','Operation and scope'],
      intro:`${mFmt(mDenied)} explicit denials. Other failures are not necessarily access denials. These are saved records, not a complete history.`,
      buckets:[['denied','Explicit denials'],['HISTORICAL_ACTIVITY_LOG','Activity Log'],['HISTORICAL_SIGN_IN','Sign-ins'],['SCANNER_COVERAGE_GAP','Scanner gaps']],
      match:(e,b)=>!b||b===e.origin||b==='denied'&&e.explicit_denial===true,
      search:e=>[e.operation,e.scope,e.scope_display?.name,e.category,e.actor,e.event_id,e.correlation_id,e.error_code],
      cells:e=>[esc(when(e.observed_at).replace(' UTC','')),esc(({HISTORICAL_ACTIVITY_LOG:'Activity Log',HISTORICAL_SIGN_IN:'Sign-in',SCANNER_COVERAGE_GAP:'Scanner gap'})[e.origin]||e.origin),
        `<b>${e.explicit_denial?'Explicit denial':'Not an explicit denial'}</b><small>${esc(String(e.category||'').replaceAll('_',' ').toLowerCase())}</small>`,
        `<b>${pathText(e.operation)}</b><small>${esc(e.scope_display?.name||e.scope_display?.type||'Scope not resolved')}</small>
        <details><summary>Record details</summary>${pathText(e.reason)}${identifier(e.scope_display)}${e.actor?'<small>Recorded actor: '+esc(e.actor)+'</small>':''}${identifier({id:e.event_id,id_label:'Event ID',name:'Event'})}</details>`]
    }
  };
  function mIdCell(n){
    const name=`<button class="ma-name" data-m="focus-${n.i}">${meGlyph(n,'ma-az')}${esc(n.name)}</button>`;
    return name+(n.kind==='identity'&&n.review&&!n.review.principal_name?'<small>Directory lookup: '+esc(n.review.identity_lookup_state)+'</small>':'')+identifier(n.ref);
  }
  function mAccessHtml(s){
    const def=mBookDefs[s.book],query=(s.term||'').trim().toLowerCase();
    const rows=def.rows.filter(r=>def.match(r,s.bucket)&&(!query||def.search(r).some(v=>v&&String(v).toLowerCase().includes(query))));
    const page=mPage(rows.length,s.page,mWindowSize);
    const tabs=Object.entries(mBookDefs).map(([k,v])=>`<button data-m="${k}" id="ma-${k}" aria-pressed="${s.book===k}">${v.name} <b>${mFmt(v.rows.length)}</b></button>`).join('');
    const buckets=def.buckets.map(([k,t])=>[k,`${t} · ${mFmt(def.rows.filter(r=>def.match(r,k)).length)}`]);
    return `<div id="mesh" class="ma-book"><nav class="ma-nav" aria-label="Access registers">${tabs}<span>${mIdentityFs} identity findings</span></nav>
      <p class="ma-intro">${esc(def.intro)}</p>
      <div class="ma-filter">${mChoice('bucket','Show',[['','All '+def.name.toLowerCase()],...buckets],s.bucket||'')}
      <label>Search ${def.name.toLowerCase()}<input id="m-term" type="search" spellcheck="false" value="${esc(s.term)}" placeholder="Name or ID · Enter to search" data-mf="term"></label>
      ${mButton('searchBook','Search')}${mButton('clearBook','Reset','Clear access filters','ghost',!s.bucket&&!s.term&&!s.page)}
      <strong id="ma-results" tabindex="-1" role="status">${plural(rows.length,'result')}</strong>${mPager('page',page)}</div>
      <div class="ma-list" tabindex="0" aria-label="${def.name}"><table class="${s.book}"><thead><tr>${def.columns.map(t=>`<th scope="col">${esc(t)}</th>`).join('')}</tr></thead><tbody>
      ${rows.slice(page.from,page.to).map(r=>`<tr>${def.cells(r).map(v=>`<td>${v}</td>`).join('')}</tr>`).join('')}</tbody></table>
      ${!rows.length?'<p class="ma-intro">No matching rows. Clear the filters or try another name or ID.</p>':''}</div>
      <div class="ma-end">${s.book==='events'?'No actor is linked to an identity by a name or email match.':'Select a name to open its position in the Landscape.'} <span>Snapshot · ${esc(when(META.generated_at))}</span></div></div>`;
  }
  function mAccessAction(k,s){
    const open=(book,term='')=>mRun(fresh({v:'landscape',book,term}),{replace:!!s.book&&s.book===book});
    if(Object.hasOwn(mBookDefs,k)){open(k);return true}
    if(!s.book)return false;
    if(k==='map')mRun(fresh({v:'landscape'}));
    else if(k==='clearBook')open(s.book);
    else if(k==='searchBook')mEdit($('m-term'));
    else if(k.startsWith('rolesof-'))open('roles',mNodes[+k.slice(8)].id);
    else if(k.startsWith('focus-')){
      const node=mNodes[+k.slice(6)];
      mRun(fresh({v:'landscape',path:[node],branch:node.i,rel:false}),{focus:'#m-detail'});
    }else return false;
    return true;
  }
