  // All finding identities, filters and evidence links use the review's own subject model.
  const mIcons = {
    mesh:'M5 8l7-4 7 4v8l-7 4-7-4z M5 8l7 5 7-5m-7 5v7 M3 6h4v4H3zm14 0h4v4h-4zm-7 12h4v4h-4z',
    tenant:'M4 21V6l11-3v18m0-12 5 2v10M2 21h20M8 9h.5M11 8h.5M8 13h.5M11 12h.5M8 17h.5M11 16h.5',
    group:'M9 3h6v5H9zM3 16h6v5H3zm12 0h6v5h-6zM12 8v4m-6 4v-4h12v4',
    sub:'M2 8l10-5 10 5-10 5zM2 12l10 5 10-5M2 16l10 5 10-5',
    identity:'M16 8a4 4 0 1 1-8 0 4 4 0 1 1 8 0M4 21v-1a8 6 0 0 1 16 0v1',
    team:'M13 8a3.5 3.5 0 1 1-7 0 3.5 3.5 0 1 1 7 0M2 20a7.5 6 0 0 1 15 0m-1-15a3.5 3.5 0 0 1 0 7m2 3q4 1 4 5',
    app:'M4 6h16v13H4zM4 10h16M8 15l2-2m4 0 2 2-2 2',
    workspace:'M3 4h18v16H3zM7 16v-4m5 4V8m5 8v-6',
    ai:'M12 2l1.8 6.2L20 10l-6.2 1.8L12 18l-1.8-6.2L4 10l6.2-1.8zM19 15v6m-3-3h6M4 3v3M2.5 4.5h3',
    search:'M16.5 10a6.5 6.5 0 1 1-13 0 6.5 6.5 0 1 1 13 0M15 15l6 6',
    vault:'M13 9a5 5 0 1 1-5-5 5 5 0 0 1 5 5zm-1 3 9 9m-6-6 3-3m0 6 3-3',
    gateway:'M7 5l-5 7 5 7m10-14 5 7-5 7M14 3l-4 18',
    pe:'M10 8l3-3a4.3 4.3 0 0 1 6 6l-3 3M8 10l-3 3a4.3 4.3 0 0 0 6 6l3-3M9 15l6-6',
    ml:'M3 4h5v5H3zm13 11h5v5h-5zM8 6h6a4 4 0 0 1 4 4v5m-2 3h-6a4 4 0 0 1-4-4V9',
    project:'M3 6h7l2 2h9v12H3zM3 11h18',
    data:'M4 6c0-4 16-4 16 0v12c0 4-16 4-16 0zM4 6c0 4 16 4 16 0M4 12c0 4 16 4 16 0',
    resource:'M12 2l9 5v10l-9 5-9-5V7zM3 7l9 5 9-5m-9 5v10',
    play:'M6 4l13 8-13 8z', pause:'M7 5v14m10-14v14', close:'M5 5l14 14m0-14L5 19',
    prev:'M15 5l-7 7 7 7', next:'M9 5l7 7-7 7', reset:'M4 11a8 8 0 1 1 2 7M4 5v6h6',
    list:'M3 6h1m4 0h13M3 12h1m4 0h13M3 18h1m4 0h13'
  };
  const mIcon = k => `<svg width="18" height="18" viewBox="0 0 24 24" fill="${k==='play'?'currentColor':'none'}" stroke="currentColor" stroke-width="${k==='pause'?4:1.75}" stroke-linejoin="round" stroke-linecap="round" aria-hidden="true"><path d="${mIcons[k] || mIcons.resource}"/></svg>`;
  const mStatuses = {
    FAIL:['Fail','--fix','FIX_NOW'], UNKNOWN:['Unknown','--ev','GET_EVIDENCE'], REVIEW:['Review','--ver-g','VERIFY_DECIDE'],
    INFO:['Info','--act','INFORMATION'], PASS:['Pass','--ok','CONFIGURED'], NOT_APPLICABLE:['N/A','--na','NOT_APPLICABLE']
  };
  const mCases = Object.keys(mStatuses);
  const mCounts = fs => mCases.map(k=>[k,fs.filter(f=>f.status===k).length]).filter(([,n])=>n);
  const mNodes = [], mByKey = new Map(), mEdges = [], mCourses = [], mRefs = new Map();
  const mSub = sid=>'sub:'+armKey(sid);
  const mRes = id=>'res:'+armKey(id);
  const mPrincipal = id=>'idn:'+armKey(id);
  const mGroup = name=>'mg:'+armKey(name);
  const mSid = id=>armKey(id).match(/^\/subscriptions\/([^/]+)/)?.[1] || '';
  const mLookup = id=>mRefs.get(id==='/'?'/':armKey(id));
  function mAdd(key,kind,id,name,type,icon,sub='') {
    if(mByKey.has(key)) return mByKey.get(key);
    const subject=subjects.get(key);
    const a={i:mNodes.length,key,kind,id,name:subject?.name || name || id || 'Name not recorded',type,icon,sub:armKey(sub),ids:new Set(),
      fs:subject?.findings || [],links:[],ref:subject?.ref || {name,id,id_label:kind==='group'?'Management group ID':'Resource ID'}};
    mNodes.push(a);mByKey.set(key,a);
    if(id?.startsWith('/')) mRefs.set(id==='/'?'/':armKey(id),a);
    return a;
  }
  const mJoins=new Set();
  function mEdge(a,b,kind,label,confirmed=true,ref='',detail=''){
    if(!a||!b||a===b)return;
    const token=`${a.i}:${b.i}:${kind}:${ref}:${label}`;
    if(mJoins.has(token))return;
    mJoins.add(token);
    const e={a,b,kind,label,confirmed,ref,detail};
    mEdges.push(e);a.links.push(e);b.links.push(e);return e;
  }
  const mOther=(e,node)=>e.a===node ? e.b:e.a;
  function mContains(a,b){
    if(!a||!b||b.parent)return;
    for(let p=a;p;p=p.parent)if(p===b)return;
    b.parent=a;
    mEdge(a,b,'scope','Contains');
  }
  const mTenantId=META.tenant_id||tenantDisplay.id||(byKind.tenant.length===1?byKind.tenant[0].ref.id:'');
  const mTenant=mAdd('ten:'+armKey(mTenantId),'tenant',mTenantId,tenantDisplay.name,'Tenant','tenant');
  const mSubs=[];
  for (const s of R.subscriptions || []) {
    if(!s?.subscriptionId||mByKey.has(mSub(s.subscriptionId)))continue;
    const n=mAdd(mSub(s.subscriptionId),'sub',s.subscriptionId,s.displayName,'Subscription','sub',s.subscriptionId);
    mRefs.set('/subscriptions/'+n.sub,n);
    mSubs.push(n);
    if(s.tenantId&&mTenantId&&armKey(s.tenantId)!==armKey(mTenantId))continue;
    let group=s.tenantId&&mTenantId?mTenant:null;
    const chain=s.managementGroupAncestorsChain;
    for(const g of Array.isArray(chain)?[...chain].reverse():[]){
      if(!g?.name){group=null;continue}
      const next=mAdd(mGroup(g.name),'group','/providers/Microsoft.Management/managementGroups/'+g.name,g.displayName || g.name,'Management group','group');
      mContains(group,next);group=next;
    }
    mContains(group,n);
  }
  const mKinds = {
    'microsoft.cognitiveservices/accounts':['ai','Foundry'], 'microsoft.cognitiveservices/accounts/projects':['project','Foundry project'],
    'microsoft.search/searchservices':['search','AI Search'], 'microsoft.apimanagement/service':['gateway','API Management'],
    'microsoft.machinelearningservices/workspaces':['ml','Machine Learning'], 'microsoft.operationalinsights/workspaces':['workspace','Log Analytics'],
    'microsoft.network/privateendpoints':['pe','Private endpoint'], 'microsoft.keyvault/vaults':['vault','Key Vault'],
    'microsoft.storage/storageaccounts':['data','Storage'], 'microsoft.containerregistry/registries':['resource','Registry']
  };
  for(const i of INVENTORY){
    if(!i?.id)continue;
    const [icon,type]=mKinds[armKey(i.type)] || ['resource',i.resource_family||i.type||'Resource'];
    const label=icon!=='ai'?type:i.kind==='OpenAI'?'Azure OpenAI':i.kind==='AIServices'?'Foundry / AI Services':i.kind || i.resource_family;
    const n=mAdd(mRes(i.id),'res',i.id,i.name,label,icon,mSid(i.id));
    n.inv=i;
    if(icon==='project'){
      const parts=armKey(i.id).split('/');
      if(armKey(i.name)===parts.at(-3)+'/'+parts.at(-1)&&armKey(i.name)!==armKey(n.name)){
        n.subjectLabel=n.name;
        n.name=i.name;
      }
    }
    for(const id of i.related_finding_ids || [])n.ids.add(id);
  }
  for(const s of subjects.values()){
    if(s.kind==='tenant')mAdd(s.id,'tenant',s.ref.id,s.name,'Tenant','tenant');
    if(s.kind==='subscription'&&!mByKey.has(s.id)){
      const n=mAdd(s.id,'sub',s.ref.id,s.name,'Subscription','sub',s.ref.id);
      if(n.sub)mRefs.set('/subscriptions/'+n.sub,n);
      mSubs.push(n);
    }
    if(s.kind==='identity') mAdd(s.id,'identity',s.ref.id,s.name,s.type,s.type==='Group'?'team':s.type==='User'?'identity':'app');
    if(s.kind==='resource') mAdd(s.id,'res',s.ref.id,s.name,s.type,/\/workspaces\//i.test(s.ref.id)?'workspace':'resource',mSid(s.ref.id));
  }
  for(const n of mNodes.filter(n=>n.kind==='res')){
    if(!n.id)continue;
    let parent=n.id.replace(/\/+$/,'');
    parent=parent.slice(0,parent.lastIndexOf('/'));
    while(parent&&!mLookup(parent))parent=parent.slice(0,parent.lastIndexOf('/'));
    mContains(mLookup(parent),n);
    const gateway=n.inv?.ai_gateway_relationship;
    for(const target of gateway?.matched_resource_ids || []){
      mEdge(n,mLookup(target),'backend','AI backend reference',gateway.effective_routing_observed===true,target,'API metadata is not evidence of traffic.');
    }
    for(const ref of gateway?.hosted_app_references || []){
      mEdge(n,mLookup(ref.resource_id),'backend','Hosted app: '+ref.relationship,false,ref.resource_id,
        'Gateway configuration does not prove backend selection, traffic or an AI call.');
    }
    for(const link of n.inv?.linked_resources || []){
      const target=mLookup(link.resource_id);
      if(n.inv.hosted_application)mEdge(n,target,'linked',link.relationship,true,link.resource_id,n.inv.boundary);
      else if(link.relationship!=='privateLinkServiceId')mEdge(n,target,'linked',link.relationship,true,link.resource_id);
      else {
        const state=link.connection_state;
        const approved=state==='approved';
        const label=approved?'Approved private endpoint':`Private link reference · ${state||'approval not recorded'}`;
        mEdge(n,target,'pe',label,approved,link.resource_id,'Connection state is configuration evidence, not proof of connectivity or isolation.');
      }
    }
  }
  const mGrants=new Map();
  for(const user of R.access_reviews || []){
    if(!user.principal_id)continue;
    const type=user.principal_type_label || user.principal_type || 'Identity';
    const id=user.principal_id;
    const identity=mAdd(mPrincipal(id),'identity',id,user.principal_name || `Name unavailable · ${id.slice(0,8)}…`,type,type==='Group'?'team':type==='User'?'identity':'app');
    identity.review=user;
    identity.ref={...identity.ref,id_label:'Object ID',name_note:user.principal_name?'':user.identity_lookup_note || 'No verified name in the report.'};
    for(const a of user.assignments || []){
      if(!a?.assignment_id || !a.scope) continue;
      let target=mLookup(a.scope);
      const rg=a.scope.match(/^\/subscriptions\/([^/]+)\/resourceGroups\/([^/]+)\/?$/i);
      if(!target&&rg&&mByKey.has(mSub(rg[1]))){
        target=mAdd('rg:'+armKey(a.scope),'scope',a.scope,rg[2],'Resource group','group',rg[1]);
        target.ref.id_label='Resource group ID';
        mContains(mByKey.get(mSub(rg[1])),target);
      }
      if(a.scope==='/'&&!target){
        target=mAdd('root:/','scope','/',a.assignment_scope_display?.type || 'Azure root scope','Assignment scope','group');
        target.ref.id_label='Scope';
      }
      const grant=mEdge(identity,target,'grant',a.role_name,a.active_assignment_observed===true,a.assignment_id,a.pim_state);
      if(grant)mGrants.set(armKey(a.assignment_id),grant);
    }
  }
  const mLogPath = (r,source,fs,stops,cats,desc)=>{
    let dest,edge;
    const records=stops[3];
    if(r.destId && r.settingId && source){
      const eventHub=/\/eventhubs\/|\/microsoft\.eventhub\//i.test(r.destId);
      const label=eventHub?'Event Hub rule':stops[2].st==='GET_EVIDENCE'?'Unreadable destination':'Destination only';
      dest=mLookup(r.destId) || mAdd(mRes(r.destId),'dest',r.destId,nameOf(r.destId),label,/workspaces/i.test(r.destId)?'workspace':'data',mSid(r.destId));
      edge=mEdge(source,dest,'logs',records.l || 'Log route',stops.every(n=>n.st==='CONFIGURED'),r.settingId,desc);
      fs.forEach(f=>dest.ids.add(f.finding_id));
    }
    return {source,dest,fs,edge,stops,cats,desc,setting:r.settingId};
  };
  const mRoutes=[];
  for(const r of ROUTES){
    const stops=r.nodes.map((n,k)=>({...n,head:logHeads[k]}));
    stops[3]=recordsStop(r.br,stops[3]);
    if(r.ing && (field(r.ing,'query_partial') || field(r.ing,'query_completed')===false))
      stops[3]=unknownStop(logHeads[3],field(r.ing,'query_attempted')===false?'Not checked':'Query incomplete');
    if(r.gap)stops[3]=idleStop(logHeads[3],'No delivery check');
    if(!r.gap && r.cats.length)stops[1]=stop(logHeads[1],'CONFIGURED',r.cats.length===1?r.cats[0]:plural(r.cats.length,'log type'),stops[1].l2);
    if(r.destName)stops[2].v=r.destName;
    mRoutes.push(mLogPath(r,mByKey.get(r.s.id),r.ids.map(id=>FBYID.get(id)),stops,r.cats,r.reading));
  }
  // Enabled categories belong to the exact setting, not the subset queried for ingestion.
  function mIdentityTypes(setting,required,br){
    const roles=Array.isArray(required)?new Set(required.map(typeKey)):null;
    const enabled=new Map(setting.enabled.filter(typeKey).map(name=>[typeKey(name),name]));
    const groups=uniq(setting.groups||[]);
    const types=[];
    for(const [key,name] of enabled){
      const matches=br.filter(t=>typeKey(t.category)===key);
      const item=matches.length===1?matches[0]:null;
      let state='not checked';
      if(matches.length>1||item?.attribution==='AMBIGUOUS')state='not attributable';
      else if(item?.state==='SEEN')state='matched';
      else if(item?.state==='NONE_SEEN')state='no matching records';
      else if(item?.state==='ZERO')state='measured zero';
      else if(item?.reportedStatus&&!item.alternate&&!['QUERY_NOT_ATTEMPTED','QUERY_NOT_ATTEMPTED_FOR_TABLE_PLAN','NOT_CHECKED'].includes(item.reportedStatus))state='blocked or incomplete';
      types.push({name,role:!roles?'Enabled':roles.has(key)?'Required':'Other',state});
    }
    const buckets=[];
    for(const role of ['Required','Other','Enabled']){
      const rows=types.filter(t=>t.role===role);
      if(!rows.length)continue;
      const results=uniq(rows.map(t=>t.state)).map(state=>({state,names:rows.filter(t=>t.state===state).map(t=>t.name)}));
      const summary=results.map(g=>`${g.names.length} ${g.state}`).join(' · ');
      buckets.push({role,rows,results,summary});
    }
    const total=plural(types.length,'log type')+(groups.length?' + '+plural(groups.length,'category group'):'');
    const split=roles?buckets.map(b=>`${b.rows.length} ${b.role.toLowerCase()}`).join(' · '):'';
    const records=buckets.map(b=>`${b.role}: ${b.summary}`);
    const incomplete=types.some(t=>t.state==='blocked or incomplete'||t.state==='not attributable');
    const quiet=types.some(t=>['no matching records','measured zero'].includes(t.state));
    const matched=types.filter(t=>t.state==='matched').length;
    const full=types.length>0&&matched===types.length&&!groups.length;
    const status=incomplete?'GET_EVIDENCE':full?'CONFIGURED':matched||quiet?'VERIFY_DECIDE':'none';
    return {types,buckets,total,split,records,groups,status,quiet};
  }
  function mTenantSetting(f,d){
    const key=tenantRouteKey(d.setting_id,d.workspace_id,d.destination_type);
    if(!key||!armKey(f.scope))return;
    const matches=[];
    for(const source of IDLOG){
      if(source._s!==f._s||armKey(source.scope)!==armKey(f.scope))continue;
      for(const setting of field(source,'setting_details')||[]){
        for(const dest of setting.destinations||[]){
          if(tenantRouteKey(setting.id,dest.destination,dest.destination_type)===key)matches.push({source,setting});
        }
      }
    }
    if(matches.length===1)return matches[0];
  }
  for(const [f,delivery] of tenantDeliveries){
    for(const {d,br} of delivery.routes.values()){
      if(!d.setting_id || !d.workspace_id)continue;
      const {source,setting}=mTenantSetting(f,d)||{};
      const complete=source&&field(source,'routing_evidence_complete')===true&&field(source,'settings_partial')!==true&&field(source,'settings_readable')!==false;
      const info=complete&&Array.isArray(setting.enabled)?mIdentityTypes(setting,field(source,'required_categories'),br):null;
      const enabled=info?stop(logHeads[1],'CONFIGURED',info.total,info.split):unknownStop(logHeads[1],'Enabled total not verified');
      const records=info?.records.length?stop(logHeads[3],info.status,info.records[0],info.records.slice(1).join(' · ')):unknownStop(logHeads[3],'Not verified');
      const stages=[stop(logHeads[0],'CONFIGURED',setting?.name||lastSeg(d.setting_id)),enabled,
        stop(logHeads[2],'CONFIGURED',nameOf(d.workspace_id),d.destination_type),records];
      const alt=br.length&&br.every(t=>t.alternate);
      const note=!info?'The enabled set could not be matched to one complete setting and destination.':
        alt?'Alternate destination. The scanner does not query this sink for matching records.':
        info.quiet?'A checked type with no matching records may have been unused. That does not mean export was disabled.':
        info.types.some(t=>t.state==='not checked')?'Only the listed matches have delivery evidence. An enabled type without a delivery check is not a failed export.':
        'Results apply only to this setting and destination.';
      const route=mLogPath({destId:d.workspace_id,settingId:d.setting_id},mByKey.get(f._s.id),source?[source,f]:[f],stages,info?.types.map(t=>t.name)||[],note);
      route.identity={info,delivery:f,destinationType:d.destination_type,settingName:stages[0].l};
      if(route.edge&&info)route.edge.label=info.records.join(' · ');
      mRoutes.push(route);
    }
  }
  const mDirectByScope=new Map();
  for(const f of ORDERED){
    const sid=armKey(f.subscription_id);
    if(!mDirectByScope.has(sid))mDirectByScope.set(sid,[]);
    mDirectByScope.get(sid).push(f);
    for(const target of gd(f).customer_assessment_targets || [])mLookup(target.resource_id)?.ids.add(f.finding_id);
  }
  for(const n of mNodes){
    n.search=[n.name,n.id,n.subjectLabel,...(n.review?.identity_context||[]).map(x=>x.name)].filter(Boolean).join(' ').toLowerCase();
    for(const f of n.fs)for(const id of f.related_finding_ids || [])n.ids.add(id);
    for(const link of n.links){
      const peer=mOther(link,n);
      if(link.kind!=='scope' || n===link.a)peer.fs.forEach(f=>n.ids.add(f.finding_id));
    }
    if(n.kind==='sub')(mDirectByScope.get(n.sub)||[]).forEach(f=>n.ids.add(f.finding_id));
    n.fs.forEach(f=>n.ids.delete(f.finding_id));
    n.related=n.kind==='tenant'?ORDERED.filter(f=>f._s.id!==n.key):[...n.ids].map(id=>FBYID.get(id)).filter(Boolean).sort(byOrder);
    n.shortType=n.type==='Service principal (managed identity)'?'Managed identity':n.type;
    n.qualifier=n.ref.parent_name || (n.kind==='dest'?n.id.match(/\/namespaces\/([^/]+)/i)?.[1]:'');
  }
  const mSource=f=>mByKey.get(f._s.id);
  const mCourseById=new Map(),mRouteById=new Map(),mAssignedRoutes=new Set();
  for(const r of mRoutes)for(const f of r.fs)if(!r.identity||!mRouteById.has(f.finding_id))mRouteById.set(f.finding_id,r);
  const mCourse=(f,route=null)=>{ const c={f,route,i:mCourses.length,source:mSource(f)};mCourses.push(c);
    if(!route?.identity||!mCourseById.has(f.finding_id))mCourseById.set(f.finding_id,c);
    if(route)mAssignedRoutes.add(route);return c; };
  for(const p of PRIO.items)for(const f of p.fs){
    mCourse(f,mRouteById.get(f.finding_id));
  }
  for(const route of mRoutes){
    if(!mAssignedRoutes.has(route))mCourse(route.fs.find(f=>f.control==='Sentinel ingestion')||route.fs[0],route);
  }
  const mTraceable=f=>['RBAC and PIM','AI key access','AI network exposure','AI data-plane access','Compromised identities'].includes(f.control);
  for(const f of ORDERED)if(mTraceable(f)&&!mCourseById.has(f.finding_id))mCourse(f);
  const mCtrl=uniq(ORDERED.map(f=>f.control)).sort();
  const mMatch=(s,f)=> (!s.ms || s.ms===f.status) && (!s.mc || s.mc===f.control) &&
    (!s.mu || s.mu===armKey(f.subscription_id)) && (!s.mq || mSource(f).search.includes(s.mq.trim().toLowerCase()));
  const mSubset=s=>mSelection(s).fs;
  const mFilter=s=>s.ms||s.mu||s.mc||s.mq;
  const mCurrent=s=>s.path?.at(-1);
  const mCurrentStep=s=>s.step!=null?mCourses[s.step]:null;
  const mFocus=s=>mCurrentStep(s)?.source || mCurrent(s);
  function mParse(params){
    const s=fresh({v:'landscape',path:[]});
    for(const k of ['ms','mu','mc','mq','book','bucket','term'])s[k]=params.get(k)||'';
    s.lens=['risk','work','people','scope','logs','net'].includes(params.get('lens'))?params.get('lens'):'risk';
    s.list=params.has('list');
    if(!['identities','roles','events'].includes(s.book))s.book='';
    if(!mCases.includes(s.ms))s.ms='';
    if(!mSubs.some(n=>n.sub===s.mu))s.mu='';
    if(!mCtrl.includes(s.mc))s.mc='';
    for(const i of params.getAll('node'))if(mNodes[i]?.key)s.path.push(mNodes[i]);
    if(params.has('step')&&mCourses[params.get('step')]?.f)s.step=+params.get('step');
    if(params.has('rel'))s.rel=true;
    if(params.has('no'))s.no=+params.get('no');
    for(const k of ['branch','page','a1','a2','a3','a4','trail','me','mp'])if(/^\d+$/.test(params.get(k)))s[k]=+params.get(k);
    if(s.me!=null&&!mNodes[s.me])s.me=null;
    return s;
  }
  function mHash(s){
    const q=new URLSearchParams();
    for(const k of ['ms','mu','mc','mq','no','step','branch','page','book','bucket','term','lens','a1','a2','a3','a4','trail','me','mp'])if(s[k]!=null&&s[k]!=='')q.set(k,s[k]);
    (s.path||[]).forEach(n=>q.append('node',n.i));
    if(s.rel)q.set('rel','1');
    if(s.list)q.set('list','1');
    return '#/landscape'+(q.size?'?'+q:'');
  }
  const mPlain=(s,change)=>({...s,step:null,no:null,rel:false,page:null,trail:null,me:null,mp:null,...change});
  const mButton=(key,html,title='',cls='ghost',disabled=false)=>`<button type="button" class="btn ${cls}" data-m="${esc(key)}" id="m-${esc(key)}" ${title?'title="'+esc(title)+'" aria-label="'+esc(title)+'"':''} ${disabled?'disabled':''}>${html}</button>`;
  const mChoice=(key,label,items,value)=>`<label>${label}<select id="m-${key}" data-mf="${key}">${items.map(([k,t])=>`<option value="${esc(k)}" ${String(k)===String(value)?'selected':''}>${esc(t)}</option>`).join('')}</select></label>`;
  const mNames=(k,n)=>`${n} ${mStatuses[k][0]}`;
  const mFindingLink=(fs,label,title)=>fs.length?`<a class="m-fl" href="${fs.length===FINDINGS.length?'#/findings?b=ALL':esc(toHash(fresh({v:'findings',f:{ids:idsOf(fs),label}})))}">${title} ${mIcon('next')}</a>`:'';
  function mHeader(s){
    if(s.book)return `<div class="loc"><h1 id="vh" tabindex="-1">Identities &amp; access</h1></div><div class="tools">${mButton('map',mIcon('prev')+'Landscape')}</div>`;
    const fs=mSubset(s), c=mCurrentStep(s);
    const label=`${fs.length.toLocaleString()}${mFilter(s)?' of '+FINDINGS.length.toLocaleString():''} findings`;
    const info=fs.length>mWindowSize&&mFilter(s)?label:mFindingLink(fs,'Landscape',label);
    return `<div class="loc"><h1 id="vh" tabindex="-1">Landscape</h1>${info || '0 findings'}</div>
      <div class="tools">${backBtn('prev')}${mxButtons()}${c?mButton('exit',mIcon('close')+'Close chapter'):mButton('start','Explain','Explain this view or choose a chapter','')}</div>`;
  }
  const mEligible=(s,t)=>mMatch(s,t.f)||t.route?.fs.some(f=>mMatch(s,f));
  const mStepFinding=(s,c)=>c.route?.fs.find(f=>f._no===s.no&&mMatch(s,f)) || (mMatch(s,c.f)?c.f:c.route?.fs.find(f=>mMatch(s,f))) || c.f;
  function mFilterBar(s){
    return `${inventoryNotice()}<section class="m-filters" aria-label="Landscape filters">
      ${mChoice('ms','Status',[['','All statuses'],...mCases.map(k=>[k,mStatuses[k][0]])],s.ms)}
      ${mChoice('mc','Control',[['','All controls'],...mCtrl.map(k=>[k,k])],s.mc)}
      ${mChoice('mu','Subscription',[['','All subscriptions'],...mSubs.map(n=>[n.sub,n.name])],s.mu)}
      <label>Resource or identity<span class="m-search">${mIcon('search')}<input id="m-mq" type="search" data-mf="mq" spellcheck="false" value="${esc(s.mq)}" placeholder="Name or ID · Enter to open"></span></label>
      ${mButton('reset',mIcon('reset')+'Reset','Reset landscape','ghost',!mFilter(s)&&!mFocus(s)&&s.a1==null&&s.me==null&&s.mp==null&&!s.list&&(!s.lens||s.lens==='risk'))}
    </section>`;
  }
  const mJumpers=[['priorities','Priorities',t=>t.f.priority_number],['logging','Log paths',t=>t.route],['access','Access',t=>t.f.control==='RBAC and PIM'],['network','Network',t=>t.f.control==='AI network exposure']];
  function mExplainBar(s,c){
    const steps=mxChapters(s),i=steps.indexOf(c);
    const first=Math.floor(i/mWindowSize)*mWindowSize;
    const items=steps.slice(first,first+mWindowSize).map((t,j)=>{const f=mStepFinding(s,t);return [t.i,`${first+j+1}. ${f.control} · ${t.source.name}${t.route?.setting?' / '+lastSeg(t.route.setting):''}`]});
    return `${inventoryNotice()}<section class="m-explain" aria-label="Walkthrough controls">
      ${mButton('previous',mIcon('prev'),'Previous step','ghost',!i)}
      ${mButton('next',mIcon('next'),'Next step','ghost',i===steps.length-1)}
      ${mChoice('step',`Chapter ${i+1} of ${steps.length}`,items,c.i)}
      <div class="m-jumps">${mJumpers.map(([key,label,match])=>`<button data-m="jump-${key}" id="m-jump-${key}" ${steps.some(match)?'':'disabled'}>${label}</button>`).join('')}</div></section>`;
  }
  function mCrumb(s){
    const n=mFocus(s);
    if(!n)return '';
    const sub=n.sub&&mByKey.get(mSub(n.sub));
    const path=[];
    for(let p=n.parent;p&&p!==mTenant&&!path.includes(p);p=p.parent)path.unshift(p);
    return `<nav class="m-crumb" aria-label="Map path"><button data-m="home">${s.list?'List · '+(mxLabels[s.lens]||'Risk areas'):'Estate map'}</button>${path.map(scope=>`${mIcon('next')}<button data-m="node-${scope.i}" title="${esc(scope.id)}">${meGlyph(scope,'m-cz')}${esc(scope.name)}</button>`).join('')}${mIcon('next')}<strong aria-current="location">${meGlyph(n,'m-cz')}${esc(n.name)}</strong></nav>`;
  }
  function mLegend(fs){
    return `<div class="m-legend"><div title="Each ring counts direct findings on that item.">${mCounts(fs).map(([k,n])=>`<span>${gl(mStatuses[k][2])}${mStatuses[k][0]} <b>${n}</b></span>`).join('')}</div>
      <div><span><i></i>Scope</span><span><i class="m-solid"></i>Confirmed link</span><span><i class="m-dashed"></i>Partial or unverified</span></div></div>`;
  }
  function mRing(n,fs){
    const counts=mCounts(fs),worst=counts[0]?.[0];
    let offset=0;
    const arcs=counts.map(([k,v])=>{
      const size=v*100/fs.length, gap=counts.length>1?Math.min(1.25,size/4):0;
      const arc=`<circle cx="30" cy="30" r="26.5" pathLength="100" transform="rotate(-90 30 30)" fill="none" stroke="var(${mStatuses[k][1]})" stroke-width="4.5" stroke-dasharray="${size-gap} ${100-size+gap}" stroke-dashoffset="${-offset}"/>`;
      offset+=size;return arc;
    }).join('');
    return `<span class="m-ring" style="color:var(${worst?mStatuses[worst][1]:'--act-2'})"><svg viewBox="0 0 60 60" aria-hidden="true"><circle cx="30" cy="30" r="26.5" fill="white" stroke="#9db2c3" stroke-width="2"/>${arcs}</svg>${n.members?`<b class="m-total" style="font-size:${Math.min(18,54/String(n.members.length).length)}px">${n.members.length}</b>`:meGlyph(n,'m-az')}</span>`;
  }
  function mDirectory(s,fs){
    if(!mFilter(s))return mNodes;
    const direct=new Set(fs.map(mSource)),q=(s.mq||'').trim().toLowerCase();
    return mNodes.filter(n=>direct.has(n)||(!s.mc&&!s.ms&&(!s.mu||s.mu===n.sub)&&(!q||n.search.includes(q))));
  }
  function mPeerType(n){
    const type=meArmType(n.id);
    if(type==='microsoft.cognitiveservices/accounts/deployments')return 'Model deployment';
    if(type==='microsoft.eventhub/namespaces/authorizationrules')return 'Event Hubs authorization rule';
    return meTypeName(n);
  }
  function mNeighborhood(s){
    const center=mFocus(s),visible=mFilter(s)?new Set(mSelection(s).directory):null;
    const types=new Map(),owner=new Map();
    for(const e of center.links){
      const n=mOther(e,center);
      if(owner.has(n)||visible&&!visible.has(n))continue;
      const key=[meArmType(n.id),n.inv?.kind,meIconKey(n),mPeerType(n)].join('|').toLowerCase();
      if(!types.has(key))types.set(key,[]);
      types.get(key).push(n);owner.set(n,n);
    }
    const peers=[];
    for(const members of types.values()){
      if(members.length===1){peers.push(members[0]);continue}
      members.sort((a,b)=>a.name.localeCompare(b.name)||a.i-b.i);
      const first=members[0],type=mPeerType(first);
      const name=({'Model deployment':'Model deployments','User':'Users','Group':'Groups','Managed identity':'Managed identities',
        'Subscription':'Subscriptions','Management group':'Management groups','Foundry project':'Foundry projects','Private endpoint':'Private endpoints',
        'Log Analytics workspace':'Log Analytics workspaces','Enterprise application':'Enterprise applications'})[type]||type;
      const group={name,type,members,i:first.i,kind:first.kind,fs:members.flatMap(n=>n.fs)};
      for(const n of members)owner.set(n,group);
      peers.push(group);
    }
    const lines=new Map();
    for(const e of center.links){
      const peer=owner.get(mOther(e,center));if(!peer)continue;
      if(!lines.has(peer))lines.set(peer,[]);
      lines.get(peer).push(e);
    }
    return {peers,lines,count:owner.size};
  }
  const mLayouts=new WeakMap();
  function mLayout(s){
    if(mLayouts.has(s))return mLayouts.get(s);
    const center=mFocus(s),map=new Map();
    const put=(n,x,y,size=48,w=180,side='')=>map.set(n,{x,y,size,w,side});
    const {peers,lines,count}=mNeighborhood(s);
    const sorted=peers.sort((a,b)=>Number(b===center.parent)-Number(a===center.parent)||Number(b.kind==='identity')-Number(a.kind==='identity')||a.i-b.i);
    // Radial neighborhood: identities west, network north, logging south, scope and dependencies east.
    const sectorOf=node=>{
      const kinds=new Set(lines.get(node).map(e=>e.kind));
      if(node.kind==='identity')return 'west';
      if(kinds.has('pe')||meIconKey(node.members?.[0]||node)==='pe')return 'north';
      if(kinds.has('logs')||node.kind==='dest'||meIconKey(node.members?.[0]||node)==='law')return 'south';
      return 'east';
    };
    const west=[],east=[],edges=[];
    for(const node of sorted){
      const sector=sectorOf(node);
      if(sector==='west')west.push(node);else if(sector==='east')east.push(node);else edges.push([node,sector]);
    }
    for(const [node,sector] of edges){
      const side=west.length<east.length?west:east;
      if(sector==='north')side.unshift(node);else side.push(node);
    }
    const large=west.length>east.length?west:east,small=large===east?west:east;
    while(large.length>small.length+1)small.push(large.pop());
    const rows=Math.max(west.length,east.length),size=rows>=5?40:50;
    const min=Math.max(218,rows*60+8);
    put(center,50,43,74,196);
    for(const [list,dir] of [[west,-1],[east,1]])list.forEach((node,i)=>{
      const u=(2*i+1-list.length)/Math.max(list.length,1);
      const y=50+u*(list.length===2?57:48);
      const x=50+dir*24*Math.sqrt(1-.84*u*u);
      put(node,x,y,size,180,dir<0?'west':'east');
    });
    const layout={map,min,lines,count};
    mLayouts.set(s,layout);
    return layout;
  }
  function mNode(n,pos,fs,center){
    const a=mCounts(fs).map(([k,v])=>mNames(k,v)).join(', ');
    const group=!!n.members;
    const title=group?`${n.members.length} ${n.name} · show members\n${a||'No direct findings'}`:`${n.name} · ${meTypeName(n)}\n${a||'No direct findings'}\n${n.id}`;
    const meta=group?'Show members':mPeerType(n);
    const label=!group&&meIconKey(n)==='project'&&n.parent===center&&center&&n.name.startsWith(center.name+'/')?n.name.slice(center.name.length+1):n.name;
    const destination=mCurrentStep(state)?.route?.dest;
    const destSub=n===destination&&mByKey.get(mSub(n.sub));
    const style=`--size:${pos.size}px;--w:${pos.w}px;--span:${Math.min(pos.x,100-pos.x)}%;left:${pos.x}%;top:${pos.y}%`;
    const target=group?`data-group="${n.i}" aria-controls="m-members" aria-expanded="false"`:`data-node="${n.i}"`;
    return `<button type="button" class="m-node${n===center?' m-selected':''}${pos.size>=60?' m-hub':''}${pos.side?' m-'+pos.side:''}" id="mn${n.i}" ${target} style="${style}" title="${esc(title)}" aria-label="${esc(title.replaceAll('\n',' · '))}" ${n===center?'aria-current="true"':''}>
      ${mRing(n,fs)}<span class="m-title"><b>${group?meGlyph(n.members[0],'m-cz'):''}${esc(label)}</b><span>${esc(meta)}${group?' +':''}</span>${destSub&&destSub!==n?`<span>${esc(destSub.name)}</span>`:''}</span></button>`;
  }
  let mDrawn=[],mResize=null,mCaseResize=null,mPlace=null;
  let mQuiet;
  function mStop(){
    mResize?.disconnect();mResize=null;mDrawn=[];
    mCaseResize?.disconnect();mCaseResize=null;
    meUnmount();
    mxUnmount();
  }
  function mConnect(map,lines){
    const wrap=$('m-plot');if(!wrap)return;
    const w=wrap.clientWidth,h=wrap.clientHeight;
    const svg=$('m-edges');let html='';
    mDrawn=[];
    const focus=mFocus(state);
    const {f,course}=mxReading(state);
    const match=f&&mSource(f)===focus?(course?.route?.edge||mGrants.get(armKey(field(f,'assignment_id')))):null;
    if(lines)for(const [peer,links] of lines){
      const direct=links.filter(e=>e.kind!=='scope');
      const edges=direct.length?direct:links;
        const e=edges[0],forward=e.a===focus;
      const same=edges.every(link=>link.kind===e.kind&&(link.a===focus)===forward);
      mDrawn.push({a:forward?focus:peer,b:forward?peer:focus,kind:same?e.kind:'linked',
        confirmed:edges.every(link=>link.confirmed),direction:same,active:edges.length===1&&e===match&&!peer.members,
        label:peer.members||edges.length>1?plural(edges.length,'recorded link'):e.label});
    }
    const xy=n=>[map.get(n).x*w/100,map.get(n).y*h/100];
    for(const [i,e] of mDrawn.entries()){
      const [x1,y1]=xy(e.a),[x2,y2]=xy(e.b);
      const dx=x2-x1,dy=y2-y1,confirmed=e.confirmed;
      const scope=e.kind==='scope', grant=e.kind==='grant', active=e.active;
      const cls=scope?'scope':grant?'grant':e.kind==='logs'?'logs':'link';
      const sign=Math.sign(dx)||1;
      let d;
      if(focus&&e.a!==focus&&e.b!==focus&&Math.abs(dx)>w*.42){
        const lane=Math.min(y1,y2)<h*.48?7:h-9;
        d=`C${x1+sign*60},${lane} ${x2-sign*60},${lane} ${x2},${y2}`;
      }else if(Math.abs(dy)>Math.abs(dx))d=`C${x1},${y1+dy*.5} ${x2},${y1+dy*.5} ${x2},${y2}`;
      else d=`C${x1+dx*.5},${y1} ${x1+dx*.5},${y2} ${x2},${y2}`;
      const full=`M${x1},${y1} `+d;
      const title=e.a.name+' → '+e.b.name+' · '+e.label+(confirmed?'':' · not confirmed');
      const dir=!scope&&e.direction!==false&&Math.hypot(dx,dy)>104;
      html+=`<g data-edge="${i}" class="m-line ${cls}${active?' lit':''}${confirmed?'':' dash'}"><title>${esc(title)}</title>
        <path class="under" d="${full}"/><path id="me${i}" class="wire" d="${full}"/>${dir?`<path class="tip" data-t="${e.kind==='pe'?.33:e.kind==='linked'?.7:.52}" d="M-4 -4 1 0-4 4"/>`:''}
        ${active&&confirmed?`<circle r="4.5" class="m-traveller" style="offset-path:path('${full}')"/>`:''}</g>`;
    }
    svg.innerHTML=html;
    for(const a of svg.querySelectorAll('.tip')){
      const path=a.previousElementSibling, l=path.getTotalLength()*Number(a.dataset.t);
      const p=path.getPointAtLength(l),q=path.getPointAtLength(l+1);
      a.setAttribute('transform',`translate(${p.x},${p.y}) rotate(${Math.atan2(q.y-p.y,q.x-p.x)*180/Math.PI})`);
    }
  }
  function mLinks(n){
    return n.links.length?`<details class="m-links" id="m-connections"><summary>All recorded links (${mFmt(n.links.length)})</summary><div></div></details>`:'';
  }
  // The scroll range and keyboard indices cover the entire result, independently of mounted rows.
  function mRows(host,items,{label,height,row,activate,selected,search,position,wrapSelected=false}){
    const prefix=host.id;
    host.innerHTML=`${search?`<div class="m-query"><input type="search" aria-label="${esc(search)}" placeholder="${esc(search)}" spellcheck="false"><span role="status"></span></div>`:''}
      <div class="m-scroll" id="${prefix}-list" tabindex="0" aria-label="${esc(label)}" role="listbox"><div></div></div>`;
    const input=host.querySelector('input'),box=host.querySelector('.m-scroll'),pad=box.firstElementChild;
    let list=items,current=Math.max(0,items.indexOf(selected));
    const id=i=>prefix+'-opt-'+i;
    // Only the selected Direct finding can grow. Keep the other rows virtual and fixed-height.
    const expanded=wrapSelected?items.indexOf(selected):-1;
    let extra=0;
    const offset=i=>i*height+(i>expanded?extra:0);
    const indexAt=y=>Math.floor((y-Math.min(extra,Math.max(0,y-expanded*height)))/height);
    function paint(){
      const from=Math.max(0,indexAt(box.scrollTop)-2);
      const to=Math.min(list.length,indexAt(box.scrollTop+box.clientHeight)+4);
      const indices=Array.from({length:to-from},(_,j)=>from+j);
      if(expanded>=0&&expanded<from)indices.unshift(expanded);
      if(expanded>=to)indices.push(expanded);
      pad.innerHTML=indices.map(i=>{
        const item=list[i];
        return `<div role="option" id="${id(i)}" data-row="${i}" aria-setsize="${list.length}" aria-posinset="${i+1}" aria-selected="${item===selected}" class="${i===current?'m-cursor':''}" style="top:${offset(i)}px;height:${offset(i+1)-offset(i)}px">${row(item)}</div>`;
      }).join('');
      if(current>=from&&current<to)box.setAttribute('aria-activedescendant',id(current));else box.removeAttribute('aria-activedescendant');
      if(position)position.top=box.scrollTop;
    }
    const choose=item=>{
      selected=item;current=list.indexOf(item);paint();activate(item);
    };
    function jump(i){
      current=Math.min(list.length-1,Math.max(i,0));
      if(offset(current)<box.scrollTop)box.scrollTop=offset(current);
      else if(offset(current+1)>box.scrollTop+box.clientHeight)box.scrollTop=Math.min(offset(current),offset(current+1)-box.clientHeight);
      paint();
    }
    function filter(initial=false){
      const q=input?.value.trim().toLowerCase();
      list=q?items.filter(n=>n.search.includes(q)):items;
      if(input)input.nextElementSibling.textContent=list.length?`${mFmt(list.length)} of ${mFmt(items.length)}`:'No matches';
      if(position)position.query=input.value;
      pad.style.height=`${list.length*height}px`;
      if(initial&&position?.top){box.scrollTop=position.top;current=Math.floor(box.scrollTop/height);paint()}
      else jump(initial?current:0);
    }
    if(input){
      input.value=position?.query||'';
      input.oninput=()=>filter();
      input.onkeydown=e=>{
        if(!list.length)return;
        if(e.key==='ArrowDown'||e.key==='ArrowUp'){e.preventDefault();box.focus({preventScroll:true});jump(e.key==='ArrowDown'?0:list.length-1)}
        if(e.key==='Enter'){e.preventDefault();choose(list[0])}
      };
    }
    box.onscroll=paint;
    box.onclick=e=>{const el=e.target.closest('[data-row]');if(el)choose(list[+el.dataset.row])};
    box.onkeydown=e=>{
      if(!list.length)return;
      const page=Math.max(1,Math.floor(box.clientHeight/height));
      const next={Home:0,End:list.length-1,ArrowDown:current+1,ArrowUp:current-1,PageDown:current+page,PageUp:current-page}[e.key];
      if(next!=null){e.preventDefault();jump(next)}
      if(e.key==='Enter'||e.key===' '){e.preventDefault();jump(current);choose(list[current])}
    };
    filter(true);
    if(expanded>=0){
      const measure=()=>{
        const option=$(id(expanded));
        if(!option)return;
        const needed=Math.max(0,option.firstElementChild.offsetHeight-height);
        if(needed===extra)return;
        extra=needed;
        pad.style.height=offset(list.length)+'px';
        box.style.height=`max(var(--list-height),${height+extra+1}px)`;
        if(current===expanded&&box.scrollTop<=offset(current+1)&&box.scrollTop+box.clientHeight>=offset(current))jump(current);
        else paint();
      };
      measure();
      mCaseResize=new ResizeObserver(measure);
      mCaseResize.observe(box);
    }
  }
  function mMemberRow(n){
    return `<span class="m-member" data-member="${n.i}" title="${esc(n.name+' · '+meTypeName(n)+'\n'+n.id)}">${meGlyph(n)}
      <span><b>${esc(n.name)}</b><small>${esc(n.id||mPeerType(n))}</small></span>${mIcon('next')}</span>`;
  }
  function mGroupRow(n){
    const counts=mCounts(n.fs.filter(f=>mMatch(state,f)));
    const info=counts.map(([k,v])=>mNames(k,v)).join(' · ')||'No direct findings';
    return `<span class="m-member" data-member="${n.i}" title="${esc(n.name+' · '+meTypeName(n)+'\n'+n.id)}">${meGlyph(n)}
      <span><b>${esc(n.name)}</b><small>${counts.length?gl(mStatuses[counts[0][0]][2]):''}${esc(info)}</small><span class="sr">${esc(n.id)}</span></span>${mIcon('next')}</span>`;
  }
  function mRecordList(details,links,n){
    if(!details)return;
    details.ontoggle=()=>{
      if(!details.open||details.querySelector('.m-scroll'))return;
      const host=details.lastElementChild;
      host.id=details.id+'-items';
      const peer=e=>n?mOther(e,n):e.a;
      const label=e=>e.kind==='scope'&&e.b===n?'In scope':e.label+(e.confirmed?'':' · not confirmed');
      const detail=document.createElement('div');
      detail.className='m-link-reading';details.appendChild(detail);
      const show=e=>{
        detail.innerHTML=`<button data-m="node-${peer(e).i}">${esc(peer(e).name)}</button> · ${esc(label(e))}
          ${!n?`<p>Assigned at <button data-m="node-${e.b.i}">${esc(e.b.name)}</button></p>`:''}
          ${e.detail?`<p>${esc(e.detail)}</p>`:''}${e.ref?identifier({id:e.ref,id_label:e.kind==='grant'?'Assignment ID':e.kind==='logs'?'Setting ID':'Reference ID',name:e.label}):''}`;
      };
      mRows(host,links,{label:details.querySelector('summary').textContent,height:48,
        row:e=>`<span class="m-member">${meGlyph(peer(e))}<span><b>${esc(peer(e).name)}</b><small>${esc(label(e))}</small></span></span>`,
        activate:show,selected:links[0]});
      show(links[0]);
    };
  }
  let mExpanded=null;
  function mDetailMount(s,map){
    const n=mFocus(s),{all,f,isRelated}=mxReading(s);
    if(!n)return;
    if($('m-findings')){
      const rowHeight=isRelated?46:30;
      const seen=new Set(),repeated=new Set();
      if(!isRelated)for(const item of all){
        if(seen.has(item.control))repeated.add(item.control);
        seen.add(item.control);
      }
      $('m-findings').style.setProperty('--list-height',Math.min(all.length,isRelated?4:7)*rowHeight+'px');
      $('m-findings').classList.toggle('m-direct',!isRelated);
      mRows($('m-findings'),all,{label:isRelated?'Related findings':'Direct findings',height:rowHeight,selected:f,wrapSelected:!isRelated,
        row:item=>{
          const [label,color,glyph]=mStatuses[item.status];
          const title=(!isRelated&&item===f)||repeated.has(item.control)?item.title:item.control;
          return `<span class="m-case" data-no="${item._no}" title="${esc(item.control+' · '+item.title)}"><span style="color:var(${color==='--ver-g'?'--ver':color})">${gl(glyph)}${label}</span>
            <span><b>${esc(title)}</b>${isRelated?`<small>${esc(mSource(item).name)}</small>`:''}</span><small>#${item._no}</small></span>`;
        },activate:item=>{
          if(item!==f)mRun({...s,no:item._no,rel:isRelated,trail:null},{replace:true,keepScroll:true,focus:'#m-findings-list'});
        }});
    }
    if($('m-grants'))mRecordList($('m-grants'),mKeyGrants(s,f).grants);
    mRecordList($('m-connections'),n.links,n);
    const drawer=$('m-members'),key=mSelection(s).key;
    if(mExpanded&&(n!==mExpanded.center||key!==mExpanded.key))mExpanded=null;
    for(const [group,pos] of map){
      if(!group.members)continue;
      const btn=$('mn'+group.i);
      const open=(focus=true)=>{
        const old=$('m-plot').querySelector('[aria-expanded=true]');
        if(old)old.setAttribute('aria-expanded','false');
        if(focus)mExpanded={center:n,key,i:group.i};
        btn.setAttribute('aria-expanded','true');
        drawer.hidden=false;drawer.dataset.side=pos.side;
        for(const el of $('m-plot').querySelectorAll('.m-node'))el.inert=el.classList.contains('m-'+pos.side);
        drawer.setAttribute('aria-label',group.name);
        drawer.innerHTML=`<div class="m-drawer-head">${meGlyph(group.members[0])}<strong>${esc(group.name)} · ${mFmt(group.members.length)}</strong>
          <button id="m-hide-members" aria-label="Collapse ${esc(group.name)}">${mIcon('close')}</button></div><div id="m-member-rows"></div>`;
        $('m-hide-members').onclick=()=>{
          mExpanded=null;drawer.hidden=true;drawer.innerHTML='';btn.setAttribute('aria-expanded','false');
          for(const el of $('m-plot').querySelectorAll('.m-node'))el.inert=false;
          btn.focus({preventScroll:true});
        };
        mRows($('m-member-rows'),group.members,{label:group.name,height:50,row:mGroupRow,search:'Filter by name or ID',position:mExpanded,activate:mMove});
        if(focus)drawer.querySelector('input').focus({preventScroll:true});
      };
      btn.onclick=()=>btn.getAttribute('aria-expanded')==='true'?$('m-hide-members').click():open();
      if(mExpanded?.i===group.i)open(false);
    }
  }
  function mIdentityPanel(s,c,f){
    const {info,delivery}=c.route.identity;
    const peers=mCourses.filter(t=>t.route?.identity?.delivery===delivery&&mEligible(s,t));
    const routes=peers.map(t=>{
      const {info,settingName,destinationType}=t.route.identity;
      const summary=info?`${info.types.length} enabled${info.split?' · '+info.split:''}`:'Enabled total not verified';
      return `<button type="button" aria-pressed="${t===c}" data-m="route-${t.i}" title="${esc(t.route.dest.id)}"><b>${esc(settingName)}</b><span>${esc(destinationType)} · ${esc(summary)}</span></button>`;
    }).join('');
    const detail=(info?.buckets||[]).map(b=>b.results.map(g=>`<div class="ml-type"><b>${b.role} · ${g.names.length} ${g.state}</b><span>${g.names.map(esc).join(', ')}</span></div>`).join('')).join('');
    const related=c.route.fs.find(x=>x!==f);
    return `<section class="ml-route"><h4>Setting and destination</h4>${routes}
      <h4>Delivery for this route</h4>${detail||'<p>Enabled types could not be verified.</p>'}
      ${info?.groups.length?`<p>Category groups: ${info.groups.map(esc).join(', ')}. Group membership is not counted as individual types.</p>`:''}
      ${identifier({id:c.route.setting,id_label:'Setting ID',name:c.route.identity.settingName})}
      ${identifier({id:c.route.dest.id,id_label:'Destination ID',name:c.route.dest.name})}
      ${related?`<a class="m-fl" href="${esc(evHref(related,{f:{ids:idsOf(c.route.fs),label:'Identity logging'}}))}">${related===delivery?'Delivery':'Configuration'} evidence #${related._no}${mIcon('next')}</a>`:''}</section>`;
  }
  function mPanel(s,n,fs){
    const c=mCurrentStep(s),{direct,related,isRelated,all,f,course}=mxReading(s);
    const pick=c?'':`<div class="m-tabs">${[['direct',direct],['related',related]].map(([k,fset])=>`<button id="m-${k}" data-m="${k}" aria-pressed="${isRelated===(k==='related')}">${cap(k)} <b>${fset.length}</b></button>`).join('')}</div>`;
    const header=`<div class="m-subtitle">${meGlyph(n,'m-hz')}${esc(meTypeName(n))}${c&&f.priority_number?` · Priority ${f.priority_number}`:''}</div>
      <div class="m-head"><h2 id="m-detail" tabindex="-1">${esc(n.name)}</h2>${mButton(c?'exitSide':'close',mIcon('close'),c?'Close chapter':'Back one level')}</div>
      ${identifier(n.ref)}${pick}`;
    const context=mNodeContext(n)+mLinks(n);
    if(!f)return header+`<p class="m-muted">No ${isRelated?'related':'direct'} findings${mFilter(s)?' match the filters':''}.</p>`+context;
    const g=gd(f),d=f.decision||{};
    const lines=items=>(items||[]).map(i=>`<span>${i.label?'<b>'+esc(i.label)+': </b>':''}${pathText(pluralize(i.text))}</span>`).join('');
    const existing=lines(course?.route&&f.status==='INFO'?d.existing?.filter(item=>item.label!==g.customer_status_label):d.existing),missing=lines(d.missing);
    const summary=g.customer_missing_summary||g.concrete_result||f.title;
    const action=g.customer_short_action||d.action?.[0]?.text;
    const score=mStatuses[f.status];
    const tone=f.status==='UNKNOWN'?'Could not verify':f.status==='INFO'?'What the query showed':f.status==='PASS'||f.status==='NOT_APPLICABLE'?'Result':f.status==='REVIEW'?'What to verify':'What’s missing';
    // Keep deep links usable for very large selections. The scrollable register retains all rows.
    const page=mPage(all.length,Math.floor(all.indexOf(f)/mWindowSize),mWindowSize);
    const list=all.includes(f)?all.slice(page.from,page.to):[f];
    const selected=c?'':'<div id="m-findings"></div>';
    const href=evHref(f,{f:{ids:idsOf(list),label:n.name+' · '+(isRelated?'Related':'Direct')}});
    const matchingIdentity=course?.route?.identity&&course.route.fs.includes(f);
    const positive=f.status==='PASS'||f.status==='NOT_APPLICABLE';
    const label=page.last?`Findings ${page.from+1}–${page.to}`:`Findings (${list.length})`;
    return header+`<div class="m-pick">${selected}<article class="m-selected-finding" data-finding="${f._no}">
      <h3><span>#${f._no}</span> ${esc(f.control)}</h3>
      ${isRelated?`<button class="m-ref" data-m="node-${mSource(f).i}">Subject: ${esc(mSource(f).name)} ${mIcon('next')}</button>`:''}
      <div class="m-result" style="color:var(${score[1]==='--ver-g'?'--ver':score[1]})">${gl(score[2])}${esc(g.customer_status_label||score[0])}<span>${esc(SEV_LABEL[severityOf(f)])}</span></div>
      <dl class="m-review"><dt>${tone}</dt><dd>${pathText(pluralize(positive?f.title:summary))}</dd>
        ${action?`<dt>Next step</dt><dd>${pathText(pluralize(action))}</dd>`:''}</dl>
      <div class="m-actions"><a href="${esc(href)}" id="m-evidence">Evidence #${f._no}${mIcon('next')}</a>${mFindingLink(list,n.name+' · '+(isRelated?'Related':'Direct'),label)}</div>
      ${positive?`<details class="m-fold"><summary>Full result</summary><p>${pathText(pluralize(summary))}</p></details>`:''}
      ${f.control==='AI key access'?mGrantPanel(s,f):''}
      ${matchingIdentity?mIdentityPanel(s,course,f):''}
      <details class="m-fold"><summary>Full finding and observations</summary><p>${esc(f.title)}</p><dl class="m-review">
      ${existing?`<dt>What exists</dt><dd>${existing}</dd>`:''}${missing?`<dt>${tone}</dt><dd>${missing}</dd>`:''}
      ${d.action?.length?`<dt>Actions</dt><dd>${lines(d.action)}</dd>`:''}</dl></details>
      </article>${context}</div>`;
  }
  function mStageModel(c,f){
    if(c.route)return {title:'Log path',nodes:c.route.stops};
    if(f.control==='AI network exposure'){
      const def=field(f,'network_acl_default_action'),ip=field(f,'search_ip_rule_count');
      const nodes=[stop('AI service','CONFIGURED',c.source.name),stop('Public network',field(f,'public_network_access')?'CONFIGURED':'GET_EVIDENCE',field(f,'public_network_access')||'Not checked')];
      if(def)nodes.push(stop('Firewall default','CONFIGURED',def));
      else if(ip!=null&&c.source.icon==='search')nodes.push(stop('IP rules','CONFIGURED',String(ip)));
      nodes.push(stop('Exposure',NODE_BAND[bandOf(f)]||'none',field(f,'posture')||gd(f).customer_status_label));
      return {title:'Network configuration',nodes};
    }
    if(f.control==='AI key access'){
      const grants=field(f,'matching_assignments')||[];
      return {title:'Key permissions',nodes:[stop('AI service','CONFIGURED',c.source.name),
        stop('Local authentication',field(f,'local_auth_disabled')==null?'GET_EVIDENCE':field(f,'authentication_setting_status')==='FAIL'?'FIX_NOW':field(f,'local_auth_disabled')?'CONFIGURED':'VERIFY_DECIDE',field(f,'local_auth_disabled')==null?'Not verified':field(f,'local_auth_disabled')?'Disabled':'Enabled'),
        stop('Matching grants',field(f,'permission_evidence_complete')?'CONFIGURED':'GET_EVIDENCE',grants.length||field(f,'permission_evidence_complete')?plural(grants.length,'assignment'):'Not verified','Potential, not use'),
        stop('Assessment',NODE_BAND[bandOf(f)]||'none',gd(f).customer_status_label)]};
    }
    const grant=c.source.links.find(e=>e.kind==='grant'&&armKey(e.ref)===armKey(field(f,'assignment_id')));
    if(grant)return {title:'Role assignment',nodes:[stop(c.source.type,'CONFIGURED',c.source.name),stop('Role','CONFIGURED',grant.label),stop('Assigned scope','CONFIGURED',grant.b.name),stop('Assessment',NODE_BAND[bandOf(f)]||'none',gd(f).customer_status_label)]};
    return {title:f.control,nodes:[]};
  }
  function mTrace(s,c,local=null){
    const f=local?local.f:mStepFinding(s,c),{title,nodes}=local||mStageModel(c,f);
    if(!nodes.length)return `<section class="m-trace"><div class="m-trace-heading"><h2>${esc(f.title)}</h2></div><p>${pathText(pluralize(gd(f).customer_missing_summary))}</p></section>`;
    const fail=nodes.findIndex(n=>n.st!=='CONFIGURED'),end=fail<0?nodes.length-1:fail;
    const metric=100/nodes.length,travel=end*metric;
    const target=nodes[end],note=local?.note||c?.route?.desc ||gd(f).customer_missing_summary||f.title;
    const tone={CONFIGURED:'--ok',GET_EVIDENCE:'--ev',FIX_NOW:'--fix',VERIFY_DECIDE:'--ver-g',none:'--na'}[target.st];
    const cross=c?.route?.dest?.sub&&c.source.sub&&c.route.dest.sub!==c.source.sub;
    const related=mSource(f)!==mFocus(s);
    return `<section class="m-trace" aria-label="Evidence sequence" data-finding="${f._no}" style="--steps:${nodes.length};--offset:${metric/2}%;--travel:${travel}%;--end:var(${tone})">
      <div class="m-trace-heading"><h2>#${f._no} · ${cross?'Cross-subscription log path':esc(title)}</h2><span>${related?'Related subject: '+esc(mSource(f).name):'Evidence, not live traffic'}</span>${mxPathNav(s)}</div>
      <div class="m-stages"><div class="m-axis"></div><div class="m-track"></div><div class="m-pulse"></div>${nodes.map((n,i)=>`<div class="m-stage ${i===end?'m-end':''}">
        <strong>${esc(n.head)}</strong><span class="m-stop">${gl(n.st,'lg')}</span>
        <div>${esc([n.l,n.v].filter(Boolean).join(' · ')||'—')}${n.l2?'<br>'+esc(n.l2):''}</div></div>`).join('')}</div>
      <div class="m-note">${pathText(pluralize(c?.route?note:gd(f).customer_status_reason||f.title))}</div></section>`;
  }
  function landscapeHtml(s){
    if(s.book)return mAccessHtml(s);
    if(mIsGroup(s))return s.list?mxAtlas(s):meEstate(s);
    const {fs,directory}=mSelection(s),n=mFocus(s),c=mCurrentStep(s);
    const {map,min,count}=mLayout(s);
    const hint=[...map.keys()].some(peer=>peer.members)?'Select a count to see members':'';
    const contents=[...map].map(([node,pos])=>mNode(node,pos,node.fs.filter(f=>mMatch(s,f)),n)).join('');
    const tools=`<div class="m-tools"><button data-m="directory" id="m-browse">${mIcon('list')}Browse all ${mFmt(directory.length)}</button></div>`;
    const board=`<div class="m-context">Resource context · ${plural(count,mFilter(s)?'matching neighbor':'neighbor')}<span>${hint}</span></div>
      <div class="m-field"><div class="m-stagebox"><div class="m-plot" style="min-height:${min}px" id="m-plot">
      <svg id="m-edges" width="100%" height="100%" aria-hidden="true"></svg>${contents}</div></div><section id="m-members" hidden></section></div>`;
    const trace=mxCurrentTrace(s);
    return `<div id="mesh" class="${trace?'m-explaining':''}">${c?mExplainBar(s,c):mFilterBar(s)}
      <div class="m-space m-drilled"><div class="m-left">
      <div class="m-map">${mCrumb(s)}${!c?tools:''}${board}</div>
      ${trace}</div>
      <aside class="m-aside" aria-label="Selection details">${mPanel(s,n,fs)}</aside></div>
      ${mLegend(fs)}<div class="sr" role="status" id="m-live"></div></div>`;
  }
  const mRun=(s,o={})=>navigate(s,{focus:'heading',...o});
  function mMove(node){
    if(!node)return;
    if(node===mFocus(state)&&!mCurrentStep(state)){$('m-detail')?.focus();return}
    const path=[...(state.path||[])],index=path.indexOf(node);
    mRun(mPlain(state,{path:index<0?[...path,node]:path.slice(0,index+1),rel:null,branch:state.branch??node.i}),{focus:'#m-detail'});
  }
  function mExplain(i,replace=false){
    if(i==null)return;
    mRun({...state,step:i,no:null,rel:false,trail:null},{focus:'#m-step',replace});
  }
  function mAdvance(dir){
    const steps=mxChapters(state), index=steps.indexOf(mCurrentStep(state));
    if(steps[index+dir])mExplain(steps[index+dir].i,true);
  }
  function mMount(s){
    if(!mFocus(s))mExpanded=null;
    if(s.book)return;
    if(mIsGroup(s))return;
    const c=mCurrentStep(s),fs=mSubset(s),{map,lines}=mLayout(s);
    const plot=$('m-plot');
    if(plot){
      mResize=new ResizeObserver(()=>{if(plot.isConnected)mConnect(map,lines)});
      mResize.observe(plot);
      mDetailMount(s,map);
      const origin=mPlace;mPlace=null;
      if(origin&&!mQuiet.matches&&!mxPaused){
        const {x,y}=origin;
        plot.animate([{transform:`translate(${(x-.5)*.25*plot.clientWidth}px,${(y-.5)*.25*plot.clientHeight}px) scale(.91)`,opacity:.65},{transform:'none',opacity:1}],{duration:240,easing:'cubic-bezier(.16,1,.3,1)'});
      }
    }
    const crumb=document.querySelector('.m-crumb');if(crumb)crumb.scrollLeft=crumb.scrollWidth;
    const title=c?c.f.control:mFocus(s)?.name;
    $('m-live').textContent=[title,plural(fs.length,'finding')].filter(Boolean).join(' · ');
  }


  // Windowing affects the DOM, never the underlying selection or its counts.
  const mWindowSize=48;
  const mPage=(length,index,size)=>{
    const last=Math.max(0,Math.ceil(length/size)-1),i=Math.max(0,Math.min(index||0,last));
    return {length,i,last,from:i*size,to:Math.min((i+1)*size,length)};
  };
  function mPager(k,p){
    if(!p?.last)return '';
    return `<span class="m-pager">${mButton(`turn-${k}-${p.i-1}`,mIcon('prev'),'Previous page','ghost',!p.i)}<span>${p.from+1}–${p.to} of ${p.length.toLocaleString()}</span>${mButton(`turn-${k}-${p.i+1}`,mIcon('next'),'Next page','ghost',p.i===p.last)}</span>`;
  }
  let mCache,mFull;
  function mSelection(s){
    const key=JSON.stringify([s.ms||'',s.mu||'',s.mc||'',s.mq||'']);
    if(!mFilter(s)&&mFull)return mFull;
    if(key===mCache?.key)return mCache;
    const fs=mFilter(s)?ORDERED.filter(f=>mMatch(s,f)):ORDERED;
    const directory=mDirectory(s,fs);
    const result={key,fs,directory};
    if(mFilter(s))mCache=result;else mFull=result;
    return result;
  }
  const mIsGroup=s=>!s.book&&!mFocus(s);
  function mJumpExact(q){
    const query=q.trim()==='/'?'/':armKey(q);
    if(!query)return;
    const items=mSelection(state).directory;
    const exact=items.filter(n=>(n.id==='/'?'/':armKey(n.id))===query);
    const hits=exact.length?exact:items.filter(n=>armKey(n.name)===query||armKey(n.subjectLabel)===query||(n.review?.identity_context||[]).some(ctx=>armKey(ctx.name)===query));
    if(hits.length!==1){$('m-live').textContent=hits.length?'Multiple matches. Choose a scope or use the full ID.':'No exact match. Select a visible result.';return}
    const n=hits[0];
    mRun(mPlain(state,{path:[n],branch:n.i,mq:'',rel:null}),{focus:'#m-detail'});
  }
  const mFmt=n=>n.toLocaleString('en-US');
  function mGroupAction(k,s){
    const [a,b,d]=k.split('-');
    if(a==='turn'){
      const i=+d;
      mRun({...s,[b]:i,no:b==='page'?null:s.no},{replace:true,focus:s.book?'#ma-results':'#me-content button'});
      return true;
    }
    return false;
  }

  function bindLandscape(){
    mQuiet=matchMedia('(prefers-reduced-motion: reduce)');
    meTight=matchMedia('(max-width: 1440px)');
    meMountSprite();
    meTight.addEventListener('change',()=>{
      if($('me-stage')&&meRailOverride==null&&!meList)mRun(state,{replace:true,focus:'#me-canvas'});
    });
    let mLastHeight=innerHeight;
    window.addEventListener('resize',()=>{
      if(innerHeight!==mLastHeight&&state.v==='landscape'&&mIsGroup(state))render({keepScroll:true});
      mLastHeight=innerHeight;
    });
    document.addEventListener('visibilitychange',mxSync);
    mQuiet.addEventListener('change',()=>{
      for(const el of mxVisible)if(el.matches('.mini,tr'))mxInline(el);
      mxSync();
    });

    document.addEventListener('click',e=>{
      if(state.v!=='landscape')return;
      const btn=e.target.closest('button[data-node],button[data-m]');
      if(!btn)return;
      const k=btn.dataset.m;
      if(btn.dataset.node!=null){
        const rect=$('m-plot').getBoundingClientRect();
        mPlace={x:btn.offsetLeft/rect.width,y:btn.offsetTop/rect.height};
        mMove(mNodes[btn.dataset.node]);return;
      }
      const s=state,p=s.path||[],c=mCurrentStep(s);
      if(mxAction(k,s))return;
      if(mAccessAction(k,s))return;
      if(mGroupAction(k,s))return;
      if(k==='homeAll'||k==='reset')return mRun(fresh({v:'landscape'}),{replace:true});
      if(k==='home'||k==='close')return mRun(mPlain(s,{path:k==='home'?[]:p.slice(0,-1),rel:null}),{replace:true});
      if(k==='direct'||k==='related')return mRun({...s,rel:k==='related',no:null,page:null,trail:null},{focus:'#m-'+k,replace:true});
      if(k==='exit'||k==='exitSide')return mRun({...s,step:null,trail:null,no:null},{replace:true});
      if(k==='next'||k==='previous')return mAdvance(k==='next'?1:-1);
      if(k.startsWith('jump-')){
        const match=mJumpers.find(([key])=>key===k.slice(5))[2];
        const candidates=mxChapters(s).filter(match);
        return mExplain(candidates[(candidates.indexOf(c)+1)%candidates.length]?.i,true);
      }
      if(k.startsWith('route-')){
        const i=+k.slice(6);
        const {f,paths}=mxReading(s);
        return mRun({...s,no:f._no,...(c?{step:i}:{trail:paths.findIndex(t=>t.i===i)})},{replace:true,focus:`[data-m="${k}"]`});
      }
      if(k.startsWith('node-'))return mMove(mNodes[+k.slice(5)]);
    });
    function mEdit(input){
      const k=input.dataset.mf,v=input.value;
      if(k==='bucket'||k==='term'){mRun({...state,[k]:v,page:0},{focus:'#m-'+k,replace:true});return}
      if(k==='step'){mExplain(+v,true);return}
      if(k==='trail'){mRun({...state,trail:+v},{focus:'#m-trail',replace:true});return}
      const caret=k==='mq'?input.selectionStart:null;
      const stay=k!=='mq'&&mCurrent(state);
      const selected=stay&&mxReading(state).f;
      const next=mPlain(state,{path:stay?state.path:[],rel:stay?state.rel:null,branch:null,a1:null,a2:null,a3:null,a4:null,[k]:v});
      if(selected&&mMatch(next,selected))next.no=selected._no;
      mRun(next,{focus:'#m-'+k,replace:true});
      if(k==='mq')$('m-mq').setSelectionRange(caret,caret);
    }
    document.addEventListener('input',e=>{if(e.target.id==='m-mq'&&!e.isComposing)mEdit(e.target)});
    document.addEventListener('change',e=>{if(e.target.matches('select[data-mf]'))mEdit(e.target)});
    document.addEventListener('keydown',e=>{
      if(state.v!=='landscape'||e.altKey||e.ctrlKey||e.metaKey)return;
      if(e.key==='Enter'&&e.target.id==='m-term'){e.preventDefault();mEdit(e.target);return}
      if(e.key==='Escape'&&$('m-members')&&!$('m-members').hidden){e.preventDefault();$('m-hide-members').click();return}
      if(e.key==='Enter'&&e.target.id==='m-mq'){mJumpExact(e.target.value);return}
      if(e.target.matches('input,select'))return;
      if(e.key==='Escape'){($('m-exit')||$('m-close')||$('prev'))?.click();return}
      const a=e.target.closest('.m-node');if(!a)return;
      const dir={ArrowLeft:[-1,0],ArrowRight:[1,0],ArrowDown:[0,1],ArrowUp:[0,-1]}[e.key];
      if(!dir)return;
      e.preventDefault();
      const options=[...$('m-plot').querySelectorAll('.m-node:not([inert])')].map(el=>{
        const x=el.offsetLeft-a.offsetLeft,y=el.offsetTop-a.offsetTop;
        return {el,along:x*dir[0]+y*dir[1],cross:Math.abs(x*dir[1]-y*dir[0])};
      }).filter(o=>o.along>1).sort((x,y)=>(x.along+x.cross*2)-(y.along+y.cross*2));
      options[0]?.el.focus();
    });
  }
