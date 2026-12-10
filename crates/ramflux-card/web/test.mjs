// SPDX-License-Identifier: BSD-3-Clause
import {createRequire} from 'node:module';
import {readFile,writeFile,mkdtemp,rm,realpath} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';
const require=createRequire(new URL('../library/package.json',import.meta.url));
const {build}=require('esbuild');const {Window}=require('happy-dom');
const deadline=setTimeout(()=>{process.stderr.write('DOM test deadline exceeded\n');process.exit(1)},30000);
// Match Node ESM's canonical module location, including macOS temporary-directory aliases.
const directory=await realpath(await mkdtemp(join(tmpdir(),'rf-card-dom #%-')));
try{
 const bundle=await build({entryPoints:[fileURLToPath(new URL('./adapter.ts',import.meta.url))],bundle:true,format:'esm',write:false,platform:'browser'});
 const settings=await build({entryPoints:[fileURLToPath(new URL('./settings.ts',import.meta.url))],bundle:true,format:'esm',write:false,platform:'browser'});
 await writeFile(join(directory,'adapter.mjs'),bundle.outputFiles[0].text);await writeFile(join(directory,'settings.mjs'),settings.outputFiles[0].text);
 const window=new Window({url:'https://cards.example.test/'});
 for(const key of ['document','HTMLElement','HTMLInputElement','HTMLSelectElement','MessageChannel'])if(window[key])globalThis[key]=window[key];
 window.HTMLCanvasElement.prototype.getContext=()=>null;
 const instances=[];
 class Port{onmessage=null;start(){}close(){this.closed=true}postMessage(data){this.sent.push(data)}sent=[];reply(data){this.onmessage?.({data})}}
 globalThis.MessageChannel=class{constructor(){this.port1=new Port();this.port2={owner:this.port1}}};
 globalThis.Worker=class{constructor(url){this.url=url;instances.push(this)}postMessage(data){this.port=data.port.owner;this.port.reply({ready:true})}terminate(){this.terminated=true}};
 const {CardView}=await import(pathToFileURL(join(directory,'adapter.mjs')).href);
 const {PresentationRegistry,HostSettings,contrast}=await import(pathToFileURL(join(directory,'settings.mjs')).href);
 const registry=new PresentationRegistry();const presentation=registry.resolve('en','light',false);
 assert.deepEqual(Object.keys(registry.resolve('zh-CN','dark',false).strings),Object.keys(presentation.strings));
 for(const name of ['light','dark']){const theme=registry.themes.get(name);assert(contrast(theme.text,theme.surface_white)>=4.5);assert(contrast(theme.on_primary,theme.primary)>=4.5);assert(contrast(theme.secondary,theme.surface_white)>=3)}
 const custom={...presentation.tokens,chart_1:'#123456'};registry.addTheme('custom',custom);assert.equal(registry.resolve('en','custom',false).tokens.chart_1,'#123456');
 assert.throws(()=>registry.addTheme('bad',{...custom,text:custom.surface_white}),/contrast/);assert.throws(()=>registry.addTheme('transparent',{...custom,text:'#00000000'}),/contrast/);
 registry.addLocale('pseudo','rtl',Object.fromEntries(Object.entries(presentation.strings).map(([k,v])=>[k,'［'+v+' extended extended］'])));
 assert.equal(registry.resolve('pseudo','custom',false).direction,'rtl');
 const storage=new Map();const system={matches:false,addEventListener(_,cb){this.cb=cb},removeEventListener(){}};
 const settingsStore=new HostSettings(registry,{getItem:k=>storage.get(k)??null,setItem:(k,v)=>storage.set(k,v)},system);
 let selected;settingsStore.subscribe(p=>selected=p);settingsStore.select('zh-CN','system');system.matches=true;system.cb();assert.equal(selected.tokens.text,registry.themes.get('dark').text);
 const restored=new HostSettings(registry,{getItem:k=>storage.get(k)??null,setItem(){}},system);assert.equal(restored.current().locale,'zh-CN');settingsStore.dispose();restored.dispose();
 const workerURL=pathToFileURL(join(directory,'worker.js'));

 for(const rejected of [new URL('./other-worker.js',workerURL),new URL(workerURL.href+'?foreign'),new URL(workerURL.href+'#foreign'),new URL('https://foreign.example/worker.js')]){
  assert.throws(()=>new CardView(document.createElement('main'),rejected,()=>{},()=>{},()=>{},presentation),{message:presentation.strings.runtime_unavailable},'only the exact adjacent worker URL is accepted');
 }
 assert.equal(instances.length,0,'rejected worker URLs never allocate a worker');
 const failures=[],intents=[],slots=[];
 function view(){const root=document.createElement('main');document.body.append(root);return {root,card:new CardView(root,workerURL,(...a)=>intents.push(a),s=>slots.push(s),s=>failures.push(s),presentation),worker:instances.at(-1)}}
 const a=view(),b=view();assert.throws(()=>view(),new RegExp(presentation.strings.capacity));b.card.dispose();

 const n=(key,kind,value='',attrs={})=>({key,component_id:key,source_instance:[],scope:'root',parent_key:key==='root'?null:'root',slot:{slot:key==='root'?'root':'children',position:0},kind,children:[],attrs:{value,disabled:false,errors:[],accessibility:{live:'off'},...attrs}});
 const batch=(previous_version,version,mutations)=>({session:1,version,value:{schema:'ramflux.card.mutations.v1',session:1,previous_version,version,signed_version:1,signed_hash:'shown',edit_seq:version-1,mutations,host_slots:[]}});
 const up=(node,parent=null,index=0)=>({op:'upsert',node,parent,index});
 const answer=(worker,value)=>{const request=worker.port.sent.shift();assert(request);worker.port.reply({seq:request.seq,json:JSON.stringify(value)});return request};
 const tick=async()=>{await Promise.resolve();await Promise.resolve();await Promise.resolve()};
 const opening=a.card.open('{}');await tick();answer(a.worker,batch(0,1,[up(n('root','Column')),up(n('first','TextField','old'),'root'),up(n('second','Slider',20,{min:18,max:80}),'root',1),up(n('submit','Button'),'root',2)]));await opening;
 const first=a.root.querySelector('input[type=text]');first.focus();first.value='new';first.dispatchEvent(new window.Event('change'));await tick();assert.equal(a.worker.port.sent.length,1);assert(a.root.querySelector('[data-kind=Button]').disabled);
 const firstEdit=answer(a.worker,batch(1,2,[up(n('first','TextField','new'),'root')]));await tick();const token=JSON.parse(firstEdit.json).token;
 assert.deepEqual(token,{session:1,signedVersion:1,editSeq:0,treeVersion:1,key:'first'});assert.equal(document.activeElement.dataset.controlKey,'first','native focus restores by key');
 const second=a.root.querySelector('[role=slider]');second.dispatchEvent(new window.KeyboardEvent('keydown',{key:'ArrowRight'}));await tick();answer(a.worker,{session:1,version:2,value:{result:'stale_dropped'}});await tick();assert(failures.includes(presentation.strings.stale_edit));assert.equal(intents.length,0);
 const changed=a.card.present(registry.resolve('zh-CN','dark',false));await tick();answer(a.worker,batch(2,3,[up(n('first','TextField','new'),'root')]));await changed;assert.equal(a.root.lang,'zh-CN');
 const requests=Array.from({length:32},()=>a.card.update('{}').catch(e=>e));await assert.rejects(a.card.update('{}'),new RegExp(registry.resolve('zh-CN','dark',false).strings.busy));await tick();
 const request=a.worker.port.sent.shift();a.worker.port.reply({seq:request.seq,json:JSON.stringify(batch(999,4,[]))});await Promise.all(requests);assert(a.root.inert);assert(a.worker.terminated);assert.deepEqual(slots.at(-1),[]);
 const replacement=view();const pending=replacement.card.open('{}').catch(e=>e);replacement.card.dispose();assert(await pending instanceof Error);assert(replacement.worker.terminated);a.card.dispose();
 const terminal=view();const pendingTerminal=terminal.card.open('{}').catch(e=>e);await tick();const terminalRequest=terminal.worker.port.sent.shift();terminal.worker.port.reply({seq:terminalRequest.seq,error:'content_unavailable',terminal:true});assert(await pendingTerminal instanceof Error);assert(terminal.root.inert);assert(terminal.worker.terminated);terminal.card.dispose();
 const recovery=view();const malformed=recovery.card.open('{').catch(e=>e);await tick();const malformedRequest=recovery.worker.port.sent.shift();recovery.worker.port.reply({seq:malformedRequest.seq,error:'content_unavailable',terminal:false});assert(await malformed instanceof Error);assert(!recovery.worker.terminated);recovery.card.dispose();
 for(const name of ['complete_form','task','chart','approval']){
  const fixture=view();let version=0;
  for(const suffix of ['mount','edit']){
   const mutations=JSON.parse(await readFile(new URL('../fixtures/'+name+'.'+suffix+'.json',import.meta.url)));
   const request=suffix==='mount'?fixture.card.open('{}'):fixture.card.update('{}');await tick();answer(fixture.worker,{session:1,version:mutations.version,value:mutations});await request;version=mutations.version;
   for(const mutation of mutations.mutations){
    const key=mutation.op==='remove'?mutation.key:mutation.node.key;
    const shown=Array.from(fixture.root.querySelectorAll('[data-card-key]')).find(element=>element.dataset.cardKey===key);
    if(mutation.op==='remove'){assert(!shown);continue}
    // Hidden tab/Modal content remains in the staged tree and has no DOM hit targets.
    if(mutation.node.attrs.disabled||['Modal'].includes(mutation.node.kind))continue;
    if(shown&&typeof mutation.node.attrs.text==='string')assert(shown.textContent.includes(mutation.node.attrs.text),name+' opaque text');
   }
  }
  const initial=JSON.parse(await readFile(new URL('../fixtures/'+name+'.tree.json',import.meta.url)));
  const removed=fixture.card.suspend();await tick();answer(fixture.worker,{session:1,version:version+1,value:{schema:'ramflux.card.mutations.v1',session:1,previous_version:version,version:version+1,signed_version:2,signed_hash:'shown',edit_seq:0,mutations:initial.nodes.toReversed().map(node=>({op:'remove',key:node.key})),host_slots:[]}});await removed;assert.equal(fixture.root.childElementCount,0);fixture.card.dispose();
 }
 {
  // Widened catalog fields render through the same adapter path.
  const widened=view();const opening=widened.card.open('{}');await tick();
  const six=Array.from({length:6},(_,i)=>({id:'s'+i,label:'S'+i,tone:6-i,points:Array.from({length:32},(_,p)=>({label:'p'+p,value:p*(i+1)}))}));
  const pie=[{id:'share',label:'Share',points:[{label:'A',value:3},{label:'B',value:1},{label:'C',value:0}]}];
  answer(widened.worker,batch(0,1,[up(n('root','Column')),
   up(n('line','Chart',undefined,{kind:'line',unit:'ms',scale:1,series:six}),'root',0),
   up(n('pie','Chart',undefined,{kind:'pie',unit:'%',scale:1,series:pie}),'root',1),
   up(n('donut','Chart',undefined,{kind:'donut',unit:'%',scale:1,series:pie}),'root',2),
   up(n('grid','Table',undefined,{columns:Array.from({length:6},(_,i)=>({key:'c'+i,label:'C'+i,align:['start','center','end'][i%3]})),rows:[{key:'r',cells:[1,'two',true,4,5,6]}]}),'root',3),
   up(n('delete','Button',undefined,{variant:'danger',accessibility:{live:'off',label:'Delete'}}),'root',4),
   up(n('wifi','CheckBox',true,{label:'Wi-Fi',variant:'toggle'}),'root',5),
   up(n('speed','ChoicePicker',['fast'],{label:'Speed',variant:'mutuallyExclusive',options:[{label:'Fast',value:'fast',description:'Uses more data',variant:'danger'}]}),'root',6),
   up(n('job','Task',undefined,{title:'Build',taskRef:'t',requester:'a',owner:'b',status:'running',progress:null,steps:[{id:'one',text:'Compile',status:'running',detail:'3 of 5 crates'}]}),'root',7)]));await opening;
  const root=widened.root;
  assert.equal(root.querySelectorAll('.rf-chart__line').length,6,'six line series');
  assert(root.querySelector('.rf-chart__line.rf-chart__series-5'),'tone 6 selects the sixth host colour');
  assert.equal(root.querySelectorAll('[data-card-key=pie] path.rf-chart__slice').length,2,'pie draws one arc per positive share');
  assert.equal(root.querySelectorAll('[data-card-key=donut] path.rf-chart__slice').length,2,'donut draws arcs');
  assert.equal(root.querySelectorAll('.rf-table th[data-align=center]').length,2,'column alignment reaches header cells');
  assert.equal(root.querySelectorAll('.rf-table td[data-align=end]').length,2,'column alignment reaches body cells');
  assert(root.querySelector('.rf-button--danger'),'danger button style');
  assert(root.querySelector('.rf-check--toggle[role=switch]'),'toggle check box');
  assert(root.querySelector('.rf-choice__option--danger'),'option variant hint');
  assert(root.querySelector('.rf-choice__description')?.textContent.includes('Uses more data'),'option description');
  assert(root.querySelector('.rf-task__step-detail')?.textContent.includes('3 of 5 crates'),'step detail');
  widened.card.dispose();
 }
 await window.happyDOM.close();console.log('WEB_ADAPTER_TESTS_OK');
}finally{clearTimeout(deadline);await rm(directory,{recursive:true,force:true})}
