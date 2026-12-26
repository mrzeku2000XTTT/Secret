/** Browserless UI state/security labeling test. Does not constitute visual or DOM browser QA. */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
class Element {
 constructor(){this.innerHTML='';this.textContent='';this.value='';this.open=false;this.events={};this.classes=new Set;this.classList={add:(x)=>this.classes.add(x),remove:(x)=>this.classes.delete(x),toggle:(x,on)=>on===undefined?(this.classes.has(x)?this.classes.delete(x):this.classes.add(x)):(on?this.classes.add(x):this.classes.delete(x))}}
 addEventListener(k,f){this.events[k]=f}
 showModal(){this.open=true}
 close(){this.open=false}
 focus(){}
}
const nodes=new Map;
const get=(s)=>{if(!nodes.has(s))nodes.set(s,new Element);return nodes.get(s)};
let handlers={};
const context=vm.createContext({document:{querySelector:get,querySelectorAll:()=>[],addEventListener:(k,f)=>handlers[k]=f},window:{scrollTo:()=>{}},navigator:{},structuredClone,clearTimeout:()=>{},setTimeout:()=>0});
vm.runInContext(fs.readFileSync(new URL('./app.js',import.meta.url),'utf8'),context);
const evaluate=(s)=>vm.runInContext(s,context);
let n=0;
const check=(v)=>{assert(v);n++};
check(get('#content').innerHTML.includes('Command center'));
check(get('#navCount').textContent===3);
for(const view of ['assignments','messages','agents','receipts','connections','settings']){
 evaluate(`go("${view}")`);check(get('#content').innerHTML.length>100);
}
evaluate('go("connections")');check(get('#content').innerHTML.includes('not installed or connected here'));
evaluate('connectModal("Claude")');check(get('#dialogBody').innerHTML.includes('/absolute/path/to/secret-mcp'));check(get('#dialogBody').innerHTML.includes('secret.status'));check(get('#dialogBody').innerHTML.includes('Wallet signing'));
evaluate('closeDialog();createAssignment()');get('#titleInput').value='<img src=x onerror=alert(1)>';get('#bodyInput').value='demo only';get('#agentInput').value='Ivy';get('#scopeInput').value='Secret';get('#newForm').events.submit({preventDefault(){}});
check(evaluate('state.tasks.length')===4);check(get('#content').innerHTML.includes('&lt;img'));check(!get('#content').innerHTML.includes('<img src=x'));
evaluate('advance();advance();advance()');check(evaluate('task().status')==='Reviewed');check(evaluate('task().receipt.verified')===false);
evaluate('receiptModal(task().id)');check(get('#dialogBody').innerHTML.includes('unconfirmed-demo'));
evaluate('closeDialog();search()');get('#searchInput').value='no matching result';get('#searchInput').events.input();check(get('#searchResults').innerHTML.includes('No matching'));
await handlers.click({target:{closest:()=>({dataset:{action:'closeInspector'}})}});
check(get('.shell').classes.has('inspector-collapsed'));
await handlers.click({target:{closest:()=>({dataset:{select:'SEC-002'}})}});
check(!get('.shell').classes.has('inspector-collapsed'));
context.window.location={hostname:"127.0.0.1",protocol:"http:"};
context.fetch=async()=>({ok:true,json:async()=>({project:"Secret",protocolCore:"Blood",mode:"local-readiness",messageDelivery:false,authenticatedAgents:false,kaspaAnchor:"unconfirmed",settlementEnabled:false})});
check(await evaluate("checkLocalReadiness()"));
check(get("#runtimeStatus").textContent==="Blood service · Read-only");
context.fetch=async()=>({ok:true,json:async()=>({project:"Secret",protocolCore:"Blood",mode:"local-readiness",messageDelivery:true,authenticatedAgents:false,kaspaAnchor:"unconfirmed",settlementEnabled:false})});
check(!(await evaluate("checkLocalReadiness()")));
context.window.location={hostname:"secret.example.invalid",protocol:"https:"};
let fetched=false;context.fetch=()=>{fetched=true;throw Error("unexpected fetch")};
check(!(await evaluate("checkLocalReadiness()"))&&!fetched);
console.log(`PASS ${n} browserless UI interaction and explicit mock-label checks (not visual browser QA)`);
