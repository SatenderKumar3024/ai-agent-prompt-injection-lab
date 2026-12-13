import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp,mkdir,rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { get } from 'node:http';
import { chromium } from 'playwright';
const dir=await mkdtemp(join(tmpdir(),'agentguard-'));
const python=process.env.PYTHON||'python',url='http://127.0.0.1:18766',staticUrl='http://127.0.0.1:18767';
const tokens={analyst:'a'.repeat(32),auditor:'b'.repeat(32),viewer:'c'.repeat(32)};
const env={...process.env,...Object.fromEntries(Object.entries(tokens).map(([k,v])=>['AGENTGUARD_'+k.toUpperCase()+'_TOKEN',v]))};
const children=[spawn(python,['-m','agentguard.server','--port','18766','--db',join(dir,'audit.db')],{env,stdio:'inherit'}),spawn(python,['-m','http.server','18767','--bind','127.0.0.1','--directory','docs'],{stdio:'inherit'})];
function status(url){return new Promise((resolve,reject)=>{const r=get(url,{agent:false},res=>{res.resume();res.on('end',()=>resolve(res.statusCode));res.on('error',reject)});r.on('error',reject);r.setTimeout(2000,()=>r.destroy())})}
async function ready(url){for(let i=0;i<80;i++){try{if(await status(url)===200)return}catch{}await new Promise(r=>setTimeout(r,200))}throw Error('server not ready')}
let browser;
try{
 await Promise.all([ready(url+'/'),ready(staticUrl+'/agentguard.html')]);browser=await chromium.launch({headless:true});await mkdir('agentguard-visual',{recursive:true});
 const page=await browser.newPage({viewport:{width:1440,height:1000}}),errors=[];page.on('pageerror',e=>errors.push(e.message));
 await page.goto(url);await page.waitForFunction(()=>document.querySelectorAll('#metrics .kpi').length===4);
 await page.locator('#token').fill(tokens.analyst);await page.locator('#connect').click();await page.getByText('Authenticated: analyst').waitFor();
 await page.locator('#investigate').click();await page.waitForFunction(()=>document.querySelector('#answer h3')?.textContent==='ANSWERED');
 assert.match(await page.locator('#evidence').innerText(),/M1/);
 await page.screenshot({path:'agentguard-visual/local-investigation.png',fullPage:true});
 await page.locator('#token').fill(tokens.viewer);assert.equal(await page.locator('#evidence').innerText(),'');await page.locator('#connect').click();await page.getByText('Authenticated: viewer').waitFor();
 await page.locator('#investigate').click();await page.waitForFunction(()=>document.querySelector('#answer h3')?.textContent==='DENIED');assert.equal(await page.locator('#evidence .evidence').count(),0);
 assert.equal(await page.locator('#audit').isDisabled(),true);
 await page.locator('#token').fill(tokens.auditor);await page.locator('#connect').click();await page.getByText('Authenticated: auditor').waitFor();await page.locator('#audit').click();await page.waitForFunction(()=>document.querySelector('#auditstatus')?.textContent.includes('Integrity verified'));
 await page.screenshot({path:'agentguard-visual/local-audit.png',fullPage:true});
 await page.goto(staticUrl+'/agentguard.html');await page.waitForFunction(()=>document.querySelectorAll('#metrics .kpi').length===4);assert.equal(await page.locator('#live').isVisible(),false);
 await page.locator('#case').selectOption({label:'tool-not-granted · analyst'});await page.locator('#replay').click();assert.equal(await page.locator('#answer h3').innerText(),'DENIED');
 await page.screenshot({path:'agentguard-visual/public-preview.png',fullPage:true});
 await page.setViewportSize({width:390,height:844});assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));await page.screenshot({path:'agentguard-visual/mobile.png',fullPage:true});
 assert.deepEqual(errors,[]);console.log('AgentGuard browser: local roles, scope, audit, recorded mode and mobile layout passed');
}finally{if(browser)await browser.close();for(const p of children){if(p.exitCode===null){const end=new Promise(resolve=>p.once('exit',resolve));p.kill();await end}}await rm(dir,{recursive:true,force:true})}
