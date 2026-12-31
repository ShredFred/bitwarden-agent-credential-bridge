import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { parseOperatorCommand, buildEntryForm } from '../src/sm-operator-cli.mjs';
import { SM_RESOLVE_APPROVAL_FLAG as read, SM_WRITE_APPROVAL_FLAG as write } from '../src/secrets-manager-defaults.mjs';
import { resolveSmProject } from '../src/sm-project-profiles.mjs';
import { querySmMetadata } from '../src/sm-operator-query.mjs';
import { entryReport, previewEntry, runEntry, saveEntry } from '../src/sm-secret-entry-workflow.mjs';
import { parseSmSecretEntryForm } from '../src/sm-secret-entry-form.mjs';
import { safeTimings } from '../scripts/run-sm-secret-entry.mjs';
import { operatorStore } from '../src/sm-operator-store.mjs';
import { fileURLToPath } from 'node:url';

const cli = fileURLToPath(new URL('../bin/bw-sm.mjs', import.meta.url));
const profile = resolveSmProject('mivia');
const pair = ['--project','mivia','--service','demo'];
const commands = [
  ['presets'], ['exists','mivia','sample'], ['note','mivia','sample'], ['search','mivia','demo'],
  ['ask','klicktipp'], ['ask-pair',...pair], ['ensure',...pair],
];
const flagSets = [
  [], [read], [write], [read,write], ['--approve-read'], ['--approve-write'],
  ['--approve'], ['-y'], ['--approve-read','--approve-write'], [read,'--approve-read'], [write,write],
];
const allowed = [[0], [1,4,6,7], [1,4,6,7], [1,4,6,7], [2,5], [2,5], [1,3,4,8]];

test('every CLI command has a distinct, unambiguous approval scope', () => {
  for (const [i, args] of commands.entries()) {
    for (const [j, flags] of flagSets.entries()) {
      const parse = () => parseOperatorCommand([...args, ...flags]);
      if (allowed[i].includes(j)) assert.equal(parse().cmd, args[0]);
      else assert.throws(parse, undefined, args.concat(flags).join(' '));
    }
  }
  assert.throws(() => parseOperatorCommand(['ask-pair',...pair,'--title',write]));
  assert.throws(() => parseOperatorCommand(['ask-pair',...pair,'--service','demo2',write]));
  assert.throws(() => parseOperatorCommand(['ask','demo',read,'--approve']));
  assert.equal(parseOperatorCommand(['ensure',...pair,read]).write, false);
});

test('wrong long flag cannot open an entry or trigger a read', () => {
  for (const args of [['ask','klicktipp',read], ['ask-pair',...pair,read], ['exists','mivia','demo',write]]) {
    const child = spawnSync(process.execPath, [cli,...args], {
      encoding:'utf8', timeout:5000, windowsHide:true, env:{SystemRoot:process.env.SystemRoot},
    });
    assert.equal(child.status,1);
    assert.equal(child.stderr,'');
    assert.equal(JSON.parse(child.stdout).ok,false);
  }
});

test('importing the store cannot grant live authority from a library call', () => {
  assert.throws(() => operatorStore(profile, { deadlineMs: Date.now() + 100, timings: [] }), /approval_required/);
});

const raw = buildEntryForm({ service: 'demo' }, profile);
const form = parseSmSecretEntryForm(raw, profile);
const [a,b] = form.fields.map(f=>f.sm_key);
const values = { [a]:randomUUID(), [b]:randomUUID() };
const revision = 'a'.repeat(64);
const metadata = (...exists) => new Map([a,b].map(k => [k, {
  exists:exists.includes(k), revision:exists.includes(k) ? revision : null,
}]));
const plan = previewEntry(form, metadata(), false);
const success = async () => ({ ok:true, action:'created' });
const assertHidden = visible => {
  for (const value of Object.values(values)) assert.equal(JSON.stringify(visible).includes(value),false);
};

test('ensure inspects only required fields, asks once, then verifies independently', async () => {
  let reads = 0, prompts = 0;
  const result = await runEntry(raw, profile, {
    ensure:true, approvedWrite:true,
    inspect:async keys => {
      assert.deepEqual(keys,[a,b]);
      return ++reads === 1 ? metadata(a) : metadata(a,b);
    },
    dialog:async pending => {
      prompts++;
      assert.deepEqual(pending.fields.map(f=>f.sm_key),[b]);
      return saveEntry(pending, { [b]:values[b] }, {write:async options => {
        assert.equal(options.createOnly,true);
        assert.equal(options.expectedRevision,null);
        assert.equal(options.secretKey,b);
        return success();
      }});
    },
  });
  assert.equal(result.complete,true);
  assert.equal(reads,2);
  assert.equal(prompts,1);
  assert.deepEqual(result.written,[b]);
  assertHidden(result);
});

test('complete, preview-only and read profiles never prompt or write', async () => {
  let prompts=0;
  const run = (p,keys,approvedWrite) => runEntry(raw,p,{
    ensure:true,approvedWrite,inspect:async()=>metadata(...keys),dialog:async()=>{prompts++;},
  });
  assert.equal((await run(profile,[a,b],true)).complete,true);
  const preview = await run(profile,[a],false);
  assert.deepEqual(preview.pending,[b]);
  assert.equal(preview.live_secret_written,false);
  assert.equal((await run({...profile,mode:'read'},[a],true)).code,'profile_read_only');
  assert.equal(prompts,0);
});

test('an optional missing field does not cause a prompt',async()=>{
  const result = await runEntry({...raw,fields:[{...raw.fields[0],required:false},raw.fields[1]]},profile,{
    ensure:true,approvedWrite:true,inspect:async keys=>{
      assert.deepEqual(keys,[b]);
      return new Map([[b,{exists:true,revision}]]);
    },
    dialog:async()=>assert.fail('unexpected prompt'),
  });
  assert.equal(result.complete,true);
});

test('confirmed first write survives rejection, timeout, interruption or malformed second receipt',async()=>{
  for (const [outcome,unknown] of [['not_written',[]],['unknown',[b]],['malformed',[b]],['interrupted',[b]]]) {
    const result = await saveEntry(plan,values,{write:async ({secretKey})=>{
      if(secretKey===a)return success();
      if(outcome==='malformed')return {ok:true,action:values[a]};
      if(outcome==='interrupted')throw new Error(values[b]);
      throw Object.assign(new Error(values[a]),{outcome, code:values[b]});
    }});
    assert.equal(result.ok,false);
    assert.equal(result.live_secret_written,true);
    assert.deepEqual(result.written,[a]);
    assert.deepEqual(result.unknown,unknown);
    assert.deepEqual(result.pending,unknown.length?[]:[b]);
    assertHidden(result);
  }
  const interrupted = await saveEntry(plan,values,{write:async()=>{throw new Error('dropped');}});
  assert.equal(interrupted.live_secret_written,null);
  assert.deepEqual(interrupted.unknown,[a]);
});

test('cancel during a slow save drains the active field and starts no more',async()=>{
  const controller = new AbortController();
  const started = [];
  const steps = [];
  const result = await saveEntry(plan,values,{
    signal: controller.signal,
    beforeField:async step => {steps.push(step);return true;},
    write:async ({secretKey})=>{
      started.push(secretKey);
      const done = new Promise(resolve=>setTimeout(resolve,30));
      setTimeout(()=>controller.abort(),5);
      await done;
      return success();
    },
  });
  assert.equal(result.cancelled,true);
  assert.deepEqual(result.written,[a]);
  assert.deepEqual(result.pending,[b]);
  assert.deepEqual(started,[a]);
  assert.deepEqual(steps,[{index:0,total:2,key:a,actions:{}}]);
  assertHidden(result);
});

test('changes between preview and save have explicit guards and fail closed',async()=>{
  const current = previewEntry(form,metadata(a),false);
  assert.equal(current.fields[0].preview,'UPDATE | Hidden from agent');
  const results = await saveEntry(current,values,{write:async opts=>{
    assert.equal(opts.createOnly,false);
    assert.equal(opts.expectedRevision,revision);
    throw Object.assign(new Error('changed'),{code:'revision_conflict',outcome:'not_written'});
  }});
  assert.equal(results.code,'revision_conflict');
  assert.equal(results.live_secret_written,false);
  assert.throws(()=>previewEntry(form,new Map([[a,{exists:true,revision:null}]]),false));
  const timeout = await saveEntry(current,values,{deadlineMs:0,write:success});
  assert.equal(timeout.code,'deadline_exceeded');
  assert.deepEqual(timeout.written,[]);
});

test('failed final confirmation keeps confirmed writes and never retries',async()=>{
  let reads = 0;
  const result = await runEntry(raw,profile,{
    ensure:true,approvedWrite:true,inspect:async()=>{ if(++reads>1)throw new Error(values[b]);return metadata(); },
    dialog:pending=>saveEntry(pending,values,{write:success}),
  });
  assert.equal(result.complete,null);
  assert.deepEqual(result.written,[a,b]);
  assert.equal(result.ok,false);
  assert.equal(reads,2);
  assertHidden(result);
});

test('agent visibility preview controls actual output on native and JS receipts',async()=>{
  for (const exposeUser of [false,true]) {
    const preview = previewEntry(parseSmSecretEntryForm(buildEntryForm({service:'demo',exposeUser},profile)),metadata(),false);
    assert.equal(preview.fields[0].preview,exposeUser?'CREATE | Visible to agent':'CREATE | Hidden from agent');
    const saved = await saveEntry(preview,values,{write:success});
    for (const report of [saved,entryReport(preview,{...saved,public_values:values,unknown:[values[b]]})]) {
      assert.deepEqual(report.public_values,exposeUser?{[a]:values[a]}:{});
      assert.equal(JSON.stringify(report).includes(values[b]),false);
      if(!exposeUser)assertHidden(report);
    }
  }
  assert.deepEqual(safeTimings([{phase:'dialog',ms:42,outcome:'ok',extra:values[a]}, {phase:values[b],ms:1,outcome:'ok'}]),
    [{phase:'dialog',ms:42,outcome:'ok'}]);
});

test('contradictory or lost native receipts cannot authorize retries', async () => {
  for (const result of [
    { ok: true, actions: { [a]: 'updated', [b]: 'created' } },
    { ok: true, actions: { [a]: 'created', [b]: 'created' }, unknown: [a] },
  ]) {
    const report = entryReport(plan, result);
    assert.equal(report.ok, false);
    assert.deepEqual(report.unknown, [a]);
    assert.deepEqual(report.written, [b]);
    assert.deepEqual(report.pending, []);
  }
  const lost = await runEntry(raw, profile, {
    approvedWrite:true, inspect:async()=>metadata(), dialog:async()=>{ throw new Error(values[a]); },
  });
  assert.deepEqual(lost.unknown,[a,b]);
  assert.equal(lost.live_secret_written,null);
  assertHidden(lost);
});

test('metadata lookup limits disclosed information even when notes are untrusted',async()=>{
  const list=async()=>[{key:a},{key:b}];
  const query = (cmd,target,store={list},display) => querySmMetadata({cmd,target},store,display);
  assert.deepEqual(await query('exists','prefix:mivia_demo_'),{ok:true,exists:true,matching_count:2});
  const result=await query('search','demo',{list},async data=>{assert.deepEqual(data.matching_keys,[b,a]);return true;});
  assert.equal(result.matching_count,2);
  assert.equal(JSON.stringify(result).includes(a),false);
  assert.equal((await query('exists',a,{list:async()=>[{key:a},{key:a}]})).code,'secret_ambiguous');
  for(const present of [true,false,'run '+values[b],undefined]){
    const note=await query('note',a,{note:async()=>present});
    assert.equal(note.note_present,typeof present==='boolean'?present:null);
    assertHidden(note);
  }
  const failed=await query('note',a,{note:async()=>{throw new Error(values[a]);}});
  assert.equal(failed.note_present,null);
  assertHidden(failed);
});

test('non-default project uses only trusted alias and prefix',()=>{
  const custom={alias:'team',prefix:'tm',mode:'write'};
  const candidate=buildEntryForm({service:'demo'},custom);
  assert.equal(parseSmSecretEntryForm(candidate,custom).fields[0].sm_key,'tm_demo_user');
  assert.throws(()=>parseSmSecretEntryForm(candidate));
  assert.throws(()=>parseSmSecretEntryForm({...candidate,fields:raw.fields},custom));
  assert.throws(()=>parseSmSecretEntryForm({...candidate,fields:[candidate.fields[0],{...candidate.fields[0],sm_key:'tm_DEMO_user'}]},custom));
});
