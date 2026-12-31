import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { nativeJson, powerArgs, powershell } from '../src/sm-operator-native.mjs';
import { SM_WRITE_APPROVAL_FLAG } from '../src/secrets-manager-defaults.mjs';

test('WinForms pumps events, stops after the active field and retains its receipt', {
  skip: process.platform !== 'win32', timeout: 30000,
}, async () => {
  const temp = fs.mkdtempSync(path.join(tmpdir(), 'bridge-ui-fixture-'));
  const scripts = path.join(temp,'scripts');
  fs.mkdirSync(scripts);
  const marker = randomUUID();
  const file = path.join(scripts,'dialog.ps1');
  const writer = path.join(scripts,'run-secrets-manager-write.mjs');
  const original = fs.readFileSync(new URL('../scripts/windows-sm-secret-entry-dialog.ps1',import.meta.url),'utf8');
  assert.ok(original.includes('[void]$ui.ShowDialog()'));
  // This disposable copy contains no production writer. No window is shown.
  const source = original.slice(0, original.indexOf('[void]$ui.ShowDialog()')) + '\n' + [
    '$inputBoxes["demo_user"].Box.Text = "' + marker + '"',
    '$inputBoxes["demo_pass"].Box.Text = "generated-local-placeholder"',
    "$click = $btnOk.GetType().GetMethod('OnClick', [Reflection.BindingFlags]'Instance,NonPublic')",
    '[void]$click.Invoke($btnOk, @([EventArgs]::Empty))',
    '$stopwatch = [Diagnostics.Stopwatch]::StartNew()',
    'while ($script:Saving -and $stopwatch.ElapsedMilliseconds -lt 10000) {',
    '  [System.Windows.Forms.Application]::DoEvents()',
    '  if ($script:Active -and -not $script:StopRequested) { [void]$click.Invoke($btnCancel, @([EventArgs]::Empty)) }',
    '  Start-Sleep -Milliseconds 5',
    '}',
    '$timer.Dispose()',
    '$ui.Dispose()',
    'if ($null -eq $script:WriteReport) { Write-Result @{ok=$false; code="timer_failed"} }',
    'Write-Result $script:WriteReport',
  ].join('\n');
  try {
    fs.writeFileSync(file,source,{ flag:'wx' });
    fs.writeFileSync(writer,[
      "let value='';for await (const chunk of process.stdin) value+=chunk;",
      "if(value!=='" + marker + "'||!process.argv.includes('--create-only'))process.exit(1);",
      "await new Promise(r=>setTimeout(r,350));",
      "console.log(JSON.stringify({ok:true,outcome:'written',live_secret_written:true,action:'created'}));",
    ].join('\n'),{ flag:'wx' });
    const input = {
      title:'Demo', info:'Test', project:'demo',projectId:randomUUID(),
      fields: ['demo_user','demo_pass'].map(sm_key=>({
        sm_key,secret:true,kind:'password',label:sm_key,required:true,min_length:1,max_length:64,
        action:'create',revision:null,preview:'CREATE | Hidden from agent',
      })),
    };
    const result = await nativeJson(powershell,[...powerArgs,'-File',file,'-WriteApprovalFlag',SM_WRITE_APPROVAL_FLAG,
      '-NodePath',process.execPath,'-DeadlineMs',String(Date.now()+22000)],{timeoutMs:25000,input:JSON.stringify(input)});
    assert.equal(result.includes(marker),false);
    const parsed=JSON.parse(result);
    assert.equal(parsed.cancelled,true,parsed.code);
    assert.deepEqual(parsed.actions,{ demo_user:'created' });
    assert.deepEqual(parsed.unknown,[]);
    assert.deepEqual(parsed.public_values,{});
  } finally {
    fs.rmSync(temp,{recursive:true,force:true});
  }
});
