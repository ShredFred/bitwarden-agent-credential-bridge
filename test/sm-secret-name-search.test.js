import test from 'node:test';
import assert from 'node:assert/strict';
import { matchSecretNames, validSecretNameQuery } from '../src/sm-secret-name-search.mjs';
test('searches names without case, separator or duplicate artifacts', () => {
  const names = ['Demo-Example', 'phq_demo_user', 'Other', 'Demo-Example', 'Demo_\u001b[31m'];
  assert.deepEqual(matchSecretNames(names, 'demo'), {
    matching_keys: ['Demo-Example', 'phq_demo_user'], matching_count: 2, truncated: false
  });
  assert.deepEqual(matchSecretNames(names, 'DEMO\u2013Example').matching_keys, ['Demo-Example']);
});
test('rejects empty or overly broad queries and caps output', () => {
  for (const q of ['', 'ab', '._-', '*', ' demo', 'demo\n']) assert.equal(validSecretNameQuery(q), false);
  assert.throws(() => matchSecretNames([], '*'), /invalid_search/);
  const result = matchSecretNames(Array.from({length: 28}, (_, i) => 'Demo-' + i), 'demo');
  assert.equal(result.matching_keys.length, 20);
  assert.equal(result.matching_count, 28);
  assert.equal(result.truncated, true);
});

test('prefix and bounded regex match deliberately different subsets', () => {
  const names = ['Demo-Example', 'phq_demo_user', 'Demo.Other', 'Demo-Else'];
  assert.equal(matchSecretNames(names, 'DEMO', 'prefix').matching_count, 3);
  assert.deepEqual(matchSecretNames(names, '^demo.*example$', 'regex').matching_keys, ['Demo-Example']);
  assert.deepEqual(matchSecretNames(names, String.raw`^demo\.other$`, 'regex').matching_keys, ['Demo.Other']);
  for (const q of ['^(demo+)+$', '^demo.*.*$', '^dem[o]$', '.*']) {
    assert.equal(validSecretNameQuery(q, 'regex'), false, q);
  }
  assert.equal(validSecretNameQuery('demo', 'glob'), false);
});
