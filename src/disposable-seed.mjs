import { generateFakeSentinel } from './constants.js';
import { SM_DEFAULT_ALLOWED_PROJECT_IDS } from './secrets-manager-defaults.mjs';

export class DisposableSeedError extends Error {
  constructor(code, completed = 0) { super(code); this.code = code; this.completed = completed; }
}

// The only live fixture allowed here is a single, dedicated throwaway project.
// No deletion based on the complement of an inventory or on a name alone.
const keys = Object.freeze(['bridge_demo_bearer', 'bridge_demo_api_key']);
export async function disposableSeed({ profile, allow, list, inspect, create, remove, confirm }) {
  if (profile?.alias !== 'bridge-demo' || profile.prefix !== 'bridge_demo' || profile.mode !== 'write' ||
      !/^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(profile.projectId) ||
      SM_DEFAULT_ALLOWED_PROJECT_IDS.includes(profile.projectId) ||
      allow?.allowed_project_ids?.length !== 1 || allow.allowed_project_ids[0] !== profile.projectId) {
    throw new DisposableSeedError('disposable_project_required');
  }
  const receipts = new Map();
  let created = 0, deleted = 0;
  try {
    const initial = await list();
    if (!Array.isArray(initial) || initial.length) throw new DisposableSeedError('empty_project_required');
    if (await confirm('create', keys) !== true) throw new DisposableSeedError('cancelled');
    for (const key of keys) {
      const current = await list();
      if (!Array.isArray(current) || current.length !== created ||
          !keys.slice(0, created).every(k => current.some(r => r.key === k))) {
        throw new DisposableSeedError('inventory_changed', created);
      }
      const result = await create(key, generateFakeSentinel());
      if (result?.action !== 'created' || !result.id || !result.revision) throw new DisposableSeedError('create_unconfirmed', created);
      receipts.set(key, result);
      created++;
    }
    const snapshot = async () => {
      const entries = await list();
      if (!Array.isArray(entries) || entries.length !== keys.length ||
          new Set(entries.map(r => r.id)).size !== keys.length) {
        throw new DisposableSeedError('inventory_changed', created);
      }
      const revisions = await inspect(keys);
      return keys.map(key => {
        const row = entries.find(r => r.key === key);
        const status = revisions.get(key);
        if (!row?.id || !status?.exists || receipts.get(key).id !== row.id ||
            receipts.get(key).revision !== status.revision || !/^[a-f0-9]{64}$/.test(status.revision)) {
          throw new DisposableSeedError('incomplete_inventory', created);
        }
        return { key, id: row.id, revision: status.revision };
      });
    };
    const plan = await snapshot();
    if (await confirm('delete', keys) === true) {
      if (JSON.stringify(await snapshot()) !== JSON.stringify(plan)) {
        throw new DisposableSeedError('inventory_changed', created);
      }
      for (const row of plan) {
        const result = await remove(row);
        if (result?.action !== 'deleted') throw new DisposableSeedError('outcome_unknown', created - deleted);
        deleted++;
      }
    }
    return { ok: true, mode: 'disposable_project', created, deleted };
  } catch (error) {
    if (error instanceof DisposableSeedError) throw error;
    throw new DisposableSeedError('outcome_unknown', created - deleted);
  }
}
