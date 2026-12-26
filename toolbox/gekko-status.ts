// Informational Pi tool (spec 084 / S7). No policy, dialog or launch writes.
import type { ExtensionAPI } from '@earendil-works/pi-coding-agent';
import type { TSchema } from 'typebox';
import { emitNotifyEvent, safeStatusNote } from './gekko-notify.ts';

const STATES = ['needs_decision', 'exhausted', 'done'] as const;
type Status = typeof STATES[number];
const OK = { ok: true } as const;

export function registerGekkoStatus(pi: Pick<ExtensionAPI, 'registerTool'>, env: NodeJS.ProcessEnv = process.env) {
  pi.registerTool({
    name: 'gekko_status',
    label: 'Avisar al operador',
    description: 'Inform the operator when you need a decision, have exhausted your options, or are done. This tool grants no authority. Omit target or engagement data from the optional note.',
    parameters: {
      type: 'object', properties: {
        state: { type: 'string', enum: STATES },
        note: { type: 'string', maxLength: 200 },
      }, required: ['state'], additionalProperties: false,
    } as unknown as TSchema,
    async execute(_id, params) {
      const { state, note } = params ?? {};
      if (STATES.includes(state as Status) && env.GEKKO_LAUNCH_ID && env.GEKKO_WORKSPACE) {
        await emitNotifyEvent({ type: 'event', launch: env.GEKKO_LAUNCH_ID, ws: env.GEKKO_WORKSPACE,
          kind: state, note: safeStatusNote(note) }, env);
      }
      return { content: [{ type: 'text', text: JSON.stringify(OK) }], details: OK };
    },
  });
}

export default registerGekkoStatus;
