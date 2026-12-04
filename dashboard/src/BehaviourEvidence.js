import { createElement as h } from 'react'

export function BehaviourEvidence({ context }) {
  if (!context) return null
  const stages = Array.isArray(context.stages) ? context.stages : []
  const limitations = Array.isArray(context.limitations) ? context.limitations : []
  return h('details', { className: 'small' },
    h('summary', null, 'Behaviour evidence'),
    h('p', null, `Identity ${context.identity} · Evidence ${context.evidence_quality}`),
    h('p', { className: 'muted' }, `${context.time_basis} · ${context.window_seconds}s window · Continuity ${context.continuity_generation}`),
    h('ol', null, stages.map((stage) => h('li', { key: stage.event_id },
      h('time', { dateTime: stage.observed_at }, stage.observed_at), ' ',
      stage.kind, ' ', h('code', null, stage.event_id)))),
    h('ul', null, limitations.map((note) => h('li', { key: note }, note))))
}
