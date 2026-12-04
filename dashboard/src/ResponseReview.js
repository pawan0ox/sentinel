import { createElement as h } from 'react'

const labels = {
  observe: 'Continue observation',
  review: 'Analyst review',
  simulate_containment: 'Simulated containment',
  below_simulation_score: 'Risk score below simulation threshold',
  target_identity_unverified: 'Exact target identity unavailable',
  continuity_unavailable: 'Current continuity unavailable',
  process_collector_unhealthy: 'Process collector health does not support authorization',
  unverified_contextual_relationship: 'Supporting context does not establish the target relationship',
  continuity_changed: 'Evidence continuity changed',
  insufficient_evidence_quality: 'Insufficient evidence quality or confidence',
  incomplete_evidence: 'One or more supporting observations unavailable',
  contradictory_event_order: 'Supporting observation order is contradictory',
  evidence_expired_or_future: 'Supporting observations outside the freshness window',
  supporting_collector_unhealthy: 'Supporting collector health is insufficient',
  contradictory_or_unverified_identity: 'Supporting identity is contradictory or unverified',
  stage_provenance_mismatch: 'Evidence stages do not match stored observations',
  independent_corroboration_required: 'More independently linked activity is required',
  evidence_limit: 'Too much evidence to review within the policy bound',
  incident_requires_confirmation: 'Incident confirmation required',
  no_simulation_recommendation: 'No simulation recommended',
  authorization_expired: 'Approval window expired',
  current_evidence_changed: 'Evidence changed before authorization',
  target_identity_changed: 'Current target identity changed',
  process_gone_or_uninspectable: 'Target exited or could not be inspected',
  protected_target: 'Protected process',
  protected_or_other_user: 'Protected process or other user',
  process_name_outside_allowlist: 'Target name is outside the configured allowlist',
  runtime_session_changed: 'Runtime restarted since recommendation',
  simulation_completed: 'Simulation completed',
  simulation_failed: 'Simulation failed',
  interrupted_attempt: 'Simulation outcome unavailable after interruption',
  outcome_not_persisted: 'Simulation outcome could not be persisted',
}
const label = (key) => labels[key] || key?.replaceAll('_', ' ') || 'Unavailable'
const list = (values) => h('ul', null, (values || []).map((item) => h('li', { key: item }, label(item))))

export function ResponseReview({ decisions, workflow }) {
  const decision = (decisions || []).find((d) => d.evidence_review)
  if (!decision && !workflow) return null
  const review = decision?.evidence_review
  const current = workflow?.decision_id === decision?.decision_id
  const needsApproval = review?.recommendation === 'simulate_containment' && (!current || !workflow?.attempt_id)
  const thresholds = review?.thresholds
  return h('section', { className: 'panel' }, h('h2', null, 'Response review'),
    review && h('div', null, h('p', null, label(review.recommendation), ' · Audit mode'),
      (!current || !workflow?.attempt_id) && h('p', null, decision.reason),
      thresholds && h('p', { className: 'small' },
        `Score ${decision.score} · review ≥ ${thresholds.review_score} · simulation ≥ ${thresholds.simulation_score}`),
      thresholds && h('p', { className: 'small' },
        `Minimum confidence ${thresholds.minimum_confidence} · evidence window ${thresholds.max_evidence_age_s}s · approval window ${thresholds.approval_seconds}s`),
      review.supporting_rules?.length ? h('p', null, 'Rules ', review.supporting_rules.join(', ')) : null,
      review.restrictions?.length ? h('div', null, h('h4', null, 'Restrictions'), list(review.restrictions)) : null,
      review.evidence_ids?.length ? h('details', null, h('summary', null, 'Supporting event IDs'), list(review.evidence_ids)) : null,
      needsApproval ? h('div', null, h('h4', null, 'Approval requirements'), list(review.requirements),
        h('p', { className: 'small' }, 'Decision ', decision.decision_id, ' · Issued ', decision.timestamp)) : null),
    workflow ? h('div', null, h('p', null, current ? 'Authorization record' : 'Previous authorization record', ' · ', label(workflow.state)),
      workflow.reviewed_by && h('p', null, 'Review recorded by ', workflow.reviewed_by),
      workflow.approved_by && h('p', null, 'Simulation request by ', workflow.approved_by),
      h('p', null, label(workflow.outcome)), h('p', null, 'Host action: none recorded')) : null)
}
