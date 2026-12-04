import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { ResponseReview } from '../src/ResponseReview.js'

test('shows recommendation, thresholds, reasons and non-execution', () => {
  const html = renderToStaticMarkup(createElement(ResponseReview, { decisions: [{
    decision_id: 'latest', score: 64, reason: 'Read evidence <safely>',
    evidence_review: { recommendation: 'simulate_containment', evidence_ids: ['event-A'],
      restrictions: ['continuity_changed'], requirements: ['confirmed incident'],
      thresholds: { review_score: 25, simulation_score: 50 } },
  }], workflow: { decision_id: 'old', state: 'unconfirmed', outcome: 'interrupted_attempt' } }))
  for (const text of ['Simulated containment', 'Read evidence &lt;safely&gt;', 'simulation ≥ 50',
    'Approval requirements', 'event-A', 'Host action: none recorded', 'Previous authorization record']) {
    assert.ok(html.includes(text), text)
  }
  assert.ok(!html.includes('<button'))
})

test('legacy policy rows remain separate from simulations', () => {
  assert.equal(renderToStaticMarkup(createElement(ResponseReview, { decisions: [{ action: 'BLOCK', executed: false }] })), '')
})
