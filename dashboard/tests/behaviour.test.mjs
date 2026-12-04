import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { BehaviourEvidence } from '../src/BehaviourEvidence.js'

test('renders evidence, attribution and limitations as safe text', () => {
  const context = {
    identity: 'process:247:12', evidence_quality: 'observed', window_seconds: 60,
    time_basis: 'observation receipt time', continuity_generation: 0,
    stages: [{ event_id: 'fixture-1', kind: 'process.created', observed_at: '2026-12-03T00:00:00Z' }],
    limitations: ['<img onerror=alert(1)>'],
  }
  const html = renderToStaticMarkup(createElement(BehaviourEvidence, { context }))
  for (const value of ['Behaviour evidence', 'process:247:12', 'fixture-1', 'observation receipt time', '&lt;img']) {
    assert.ok(html.includes(value), value)
  }
  assert.ok(!html.includes('<img'))
})

test('legacy incidents omit the contextual section', () => {
  assert.equal(renderToStaticMarkup(createElement(BehaviourEvidence, {})), '')
})
