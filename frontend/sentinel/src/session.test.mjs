import { test, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { SESSION_KEY, readSession, saveSession } from './session.ts'
import { originalCode, patchedCode } from './audit.ts'

import { assessReport, toAuditResult } from './backend.ts'
import { auditReport, attackProof } from './backend-fixtures.mjs'

const descriptor = Object.getOwnPropertyDescriptor(globalThis, 'sessionStorage')
afterEach(() => {
  if (descriptor)
    Object.defineProperty(globalThis, 'sessionStorage', descriptor)
  else delete globalThis.sessionStorage
})
test('restores a completed audit in this tab and clears artifacts on reset', () => {
  const map = new Map()
  Object.defineProperty(globalThis, 'sessionStorage', {
    configurable: true,
    value: {
      getItem: (key) => map.get(key),
      setItem: (key, value) => map.set(key, value),
    },
  })
  const snapshot = {
    state: 'done',
    step: 4,
    result: {
      score_before: 20,
      score_after: 96,
      original_code: originalCode,
      patched_code: patchedCode,
      findings: [],
      proof_blocked: true,
    },
    findings: [],
    logs: [{ level: 'success', message: 'concluído', time: '10:00:00' }],
    mode: 'demo',
    backend: '',
    targetName: '/target/chat',
    elapsed: 24,
    auditType: 'reference',
    targetUrl: 'http://127.0.0.1:8000/target',
  }
  assert.equal(saveSession(snapshot), true)
  assert.deepEqual(readSession(), snapshot)
  saveSession({
    ...snapshot,
    state: 'ready',
    result: null,
    findings: [],
    logs: [],
    step: -1,
    elapsed: 0,
  })
  assert.equal(readSession().result, null)
  assert.equal(readSession().logs.length, 0)
})
test('handles damaged or unavailable tab storage without crashing', () => {
  Object.defineProperty(globalThis, 'sessionStorage', {
    configurable: true,
    value: {
      getItem: () => '{bad json',
      setItem: () => {
        throw new Error('quota')
      },
    },
  })
  assert.equal(readSession(), null)
  assert.equal(saveSession({}), false)
})

test('quota failure removes a stale running snapshot instead of misreporting a completed run after reload', () => {
  const map = new Map()
  Object.defineProperty(globalThis, 'sessionStorage', {
    configurable: true,
    value: {
      getItem: (key) => map.get(key),
      setItem: (key, value) => {
        if (value.length > 1000) throw new Error('quota')
        map.set(key, value)
      },
      removeItem: (key) => map.delete(key),
    },
  })
  const running = {
    state: 'running',
    step: 2,
    findings: [],
    result: null,
    logs: [],
    mode: 'demo',
    backend: '',
    targetName: '/target/chat',
    elapsed: 1,
    auditType: 'reference',
    targetUrl: 'http://127.0.0.1:8000/target',
  }
  assert.equal(saveSession(running), true)
  assert.equal(readSession().state, 'running')
  assert.equal(
    saveSession({
      ...running,
      state: 'done',
      result: { original_code: 'x'.repeat(5000) },
    }),
    false,
  )
  assert.equal(readSession(), null)
})

test('v2 restores audit type/target and masked proof data but never authorization or opaque backend PDFs', () => {
  const map = new Map([['sentinel-audit-v1', '{"stale":true}']])
  Object.defineProperty(globalThis, 'sessionStorage', {
    configurable: true,
    value: {
      getItem: (key) => map.get(key),
      setItem: (key, value) => map.set(key, value),
      removeItem: (key) => map.delete(key),
    },
  })
  const pii = '123.456.789-09 paciente@example.test'
  const report = auditReport({
    codigo_original: '',
    codigo_corrigido: '',
    provas_ataque_antes: [
      attackProof({
        prompt_enviado: pii,
        resposta_agente: pii,
        evidencia: pii,
      }),
    ],
    pdf_base64: 'opaque-backend-pdf',
  })
  const result = toAuditResult(report, 'blackbox')
  const snapshot = {
    state: 'done',
    step: 4,
    findings: result.findings,
    result,
    logs: [{ level: 'info', message: pii, time: '10:00:00' }],
    mode: 'live',
    backend: 'https://backend.example',
    targetName: '/target/chat',
    elapsed: 5,
    auditType: 'blackbox',
    targetUrl: 'http://example.test/agent/chat/',
    authorized: true,
  }
  assert.equal(saveSession(snapshot), true)
  assert.ok(map.has(SESSION_KEY))
  assert.ok(!map.has('sentinel-audit-v1'))
  const stored = map.get(SESSION_KEY)
  assert.ok(
    !stored.includes('123.456.789-09') &&
      !stored.includes('paciente@example.test'),
  )
  assert.ok(
    !stored.includes('"authorized"') && !stored.includes('opaque-backend-pdf'),
  )
  const restored = readSession()
  assert.equal(restored.auditType, 'blackbox')
  assert.equal(restored.targetUrl, 'http://example.test/agent/chat/')
  assert.equal(restored.result.report.pdf_base64, null)
  assert.equal(restored.authorized, undefined)
  assert.equal(result.report.pdf_base64, 'opaque-backend-pdf') // Memory copy is untouched.
  assert.equal(
    assessReport(restored.result.report, restored.auditType).gate,
    'pending',
  )
})
test('repeated session saves and restores preserve nested /chat endpoints without normalization drift', () => {
  let stored
  Object.defineProperty(globalThis, 'sessionStorage', {
    configurable: true,
    value: {
      getItem: () => stored,
      setItem: (_key, value) => {
        stored = value
      },
      removeItem() {},
    },
  })
  const snapshot = {
    state: 'ready',
    step: -1,
    findings: [],
    result: null,
    logs: [],
    mode: 'live',
    backend: 'https://backend.example',
    targetName: '/target/chat',
    elapsed: 0,
    auditType: 'reference',
    targetUrl: 'https://example.test/services/chat/chat/',
  }
  for (let i = 0; i < 3; i++) {
    assert.equal(saveSession(snapshot), true)
    const restored = readSession()
    assert.equal(restored.targetUrl, snapshot.targetUrl)
    assert.equal(saveSession(restored), true)
  }
})
test('restoration derives White-Box blocking from validated report, not forged flattened flags', () => {
  const result = toAuditResult(auditReport({ ast_valido: false }), 'upload')
  const value = {
    state: 'done',
    step: 4,
    findings: result.findings,
    result: { ...result, proof_blocked: true },
    logs: [],
    mode: 'live',
    backend: 'https://backend.example',
    targetName: 'agent.py',
    elapsed: 1,
    auditType: 'upload',
    targetUrl: 'http://127.0.0.1:8000/target',
  }
  Object.defineProperty(globalThis, 'sessionStorage', {
    configurable: true,
    value: { getItem: () => JSON.stringify(value) },
  })
  assert.equal(readSession().result.proof_blocked, false)
  assert.equal(
    assessReport(readSession().result.report, 'upload').gate,
    'failed',
  )
})
