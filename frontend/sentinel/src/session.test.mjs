import { test, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { readSession, saveSession } from './session.ts'
import { originalCode, patchedCode } from './audit.ts'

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
