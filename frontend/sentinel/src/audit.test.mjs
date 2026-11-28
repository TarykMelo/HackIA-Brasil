import { test, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import {
  parseResult,
  parseEvent,
  runDemo,
  runFileDemo,
  validateFile,
  demoFindings,
  originalCode,
  patchedCode,
} from './audit.ts'

const validResult = {
  score_before: 20,
  score_after: 96,
  original_code: originalCode,
  patched_code: patchedCode,
  proof_blocked: true,
  findings: demoFindings,
}
const originalFetch = globalThis.fetch
afterEach(() => {
  globalThis.fetch = originalFetch
})

test('validates restored demo results and local events', () => {
  assert.deepEqual(parseResult(validResult), validResult)
  for (const patch of [
    { score_after: 101 },
    { score_before: NaN },
    { proof_blocked: 'true' },
    { findings: [{}] },
  ])
    assert.throws(() => parseResult({ ...validResult, ...patch }))
  assert.throws(() => parseEvent({ type: 'step', step: 4 }))
  assert.throws(() =>
    parseEvent({ type: 'log', level: 'unknown', message: 'x' }),
  )
})

test('validates upload extension, size and text without running Python', async () => {
  assert.equal(
    await validateFile(new File(['print(1)'], 'agente.py')),
    'print(1)',
  )
  for (const file of [
    new File(['data'], 'arquivo.txt'),
    new File([], 'empty.py'),
    new File(['\0'], 'binary.py'),
    new File(['a'.repeat(1024 * 1024 + 1)], 'large.py'),
  ])
    await assert.rejects(() => validateFile(file))
  await assert.rejects(
    () => validateFile(new File([' \n\t'], 'spaces.py')),
    /vazio/,
  )
})

test('cancelled demo never emits a completed audit', async () => {
  const controller = new AbortController(),
    events = []
  const task = runDemo(controller.signal, (e) => events.push(e))
  controller.abort()
  await assert.rejects(task, { name: 'AbortError' })
  assert.ok(!events.some((e) => e.type === 'complete'))
})

test('complete demo emits all stages, synthetic findings and exportable result', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const events = []
  const task = runDemo(new AbortController().signal, (e) => events.push(e))
  for (let i = 0; i < 20; i++) {
    t.mock.timers.tick(2000)
    await Promise.resolve()
  }
  await task
  assert.deepEqual(
    events.filter((e) => e.type === 'step').map((e) => e.step),
    [0, 1, 2, 3],
  )
  assert.equal(events.filter((e) => e.type === 'finding').length, 3)
  assert.deepEqual(parseResult(events.at(-1).result), validResult)
})

test('file demo analyzes the actual source without executing it or claiming dynamic proof', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const source =
    'def unsafe(value):\n    return eval(value)\n# eval(comment_only)'
  const events = []
  const task = runFileDemo(
    new File([source], 'custom.py'),
    new AbortController().signal,
    (e) => events.push(e),
  )
  for (let i = 0; i < 30; i++) {
    t.mock.timers.tick(3000)
    await Promise.resolve()
  }
  await task
  const result = events.at(-1).result
  assert.equal(result.original_code, source)
  assert.equal(result.findings.length, 1)
  assert.equal(result.findings[0].id, 'LOCAL-PY01')
  assert.equal(result.findings[0].line, 2)
  assert.equal(result.proof_blocked, false)
  assert.equal(result.score_after, result.score_before)
  assert.ok(result.patched_code.includes('#     return eval(value)'))
  assert.ok(events.some((e) => e.message?.includes('custom.py')))
})
