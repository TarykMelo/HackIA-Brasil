import { test, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { apiBase, parseResult, parseEvent, runRemote, runDemo, runFileDemo, demoFindings, originalCode, patchedCode } from './audit.ts'
import { validateFile } from './file-validation.ts'

const validResult = { score_before: 20, score_after: 96, original_code: originalCode, patched_code: patchedCode, proof_blocked: true, findings: demoFindings }
const originalFetch = globalThis.fetch
afterEach(() => { globalThis.fetch = originalFetch })

test('rejects malformed or misleading backend results', () => {
  assert.deepEqual(parseResult(validResult), validResult)
  for (const patch of [{ score_after: 101 }, { score_before: NaN }, { proof_blocked: 'true' }, { patched_code: '' }, { findings: [{}] }]) assert.throws(() => parseResult({ ...validResult, ...patch }))
  assert.throws(() => parseEvent({ type: 'step', step: 4 }))
  assert.throws(() => parseEvent({ type: 'log', level: 'unknown', message: 'x' }))
})

test('validates upload extension, size and text without running Python', async () => {
  assert.equal(await validateFile(new File(['print(1)'], 'agente.py')), 'print(1)')
  for (const file of [new File(['data'], 'arquivo.txt'), new File([], 'empty.py'), new File(['\0'], 'binary.py'), new File(['a'.repeat(1024 * 1024 + 1)], 'large.py')]) await assert.rejects(() => validateFile(file))
  await assert.rejects(() => validateFile(new File([' \n\t'], 'spaces.py')), /vazio/)
})

test('refuses credentials and invalid protocols in backend URLs', () => {
  assert.equal(apiBase('https://api.example.com/base/'), 'https://api.example.com/base')
  for (const url of ['javascript:alert(1)', 'file:///etc/passwd', 'https://user:password@example.com', 'https://example.com?token=abc']) assert.throws(() => apiBase(url))
})

test('refuses plaintext remote uploads but supports loopback development', () => {
  assert.throws(() => apiBase('http://api.example.com'), /HTTPS/)
  assert.throws(() => apiBase('http://192.168.1.5:8000'), /HTTPS/)
  for (const host of ['localhost', '127.0.0.1', '[::1]']) assert.equal(apiBase(`http://${host}:8000`), `http://${host}:8000`)
})

test('sends target JSON to audit endpoint and accepts final JSON', async () => {
  let request
  globalThis.fetch = async (url, options) => { request = { url, ...options }; return Response.json(validResult) }
  const events = []
  await runRemote('https://example.com', null, new AbortController().signal, e => events.push(e))
  assert.equal(request.url, 'https://example.com/api/audit')
  assert.deepEqual(JSON.parse(request.body), { target: '/target/chat' })
  assert.equal(events.at(-1).result.proof_blocked, true)
})

test('sends .py as multipart file without overriding boundary', async () => {
  const file = new File(['# test'], 'alvo.py')
  globalThis.fetch = async (url, options) => {
    assert.equal(url, 'https://example.com/api/audit/upload')
    assert.equal(options.body.get('file').name, file.name)
    assert.equal(options.headers['Content-Type'], undefined)
    return Response.json(validResult)
  }
  await runRemote('https://example.com', file, new AbortController().signal, () => {})
})

test('accepts case-insensitive JSON and SSE media types with parameters', async () => {
  for (const [contentType, body] of [
    ['Application/JSON; Charset=UTF-8', JSON.stringify(validResult)],
    ['Text/Event-Stream; Charset=UTF-8', `data: ${JSON.stringify({ type: 'complete', result: validResult })}\n\n`],
  ]) {
    globalThis.fetch = async () => new Response(body, { headers: { 'Content-Type': contentType } })
    const events = []
    await runRemote('https://example.com', null, new AbortController().signal, e => events.push(e))
    assert.equal(events.at(-1).result.score_after, 96)
  }
})

test('streams chunked SSE in order, including CRLF and EOF frame', async () => {
  const data = `data: {"type":"step","step":1}\r\n\r\ndata: {"type":"log","level":"info","message":"pronto"}\r\n\r\ndata: ${JSON.stringify({ type: 'complete', result: validResult })}`
  const bytes = new TextEncoder().encode(data)
  globalThis.fetch = async () => new Response(new ReadableStream({ start(c) { for (let i = 0; i < bytes.length; i += 7) c.enqueue(bytes.slice(i, i + 7)); c.close() } }), { headers: { 'Content-Type': 'text/event-stream' } })
  const events = []
  await runRemote('https://example.com', null, new AbortController().signal, e => events.push(e))
  assert.deepEqual(events.map(e => e.type), ['step', 'log', 'complete'])
})

test('fails closed on HTTP errors or an incomplete SSE stream', async () => {
  globalThis.fetch = async () => new Response('', { status: 503 })
  await assert.rejects(() => runRemote('https://example.com', null, new AbortController().signal, () => {}), /503/)
  globalThis.fetch = async () => new Response('data: {"type":"step","step":0}\n\n', { headers: { 'Content-Type': 'text/event-stream' } })
  await assert.rejects(() => runRemote('https://example.com', null, new AbortController().signal, () => {}), /antes da conclusão/)
})

test('cancelled demo never emits a completed audit', async () => {
  const controller = new AbortController(), events = []
  const task = runDemo(controller.signal, e => events.push(e))
  controller.abort()
  await assert.rejects(task, { name: 'AbortError' })
  assert.ok(!events.some(e => e.type === 'complete'))
})

test('complete demo emits all stages, synthetic findings and exportable result', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const events = []
  const task = runDemo(new AbortController().signal, e => events.push(e))
  for (let i = 0; i < 20; i++) { t.mock.timers.tick(2000); await Promise.resolve() }
  await task
  assert.deepEqual(events.filter(e => e.type === 'step').map(e => e.step), [0, 1, 2, 3])
  assert.equal(events.filter(e => e.type === 'finding').length, 3)
  assert.deepEqual(parseResult(events.at(-1).result), validResult)
})

test('file demo analyzes the actual source without executing it or claiming dynamic proof', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const source = 'def unsafe(value):\n    return eval(value)\n# eval(comment_only)'
  const events = []
  const task = runFileDemo(new File([source], 'custom.py'), new AbortController().signal, e => events.push(e))
  for (let i = 0; i < 30; i++) { t.mock.timers.tick(3000); await Promise.resolve() }
  await task
  const result = events.at(-1).result
  assert.equal(result.original_code, source)
  assert.equal(result.findings.length, 1)
  assert.equal(result.findings[0].id, 'LOCAL-PY01')
  assert.equal(result.findings[0].line, 2)
  assert.equal(result.proof_blocked, false)
  assert.equal(result.score_after, result.score_before)
  assert.ok(result.patched_code.includes('#     return eval(value)'))
  assert.ok(events.some(e => e.message?.includes('custom.py')))
})
