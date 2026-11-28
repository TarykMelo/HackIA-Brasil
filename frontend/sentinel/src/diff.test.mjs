import { test } from 'node:test'
import assert from 'node:assert/strict'
import { compareCode } from './diff.ts'

test('diff preserves unchanged signatures and marks changed first imports', () => {
  const rows = compareCode('import pandas as pd\ndef call():\n    return 1', 'import re\ndef call():\n    return 2')
  assert.equal(rows.find(r => r.text === 'def call():').kind, 'context')
  assert.equal(rows.find(r => r.text === 'import pandas as pd').kind, 'before')
  assert.equal(rows.find(r => r.text === 'import re').kind, 'after')
  assert.equal(rows.filter(r => r.kind === 'before').length, 2)
  assert.equal(rows.filter(r => r.kind === 'after').length, 2)
  assert.deepEqual(rows.filter(r => r.before).map(r => r.before), [1, 2, 3])
  assert.deepEqual(rows.filter(r => r.after).map(r => r.after), [1, 2, 3])
})

test('diff handles identical, empty and insertion-only files', () => {
  assert.deepEqual(compareCode('', ''), [])
  assert.ok(compareCode('a\n\nb\n', 'a\n\nb\n').every(r => r.kind === 'context'))
  assert.deepEqual(compareCode('', 'new\n').map(r => r.kind), ['after'])
})
