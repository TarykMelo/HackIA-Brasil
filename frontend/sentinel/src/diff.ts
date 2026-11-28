import { diffLines } from 'diff'

export interface DiffRow {
  text: string
  kind: 'before' | 'after' | 'context'
  before?: number
  after?: number
}

export function compareCode(before: string, after: string): DiffRow[] {
  // Bound the work for large uploaded files. A complete replacement is still
  // accurate when a minimal diff cannot be found within the time budget.
  const changes = diffLines(before, after, { timeout: 150 }) ?? [
    { value: before, removed: true, added: false },
    { value: after, added: true, removed: false },
  ]
  let oldLine = 1,
    newLine = 1
  return changes.flatMap((change) => {
    if (!change.value) return []
    return change.value
      .replace(/\n$/, '')
      .split('\n')
      .map((text) => ({
        text,
        kind: change.added ? 'after' : change.removed ? 'before' : 'context',
        before: change.added ? undefined : oldLine++,
        after: change.removed ? undefined : newLine++,
      }))
  })
}
