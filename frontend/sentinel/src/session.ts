import { parseEvent, parseResult } from './audit.ts'
import type { AuditResult, Finding, LogLevel } from './audit.ts'

export type Log = { level: LogLevel; message: string; time: string }
export interface Snapshot {
  state: 'ready' | 'running' | 'done' | 'error'
  step: number
  findings: Finding[]
  result: AuditResult | null
  logs: Log[]
  mode: 'demo' | 'live'
  backend: string
  targetName: string
  elapsed: number
}
const key = 'sentinel-audit-v1'

export function readSession(): Snapshot | null {
  try {
    const value = JSON.parse(sessionStorage.getItem(key) || 'null')
    if (
      !value ||
      !['ready', 'running', 'done', 'error'].includes(value.state) ||
      !['demo', 'live'].includes(value.mode) ||
      typeof value.backend !== 'string' ||
      typeof value.targetName !== 'string' ||
      !Number.isInteger(value.step) ||
      value.step < -1 ||
      value.step > 4 ||
      !Number.isFinite(value.elapsed) ||
      value.elapsed < 0
    )
      return null
    const result = value.result ? parseResult(value.result) : null
    if (value.state === 'done' && !result) return null
    for (const finding of value.findings)
      parseEvent({ type: 'finding', finding })
    for (const log of value.logs) {
      parseEvent({ type: 'log', ...log })
      if (typeof log.time !== 'string') return null
    }
    return { ...value, result }
  } catch {
    return null
  }
}

export function saveSession(value: Snapshot) {
  try {
    sessionStorage.setItem(key, JSON.stringify(value))
    return true
  } catch {
    // Never restore an obsolete running/result snapshot after a failed save.
    try {
      sessionStorage.removeItem(key)
    } catch {
      /* Storage can be disabled. */
    }
    return false
  }
}
