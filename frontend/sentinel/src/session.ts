import {
  apiBase,
  DEFAULT_TARGET,
  maskText,
  normalizeTargetUrl,
  parseEvent,
  parseStoredResult,
  sanitizeFinding,
} from './backend.ts'
import type { AuditType, AuditResult, Finding, LogLevel } from './backend.ts'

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
  auditType: AuditType
  targetUrl: string
}
export const SESSION_KEY = 'sentinel-audit-v2'

function safeSnapshot(value: Snapshot): Snapshot {
  const result = value.result ? parseStoredResult(value.result) : null
  // Opaque backend PDFs cannot be redacted here. Restored sessions use local PDF.
  if (result?.report) result.report = { ...result.report, pdf_base64: null }
  let targetUrl = DEFAULT_TARGET
  try {
    normalizeTargetUrl(value.targetUrl)
    // Preserve the user's input, not a base that could lose another /chat
    // suffix when the session is restored or the request is constructed.
    targetUrl = value.targetUrl.trim()
  } catch {
    /* Do not save incomplete URL edits. */
  }
  return {
    state: value.state,
    step: value.step,
    mode: value.mode,
    backend: value.backend,
    targetName: maskText(value.targetName),
    elapsed: value.elapsed,
    auditType: value.auditType,
    targetUrl,
    result,
    findings: value.findings.map(sanitizeFinding),
    logs: value.logs.map((log) => ({
      level: log.level,
      time: maskText(log.time),
      message: maskText(log.message),
    })),
    // Authorization is deliberately not part of this object or schema.
  }
}
export function readSession(): Snapshot | null {
  try {
    sessionStorage.removeItem?.('sentinel-audit-v1')
    const value = JSON.parse(sessionStorage.getItem(SESSION_KEY) || 'null')
    if (
      !value ||
      !['ready', 'running', 'done', 'error'].includes(value.state) ||
      !['demo', 'live'].includes(value.mode) ||
      typeof value.backend !== 'string' ||
      typeof value.targetName !== 'string' ||
      !['reference', 'upload', 'blackbox'].includes(value.auditType) ||
      typeof value.targetUrl !== 'string' ||
      !Number.isInteger(value.step) ||
      value.step < -1 ||
      value.step > 4 ||
      !Number.isFinite(value.elapsed) ||
      value.elapsed < 0 ||
      !Array.isArray(value.findings) ||
      !Array.isArray(value.logs) ||
      (value.mode === 'demo' && value.auditType === 'blackbox')
    )
      return null
    normalizeTargetUrl(value.targetUrl)
    if (value.mode === 'live') apiBase(value.backend)
    const result = value.result ? parseStoredResult(value.result) : null
    if (
      value.state === 'done' &&
      (!result ||
        (value.mode === 'live' &&
          (!result.report || result.audit_type !== value.auditType)))
    )
      return null
    for (const finding of value.findings)
      parseEvent({ type: 'finding', finding })
    for (const log of value.logs) {
      parseEvent({ type: 'log', ...log })
      if (typeof log.time !== 'string') return null
    }
    return safeSnapshot({ ...value, result })
  } catch {
    return null
  }
}
export function saveSession(value: Snapshot) {
  try {
    sessionStorage.removeItem?.('sentinel-audit-v1')
    sessionStorage.setItem(SESSION_KEY, JSON.stringify(safeSnapshot(value)))
    return true
  } catch {
    try {
      sessionStorage.removeItem(SESSION_KEY)
    } catch {
      /* Storage can be disabled. */
    }
    return false
  }
}
