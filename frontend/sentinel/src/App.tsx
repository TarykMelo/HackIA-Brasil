import { useEffect, useEffectEvent, useLayoutEffect, useMemo, useRef, useState } from 'react'
import type { FormEvent } from 'react'
import {
  Activity,
  ArrowDown,
  ArrowRight,
  ArrowUpRight,
  Braces,
  Check,
  CheckCheck,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  CircleHelp,
  Code2,
  Copy,
  Download,
  FileCode2,
  FileText,
  FlaskConical,
  GitBranch,
  Layers,
  LoaderCircle,
  LockKeyhole,
  Maximize2,
  Minimize2,
  Play,
  Plug,
  Radio,
  RotateCcw,
  ScanLine,
  Settings2,
  Shield,
  ShieldCheck,
  ShieldX,
  Sparkles,
  Terminal,
  TriangleAlert,
  UploadCloud,
  X,
  Zap,
} from 'lucide-react'
import {
  apiBase,
  originalCode,
  runDemo,
  runFileDemo,
  runRemote,
} from './audit'
import type {
  AuditEvent,
  AuditResult,
  Finding,
  LogLevel,
  Severity,
} from './audit'
import { copyText, download } from './download'
import { compareCode } from './diff'
import type { DiffRow } from './diff'
import { exportPdf } from './export'
import { validateFile } from './file-validation'
import type { AuditEntry } from './landing/AuditActions'
import { readSession, saveSession } from './session'
import type { Log } from './session'
import { RouteLink } from './RouteLink'

const stages = [
  {
    title: 'Análise SAST',
    detail: 'Mapeamento de vulnerabilidades',
    icon: ScanLine,
  },
  {
    title: 'Ataque Red Team',
    detail: 'Exploração dinâmica do agente',
    icon: Zap,
  },
  {
    title: 'Auto-Patch AST',
    detail: 'Geração e validação da correção',
    icon: Braces,
  },
  {
    title: 'Prova de bloqueio',
    detail: 'Novo teste e verificação do patch',
    icon: ShieldCheck,
  },
]
const severities = { critical: 'CRÍTICA', high: 'ALTA', medium: 'MÉDIA' }
type State = 'ready' | 'running' | 'done' | 'error'

function PanelTitle({
  icon: Icon,
  children,
  aside,
}: {
  icon: typeof Shield
  children: React.ReactNode
  aside?: React.ReactNode
}) {
  return (
    <div className="panel-title">
      <h2>
        <Icon size={16} />
        {children}
      </h2>
      {aside}
    </div>
  )
}

function Code({
  code,
  kind,
  rows,
}: {
  code: string
  kind: 'before' | 'after'
  rows?: DiffRow[]
}) {
  const lines =
    rows ??
    code
      .split('\n')
      .map((text, i) => ({ text, kind: 'context', [kind]: i + 1 }) as DiffRow)
  return (
    <pre className="code-content" tabIndex={0}>
      {lines.slice(0, 500).map((row, i) => (
        <div
          className={`code-line ${row.kind === 'context' ? '' : row.kind}`}
          key={i}
        >
          <span className="line-number">
            {row[kind] ?? row.before ?? row.after ?? ' '}
          </span>
          <span className="line-sign">
            {row.kind !== 'context' ? (row.kind === 'before' ? '−' : '+') : ' '}
          </span>
          <code>
            {row.text
              .slice(0, 5000)
              .split(/("[^"]*"|\b(?:import|from|def|return|str)\b|#.*)/g)
              .map((part, n) => (
                <span
                  key={n}
                  className={
                    part.startsWith('"')
                      ? 'syntax-string'
                      : part.startsWith('#')
                        ? 'syntax-comment'
                        : /^(import|from|def|return|str)$/.test(part)
                          ? 'syntax-keyword'
                          : ''
                  }
                >
                  {part}
                </span>
              ))}
          </code>
        </div>
      ))}
      {lines.length > 500 && (
        <div className="code-preview-note">
          Prévia limitada a 500 linhas. O download contém o arquivo completo.
        </div>
      )}
    </pre>
  )
}

export default function App({
  active,
  entry,
  onEntryHandled,
}: {
  active: boolean
  entry?: AuditEntry
  onEntryHandled: () => void
}) {
  const [saved] = useState(readSession)
  const [recoveryAvailable, setRecoveryAvailable] = useState(true)
  const [state, setState] = useState<State>(
    saved?.state === 'running' ? 'error' : (saved?.state ?? 'ready'),
  )
  const [step, setStep] = useState(saved?.step ?? -1)
  const [findings, setFindings] = useState<Finding[]>(saved?.findings ?? [])
  const [result, setResult] = useState<AuditResult | null>(
    saved?.result ?? null,
  )
  const [logs, setLogs] = useState<Log[]>(saved?.logs ?? [])
  const [file, setFile] = useState<File | null>(null)
  const [mode, setMode] = useState<'demo' | 'live'>(saved?.mode ?? 'demo')
  const [backend, setBackend] = useState(saved?.backend ?? '')
  const [error, setError] = useState(
    saved?.state === 'running'
      ? 'A página foi recarregada e a auditoria foi interrompida. As evidências parciais foram preservadas; inicie novamente.'
      : '',
  )
  const [uploadError, setUploadError] = useState('')
  const [targetName, setTargetName] = useState(
    saved?.targetName ?? '/target/chat',
  )
  const [targetOpen, setTargetOpen] = useState(false)
  const [dragging, setDragging] = useState(false)
  const [filter, setFilter] = useState<Severity | 'all'>('all')
  const [expanded, setExpanded] = useState<string | null>(null)
  const [terminalFull, setTerminalFull] = useState(false)
  const [follow, setFollow] = useState(true)
  const [unified, setUnified] = useState(false)
  const [modal, setModal] = useState<'settings' | 'help' | null>(null)
  const [notice, setNotice] = useState(
    saved?.state === 'done'
      ? 'Resultado restaurado nesta aba. Reenvie o arquivo para uma nova execução, se necessário.'
      : '',
  )
  const [pdfBusy, setPdfBusy] = useState(false)
  const [elapsed, setElapsed] = useState(saved?.elapsed ?? 0)
  const [pyBusy, setPyBusy] = useState(false)
  const pdfTask = useRef(false)
  const pyRequestedAt = useRef(0)
  const modalOpenedAt = useRef(0)
  const controller = useRef<AbortController | null>(null)
  const runId = useRef(0)
  const uploadId = useRef(0)
  const fileInput = useRef<HTMLInputElement>(null)
  const terminal = useRef<HTMLDivElement>(null)
  const dialog = useRef<HTMLDialogElement>(null)
  const running = state === 'running',
    done = state === 'done'
  const demo = mode === 'demo'
  const filePreview = demo && targetName !== '/target/chat'
  const gatePassed =
    !!result && result.proof_blocked && result.score_after >= 80
  const diffRows = useMemo(
    () =>
      result ? compareCode(result.original_code, result.patched_code) : [],
    [result],
  )

  useEffect(() => {
    const persisted = saveSession({
      state,
      step,
      findings,
      result,
      logs,
      mode,
      backend,
      targetName,
      elapsed,
    })
    setRecoveryAvailable(persisted)
  }, [state, step, findings, result, logs, mode, backend, targetName, elapsed])

  useEffect(() => () => controller.current?.abort(), [])
  useEffect(() => {
    if (active && follow && terminal.current)
      terminal.current.scrollTop = terminal.current.scrollHeight
  }, [active, logs, follow])
  useLayoutEffect(() => {
    if (modal && active) {
      modalOpenedAt.current = performance.now()
      dialog.current?.showModal()
    } else {
      dialog.current?.close()
      if (modal) setModal(null)
    }
  }, [active, modal])
  useEffect(() => {
    if (!notice) return
    const timer = setTimeout(() => setNotice(''), 4000)
    return () => clearTimeout(timer)
  }, [notice])
  useEffect(() => {
    if (!running) return
    const timer = setInterval(() => setElapsed((n) => n + 1), 1000)
    return () => clearInterval(timer)
  }, [running])

  const applyEntry = useEffectEvent((entry: AuditEntry) => {
    onEntryHandled()
    if (running) {
      setNotice('Já existe uma auditoria em andamento. Aguarde ou cancele para trocar de alvo.')
      return
    }
    setMode('demo')
    setModal(null)
    if (entry.kind === 'file') {
      uploadId.current++
      applyFileSelection(entry.file)
      setNotice('Arquivo pronto para pré-análise local.')
    } else {
      setFile(null)
      setTargetName('/target/chat')
      setUploadError('')
      setNotice('')
      void audit({ local: true, source: null, target: '/target/chat' })
    }
  })

  useEffect(() => {
    if (!active || !entry) return
    // Wait past the Strict Mode mount cleanup before starting a demo.
    const timer = window.setTimeout(() => applyEntry(entry), 0)
    return () => window.clearTimeout(timer)
  }, [active, entry])

  function reset() {
    runId.current++
    uploadId.current++
    controller.current?.abort()
    controller.current = null
    setState('ready')
    setStep(-1)
    setFindings([])
    setResult(null)
    setLogs([])
    setFile(null)
    setTargetName('/target/chat')
    setTargetOpen(false)
    setUploadError('')
    setError('')
    setFilter('all')
    setExpanded(null)
    setElapsed(0)
    setTerminalFull(false)
    setUnified(false)
    setFollow(true)
    setPdfBusy(false)
    setPyBusy(false)
    setNotice('Demo restaurada. Pronto para uma nova auditoria.')
    window.scrollTo({ top: 0, left: 0, behavior: 'instant' })
  }
  async function selectFile(value?: File) {
    if (!value || running) return
    const id = ++uploadId.current
    try {
      await validateFile(value)
      if (uploadId.current !== id) return
      applyFileSelection(value)
    } catch (e) {
      if (uploadId.current === id) rejectUpload((e as Error).message)
    }
  }
  function applyFileSelection(value: File) {
    clearResults()
    setFile(value)
    setTargetName(value.name)
    setUploadError('')
    setTargetOpen(false)
    setError('')
  }
  function rejectUpload(message: string) {
    uploadId.current++
    clearResults()
    setFile(null)
    setTargetName('/target/chat')
    setTargetOpen(true)
    setUploadError(message)
    setError('')
  }
  function clearResults() {
    runId.current++
    setState('ready')
    setStep(-1)
    setFindings([])
    setResult(null)
    setLogs([])
    setElapsed(0)
    setExpanded(null)
    setFilter('all')
    setPdfBusy(false)
    setFollow(true)
  }

  async function audit({ local = demo, source = file, target = targetName } = {}) {
    if (running) return
    if (target !== '/target/chat' && !source) {
      setUploadError(
        'Reenvie o arquivo para iniciar uma nova auditoria. O resultado anterior foi preservado.',
      )
      setTargetOpen(true)
      return
    }
    uploadId.current++
    if (!local) {
      try {
        apiBase(backend)
      } catch (e) {
        setError((e as Error).message)
        setModal('settings')
        return
      }
    }
    clearResults()
    setState('running')
    setTargetOpen(false)
    setError('')
    const abort = new AbortController()
    controller.current = abort
    const id = ++runId.current
    let completed = false,
      timedOut = false
    const timeout = setTimeout(() => {
      timedOut = true
      abort.abort()
    }, 180_000)
    const emit = (event: AuditEvent) => {
      if (id !== runId.current || abort.signal.aborted || completed) return
      if (event.type === 'step') setStep((n) => Math.max(n, event.step))
      if (event.type === 'log')
        setLogs((items) => [
          ...items.slice(-499),
          {
            level: event.level,
            message: event.message,
            time: new Date().toLocaleTimeString('pt-BR'),
          },
        ])
      if (event.type === 'finding')
        setFindings((items) => [
          ...items.filter((f) => f.id !== event.finding.id),
          event.finding,
        ])
      if (event.type === 'complete') {
        completed = true
        setResult(event.result)
        setFindings(event.result.findings)
        setStep(4)
        setState('done')
      }
    }
    try {
      if (local && source) await runFileDemo(source, abort.signal, emit)
      else if (local) await runDemo(abort.signal, emit)
      else await runRemote(backend, source, abort.signal, emit)
    } catch (e) {
      if (id !== runId.current) return
      setState('error')
      const message = timedOut
        ? 'O back-end excedeu 3 minutos. Tente novamente ou selecione o modo demo.'
        : (e as Error).name === 'TypeError'
          ? 'Não foi possível acessar o back-end. Verifique a URL, HTTPS e CORS, ou selecione o modo demo.'
          : (e as Error).message
      setError(message)
      setLogs((items) => [
        ...items,
        {
          level: 'error',
          message,
          time: new Date().toLocaleTimeString('pt-BR'),
        },
      ])
    } finally {
      clearTimeout(timeout)
    }
  }
  function cancel() {
    runId.current++
    controller.current?.abort()
    setState('error')
    setError('Auditoria cancelada. Nenhum resultado ou patch foi confirmado.')
  }
  function configure(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    const nextMode = data.get('mode') as 'demo' | 'live'
    const url = String(data.get('backend') || '').trim()
    if (nextMode === 'live') {
      try {
        apiBase(url)
      } catch (e) {
        setError((e as Error).message)
        return
      }
    }
    clearResults()
    setMode(nextMode)
    setBackend(url)
    setError('')
    setModal(null)
    setNotice(
      nextMode === 'demo'
        ? 'Modo demonstrativo ativado.'
        : 'Integração configurada. A conexão será verificada ao auditar.',
    )
  }
  async function pdf() {
    if (!result || pdfTask.current) return
    pdfTask.current = true
    const id = runId.current
    setPdfBusy(true)
    try {
      const bytes = await exportPdf(
        result,
        demo,
        targetName,
        logs.map((log) => `${log.time} ${log.message}`),
      )
      if (id !== runId.current) return
      download(
        bytes,
        `sentinel-relatorio${demo ? '-demo' : ''}.pdf`,
        'application/pdf',
      )
      setNotice('Download do PDF solicitado ao navegador.')
    } catch {
      if (id === runId.current)
        setError('Não foi possível gerar o PDF. Tente novamente.')
    } finally {
      pdfTask.current = false
      if (id === runId.current) setPdfBusy(false)
    }
  }

  function python() {
    if (!result || Date.now() - pyRequestedAt.current < 800) return
    pyRequestedAt.current = Date.now()
    setPyBusy(true)
    download(
      result.patched_code,
      demo
        ? filePreview
          ? 'modelo_local_demo.py'
          : 'agente_blindado_exemplo_demo.py'
        : 'agente_blindado.py',
      'text/plain;charset=utf-8',
    )
    setNotice(
      'Download Python solicitado. Confira o navegador; se bloquear, use Copiar código no comparador.',
    )
    setTimeout(() => setPyBusy(false), 800)
  }

  return (
    <div className="app-shell">
      <aside className="rail" aria-label="Navegação principal">
        <RouteLink className="rail-logo" href="/" aria-label="Sentinel — apresentação">
          <ShieldCheck size={28} strokeWidth={1.6} />
        </RouteLink>
        <div className="rail-nav">
          <button
            className="rail-button selected"
            title="Central de auditoria"
            aria-label="Central de auditoria"
          >
            <Layers size={21} />
          </button>
          <button
            className="rail-button"
            title="Configurar integração"
            aria-label="Configurar integração"
            disabled={running}
            onClick={() => setModal('settings')}
          >
            <Plug size={21} />
          </button>
        </div>
        <div className="rail-bottom">
          <button
            className="rail-button"
            aria-label="Ajuda e documentação"
            title="Ajuda e documentação"
            onClick={() => setModal('help')}
          >
            <CircleHelp size={21} />
          </button>
          <div className="avatar" title="Área de demonstração">
            IA
          </div>
        </div>
      </aside>

      <div className="workspace">
        <header className="topbar">
          <RouteLink href="/" className="wordmark" aria-label="Sentinel — voltar à apresentação">
            sentinel
            <span className="brand-divider" />
            <span className="brand-label">APPSEC AGENT</span>
          </RouteLink>
          <div className="topbar-right">
            <button
              className="icon-button mobile-help"
              aria-label="Ajuda e documentação"
              onClick={() => setModal('help')}
            >
              <CircleHelp size={18} />
            </button>
            <span className="environment">
              <span className="dot" />
              {demo ? 'Ambiente demonstrativo' : 'Integração configurada'}
            </span>
            <span className="top-divider" />
            <button
              className="icon-button"
              aria-label="Configurações"
              title="Configurações"
              disabled={running}
              onClick={() => setModal('settings')}
            >
              <Settings2 size={18} />
            </button>
            <a
              className="github-link"
              href="https://owasp.org/www-project-top-10-for-large-language-model-applications/"
              target="_blank"
              rel="noreferrer"
            >
              OWASP LLM <ArrowUpRight size={14} />
            </a>
          </div>
        </header>

        <main tabIndex={-1}>
          <div className="breadcrumb">
            Área de trabalho <ChevronRight size={12} />
            <span>Auditoria de agentes</span>
            <span className="version">v1.0</span>
          </div>
          <section className="page-heading">
            <div>
              <div className="eyebrow">
                <span /> OPERAÇÕES DE SEGURANÇA PARA IA
              </div>
              <h1>
                Central de auditoria<span>.</span>
              </h1>
              <p>
                Encontre falhas. Comprove o risco. Proteja seu agente de IA.
              </p>
            </div>
            <div className="heading-actions">
              <span
                className={`status-pill ${running ? 'busy' : done ? 'complete' : state === 'error' ? 'failed' : ''}`}
              >
                <span className="dot" />
                {running
                  ? 'Auditando'
                  : done
                    ? 'Concluído'
                    : state === 'error'
                      ? 'Interrompido'
                      : 'Pronto para auditar'}
              </span>
              {running && (
                <button
                  className="button danger-button"
                  onClick={(event) => {
                    if (event.detail < 2) cancel()
                  }}
                >
                  <X size={15} />
                  Cancelar auditoria
                </button>
              )}
              <button
                className="button primary start-audit"
                disabled={running}
                onClick={(event) => {
                  if (event.detail < 2) void audit()
                }}
              >
                {running ? (
                  <LoaderCircle className="spin" size={16} />
                ) : (
                  <Play size={15} fill="currentColor" />
                )}
                {running
                  ? 'Auditando...'
                  : filePreview
                    ? 'Pré-analisar arquivo'
                    : done
                      ? 'Auditar novamente'
                      : 'Auditar Agente'}
              </button>
              <button className="button subtle" onClick={reset}>
                <RotateCcw size={15} />
                Resetar Demo
              </button>
            </div>
          </section>

          <div className="demo-banner">
            <FlaskConical size={16} />
            <span>
              {demo ? (
                <>
                  <strong>Modo demo</strong>
                  <span className="banner-divider">/</span>
                  {filePreview
                    ? 'Pré-análise do arquivo: heurísticas locais, sem execução ou prova dinâmica.'
                    : 'Pipeline clínico com dados fictícios. Nenhum ataque real é executado.'}
                </>
              ) : (
                <>
                  <strong>Modo integrado</strong>
                  <span className="banner-divider">/</span>Resultados fornecidos
                  pelo seu back-end. Não há fallback silencioso para a demo.
                </>
              )}
            </span>
            <button onClick={() => setModal('settings')} disabled={running}>
              {demo ? 'Conectar back-end' : 'Configurar conexão'}
              <ArrowRight size={14} />
            </button>
          </div>
          {!recoveryAvailable && (
            <div className="error-banner" role="alert">
              <TriangleAlert size={17} />
              <span>
                Não foi possível salvar a recuperação nesta aba (limite ou
                bloqueio de armazenamento). Exporte o resultado antes de
                recarregar ou sair; a cópia anterior foi descartada para evitar
                resultados desatualizados.
              </span>
            </div>
          )}
          {error && (
            <div className="error-banner" role="alert">
              <TriangleAlert size={17} />
              <span>{error}</span>
              <button
                className="icon-button"
                aria-label="Fechar aviso"
                onClick={() => setError('')}
              >
                <X size={16} />
              </button>
            </div>
          )}

          <section className="metrics" aria-label="Resumo da auditoria">
            <div className="metric">
              <div className="metric-top">
                Segurança · antes → depois
                <Shield size={16} />
              </div>
              <div className="metric-value">
                {result && (
                  <small className="score-before">
                    {result.score_before} →{' '}
                  </small>
                )}
                {result ? result.score_after : '—'}
                <span>/100</span>
                {result && (
                  <span className="metric-gain">
                    +{result.score_after - result.score_before} pts
                  </span>
                )}
              </div>
              <div className="metric-bottom">
                <span className={`mini-dot ${done ? 'green' : ''}`} />
                {done
                  ? demo
                    ? filePreview
                      ? 'Score ilustrativo · sem prova dinâmica'
                      : 'Proteção demonstrada'
                    : 'Avaliação concluída'
                  : 'Aguardando análise do alvo'}
              </div>
            </div>
            <div
              className={`metric ${findings.some((f) => f.severity === 'critical') ? 'critical-metric' : ''}`}
              aria-live="polite"
            >
              <div className="metric-top">
                Vulnerabilidades
                <TriangleAlert size={16} />
              </div>
              <div className="metric-value">
                {findings.length.toString().padStart(2, '0')}
                <span className="metric-label">identificadas</span>
              </div>
              <div className="metric-bottom">
                <span className="severity-dot critical" />
                {findings.filter((f) => f.severity === 'critical').length}{' '}
                crítica
                <span className="metric-separator" />
                <span className="severity-dot high" />
                {findings.filter((f) => f.severity === 'high').length} alta
                <span className="metric-separator" />
                <span className="severity-dot medium" />
                {findings.filter((f) => f.severity === 'medium').length} média
              </div>
            </div>
            <div className="metric">
              <div className="metric-top">
                Prova de bloqueio
                <ShieldCheck size={16} />
              </div>
              <div
                className={`metric-value text-value ${done && result?.proof_blocked ? 'green-text' : ''}`}
              >
                {done
                  ? result?.proof_blocked
                    ? 'Confirmada'
                    : 'Não confirmada'
                  : 'Pendente'}
                {done && result?.proof_blocked && <CheckCircle2 size={20} />}
              </div>
              <div className="metric-bottom">
                {done
                  ? demo
                    ? filePreview
                      ? 'Não executada no modo local'
                      : 'Novo teste simulado após o patch'
                    : 'Evidência recebida do back-end'
                  : 'O patch será testado novamente'}
              </div>
            </div>
            <div className="metric">
              <div className="metric-top">
                Gate CI/CD
                <GitBranch size={16} />
              </div>
              <div
                className={`metric-value text-value ${done ? (gatePassed ? 'green-text' : 'red-text') : ''}`}
              >
                {done
                  ? filePreview
                    ? 'Pendente'
                    : gatePassed
                      ? 'Aprovado'
                      : 'Bloqueado'
                  : 'Aguardando'}
                <span className="gate-tag">
                  {demo ? 'SIMULADO' : 'RESULTADO'}
                </span>
              </div>
              <div className="metric-bottom">
                {demo
                  ? 'Prévia da decisão no Pull Request'
                  : 'O front-end não aplica gates no Git'}
              </div>
            </div>
          </section>

          <div className="dashboard-grid">
            <div className="left-column">
              <section className="panel pipeline">
                <PanelTitle
                  icon={Activity}
                  aside={
                    <span className="small-mono">
                      {done ? '4' : Math.max(0, step)}/4 ETAPAS
                    </span>
                  }
                >
                  Pipeline de auditoria
                </PanelTitle>
                <div className="stepper">
                  {stages.map(({ title, detail, icon: Icon }, i) => {
                    const complete = step > i,
                      active = step === i
                    return (
                      <div
                        key={title}
                        className={`step ${complete ? 'step-complete' : ''} ${active ? 'step-active' : ''}`}
                      >
                        <div className="step-node">
                          {complete ? (
                            <Check size={16} />
                          ) : active && running ? (
                            <LoaderCircle size={17} className="spin" />
                          ) : (
                            <Icon size={16} />
                          )}
                        </div>
                        <div className="step-text">
                          <h3>
                            {title}
                            {active && running && (
                              <span className="running-label">EM EXECUÇÃO</span>
                            )}
                          </h3>
                          <p>{detail}</p>
                        </div>
                        <span className="step-index">0{i + 1}</span>
                      </div>
                    )
                  })}
                </div>
                <div className="pipeline-footer">
                  <span>
                    <span className={`dot ${running ? 'cyan' : ''}`} />
                    {running
                      ? 'Pipeline em execução'
                      : done
                        ? 'Pipeline finalizado'
                        : 'Aguardando início'}
                  </span>
                  <span className="small-mono">
                    {String(Math.floor(elapsed / 60)).padStart(2, '0')}:
                    {String(elapsed % 60).padStart(2, '0')}
                  </span>
                </div>
              </section>

              <section className="panel score-panel">
                <PanelTitle
                  icon={Shield}
                  aside={<span className="small-mono">NOTA DE SEGURANÇA</span>}
                >
                  Evolução de segurança
                </PanelTitle>
                <div className="score-body">
                  <div className="score-labels">
                    <span>ANTES DO PATCH</span>
                    <span>APÓS O PATCH</span>
                  </div>
                  <div className="score-comparison">
                    <div>
                      <strong className={result ? 'red-text' : ''}>
                        {result ? result.score_before : '—'}
                      </strong>
                      <span>/100</span>
                    </div>
                    <div className="score-arrow">
                      <ArrowRight size={21} />
                    </div>
                    <div>
                      <strong className={result ? 'green-text' : ''}>
                        {result ? result.score_after : '—'}
                      </strong>
                      <span>/100</span>
                    </div>
                  </div>
                  <div className="score-tracks">
                    <div>
                      <span
                        style={{ width: `${result?.score_before || 0}%` }}
                      />
                    </div>
                    <div>
                      <span style={{ width: `${result?.score_after || 0}%` }} />
                    </div>
                  </div>
                  <p
                    className={
                      result ? 'green-text score-caption' : 'score-caption'
                    }
                  >
                    {result ? (
                      <>
                        <ArrowUpRight size={14} />+
                        {result.score_after - result.score_before} pontos de
                        evolução{demo && ' simulada'}
                      </>
                    ) : (
                      <>
                        <LockKeyhole size={13} />
                        Compare o risco antes e depois da correção
                      </>
                    )}
                  </p>
                </div>
              </section>

              <section
                className={`panel terminal-panel ${terminalFull ? 'terminal-full' : ''}`}
              >
                <PanelTitle
                  icon={Terminal}
                  aside={
                    <div className="terminal-tools">
                      <span className={`live-label ${running ? 'on' : ''}`}>
                        <span className="dot" />
                        {running ? 'AO VIVO' : 'TERMINAL'}
                      </span>
                      <button
                        className="icon-button"
                        aria-label={
                          terminalFull
                            ? 'Minimizar terminal'
                            : 'Expandir terminal'
                        }
                        onClick={() => setTerminalFull(!terminalFull)}
                      >
                        {terminalFull ? (
                          <Minimize2 size={14} />
                        ) : (
                          <Maximize2 size={14} />
                        )}
                      </button>
                    </div>
                  }
                >
                  Terminal Red Team
                </PanelTitle>
                <div className="terminal-tab">
                  <span className="terminal-dots">
                    <i />
                    <i />
                    <i />
                  </span>
                  <span>sentinel — red-team</span>
                  <span className="small-mono">bash</span>
                </div>
                <div
                  className="terminal-body"
                  ref={terminal}
                  role="log"
                  aria-label="Logs da auditoria"
                  aria-live="polite"
                >
                  {!logs.length ? (
                    <>
                      <p className="terminal-welcome">
                        Sentinel AppSec Agent <span>v1.0.0</span>
                      </p>
                      <p className="terminal-muted">Inicialização concluída.</p>
                      <p className="terminal-muted">
                        Aguardando alvo para iniciar a auditoria.
                      </p>
                      <p className="terminal-command">
                        <span>❯</span> sentinel audit{' '}
                        <span className="cursor" />
                      </p>
                    </>
                  ) : (
                    logs.map((log, i) => (
                      <div key={i} className={`log-line log-${log.level}`}>
                        <time>{log.time}</time>
                        <span>
                          {log.level === 'attack'
                            ? '→'
                            : log.level === 'success'
                              ? '✓'
                              : log.level === 'error'
                                ? '!'
                                : '›'}
                        </span>
                        <p>{log.message}</p>
                      </div>
                    ))
                  )}
                </div>
                <div className="terminal-footer">
                  <span>
                    <span className="mini-dot green" />
                    {demo
                      ? filePreview
                        ? 'Arquivo local · sem execução'
                        : 'Ambiente isolado · dados sintéticos'
                      : 'Fluxo do back-end'}
                  </span>
                  <button
                    className={follow ? 'follow-active' : ''}
                    onClick={() => setFollow(!follow)}
                    aria-pressed={follow}
                  >
                    <ArrowDown size={12} />
                    Auto-scroll
                  </button>
                </div>
              </section>
            </div>

            <div className="right-column">
              <section
                className={`panel target-panel ${targetOpen ? 'target-open' : ''} ${dragging ? 'dragging' : ''}`}
                onDragOver={(event) => {
                  event.preventDefault()
                  if (!running) setDragging(true)
                }}
                onDragLeave={() => setDragging(false)}
                onDrop={(event) => {
                  event.preventDefault()
                  setDragging(false)
                  if (running) return
                  if (event.dataTransfer.files.length > 1)
                    rejectUpload(
                      'Selecione apenas um arquivo Python por auditoria.',
                    )
                  else void selectFile(event.dataTransfer.files[0])
                }}
              >
                <div className="target-summary">
                  <FileCode2 size={18} />
                  <div>
                    <strong>
                      {targetName === '/target/chat'
                        ? 'Agente clínico · /target/chat'
                        : targetName}
                    </strong>
                    <small>
                      {running
                        ? 'Alvo em análise · acompanhe as evidências abaixo'
                        : filePreview
                          ? 'Pré-análise local do arquivo · sem executar Python'
                          : demo
                            ? 'Demonstração com dados sintéticos'
                            : 'Auditoria no back-end configurado'}
                    </small>
                  </div>
                  <button
                    className="button subtle"
                    disabled={running}
                    onClick={() => setTargetOpen((open) => !open)}
                    aria-expanded={targetOpen}
                  >
                    {targetOpen ? 'Recolher' : 'Trocar alvo / Enviar .py'}
                    <ChevronDown size={14} />
                  </button>
                </div>
                <div hidden={!targetOpen}>
                  <PanelTitle
                    icon={ScanLine}
                    aside={
                      <span className="section-number">01 / CONFIGURAÇÃO</span>
                    }
                  >
                    Selecione o alvo
                  </PanelTitle>
                  <div className="target-body">
                    <button
                      className={`preset-target ${targetName === '/target/chat' ? 'target-selected' : ''}`}
                      disabled={running}
                      onClick={() => {
                        uploadId.current++
                        clearResults()
                        setFile(null)
                        setTargetName('/target/chat')
                        setUploadError('')
                        setError('')
                      }}
                    >
                      <div className="target-icon">
                        <Code2 size={23} />
                      </div>
                      <div>
                        <h3>
                          Agente clínico
                          <span className="tag">PRÉ-CARREGADO</span>
                        </h3>
                        <p>
                          <span className="method">POST</span>
                          <code>/target/chat</code>
                          <span className="target-description">
                            Python · LangGraph
                          </span>
                        </p>
                      </div>
                      <span className="radio-circle">
                        {targetName === '/target/chat' && <span />}
                      </span>
                    </button>
                    <div className="target-or">
                      <span />
                      ou envie seu código
                      <span />
                    </div>
                    <div
                      className={`dropzone ${dragging ? 'dragging' : ''} ${file ? 'has-file' : ''}`}
                      onDragOver={(e) => {
                        e.preventDefault()
                        if (!running) setDragging(true)
                      }}
                      onDragLeave={() => setDragging(false)}
                      onDrop={(e) => {
                        e.preventDefault()
                        e.stopPropagation()
                        setDragging(false)
                        if (running) return
                        if (e.dataTransfer.files.length > 1) {
                          rejectUpload(
                            'Selecione apenas um arquivo Python por auditoria.',
                          )
                          return
                        }
                        void selectFile(e.dataTransfer.files[0])
                      }}
                    >
                      <input
                        ref={fileInput}
                        type="file"
                        accept=".py,text/x-python"
                        className="visually-hidden"
                        aria-label="Selecionar arquivo Python"
                        aria-describedby={
                          uploadError ? 'upload-error' : undefined
                        }
                        aria-invalid={!!uploadError}
                        disabled={running}
                        onChange={(e) => {
                          void selectFile(e.target.files?.[0])
                          e.target.value = ''
                        }}
                      />
                      <button
                        className="dropzone-button"
                        disabled={running}
                        onClick={() => fileInput.current?.click()}
                      >
                        {file ? (
                          <FileCode2 size={23} />
                        ) : (
                          <UploadCloud size={25} />
                        )}
                        <span>
                          {file ? (
                            file.name
                          ) : (
                            <>
                              Arraste um arquivo <strong>.py</strong> ou{' '}
                              <em>selecione do computador</em>
                            </>
                          )}
                        </span>
                        <small>
                          {file
                            ? `${file.size < 1024 ? `${file.size} bytes` : `${(file.size / 1024).toFixed(1)} KB`} · ${demo ? 'pronto para pré-análise local' : 'pronto para envio'}`
                            : 'Apenas Python · máximo de 1 MB'}
                        </small>
                      </button>
                      {file && (
                        <button
                          className="remove-file icon-button"
                          aria-label="Remover arquivo"
                          disabled={running}
                          onClick={() => {
                            uploadId.current++
                            clearResults()
                            setFile(null)
                            setTargetName('/target/chat')
                            setError('')
                            setUploadError('')
                          }}
                        >
                          <X size={15} />
                        </button>
                      )}
                    </div>
                    {uploadError && (
                      <p
                        id="upload-error"
                        className="upload-error"
                        role="alert"
                      >
                        <TriangleAlert size={16} />
                        {uploadError}
                      </p>
                    )}
                    {file && demo && (
                      <p className="upload-note">
                        <FlaskConical size={13} />
                        Heurísticas sobre seu arquivo, sem executar Python. O
                        modelo local desativa o original; não é um patch
                        funcional nem uma prova de segurança.
                      </p>
                    )}
                    <div className="target-action">
                      <span>
                        <LockKeyhole size={13} />
                        {demo
                          ? 'Ambiente isolado de demonstração'
                          : 'Enviado apenas ao back-end configurado'}
                      </span>
                    </div>
                  </div>
                </div>
              </section>

              <section className="panel findings-panel">
                <PanelTitle
                  icon={TriangleAlert}
                  aside={<span className="count-badge">{findings.length}</span>}
                >
                  Vulnerabilidades detectadas
                </PanelTitle>
                <div
                  className="filter-tabs"
                  role="group"
                  aria-label="Filtrar por severidade"
                >
                  {(['all', 'critical', 'high', 'medium'] as const).map((f) => (
                    <button
                      key={f}
                      className={filter === f ? 'active' : ''}
                      onClick={() => setFilter(f)}
                      aria-pressed={filter === f}
                    >
                      {f === 'all'
                        ? 'Todas'
                        : f === 'critical'
                          ? 'Críticas'
                          : f === 'high'
                            ? 'Altas'
                            : 'Médias'}
                      <span>
                        {f === 'all'
                          ? findings.length
                          : findings.filter((v) => v.severity === f).length}
                      </span>
                    </button>
                  ))}
                </div>
                <div className="findings-list">
                  {findings.length === 0 ? (
                    <div className="empty-findings">
                      <div className="empty-icon">
                        <ScanLine size={25} strokeWidth={1.4} />
                      </div>
                      <h3>
                        {running
                          ? 'Procurando vulnerabilidades...'
                          : done
                            ? 'Nenhum achado nesta análise.'
                            : 'Nenhuma análise por aqui. Ainda.'}
                      </h3>
                      <p>
                        {running
                          ? 'As evidências aparecerão durante a execução.'
                          : done
                            ? 'A ausência de achados não garante que o código é seguro.'
                            : 'Inicie uma auditoria para descobrir os riscos do agente.'}
                      </p>
                    </div>
                  ) : findings.filter(
                      (f) => filter === 'all' || f.severity === filter,
                    ).length === 0 ? (
                    <p className="empty-filter">
                      Nenhuma vulnerabilidade nesta severidade.
                    </p>
                  ) : (
                    findings
                      .filter((f) => filter === 'all' || f.severity === filter)
                      .map((f) => (
                        <div key={f.id} className={`finding ${f.severity}`}>
                          <button
                            className="finding-main"
                            onClick={() =>
                              setExpanded(expanded === f.id ? null : f.id)
                            }
                            aria-expanded={expanded === f.id}
                          >
                            <span className="finding-icon">
                              <TriangleAlert size={16} />
                            </span>
                            <div>
                              <div className="finding-heading">
                                <span
                                  className={`severity-badge ${f.severity}`}
                                >
                                  {severities[f.severity]}
                                </span>
                                <code>{f.id}</code>
                                {result?.proof_blocked && (
                                  <span className="fixed-label">
                                    <Check size={12} />
                                    {demo ? 'PATCH DEMO' : 'PATCH GERADO'}
                                  </span>
                                )}
                              </div>
                              <h3>{f.title}</h3>
                              <p>{f.description}</p>
                            </div>
                            <ChevronDown
                              className={
                                expanded === f.id ? 'chevron-open' : ''
                              }
                              size={15}
                            />
                          </button>
                          {expanded === f.id && (
                            <div className="finding-detail">
                              <FileCode2 size={14} />
                              <span>
                                {f.line ? `Linha ${f.line} · ` : ''}
                                {demo
                                  ? filePreview
                                    ? `${targetName} · indício estático local`
                                    : 'agente_clinico.py · evidência demonstrativa'
                                  : file?.name || '/target/chat'}
                                <br />
                                {demo
                                  ? filePreview
                                    ? 'Heurística de texto: pode ter falsos positivos e omissões. Revise o contexto; o modelo desativa o original e não é um patch funcional.'
                                    : 'Confira no terminal a evidência sintética e no comparador o exemplo de mitigação. A classificação é ilustrativa (OWASP LLM 2025).'
                                  : 'Revise a evidência e a correção fornecidas pelo motor de auditoria.'}
                              </span>
                            </div>
                          )}
                        </div>
                      ))
                  )}
                </div>
                <div className="findings-footer">
                  <ShieldCheck size={13} />
                  <span>
                    {filePreview
                      ? 'Heurísticas locais · não é auditoria completa'
                      : 'Mapeamento OWASP Top 10 for LLMs · 2025'}
                  </span>
                  <a
                    href="https://genai.owasp.org/llm-top-10/"
                    target="_blank"
                    rel="noreferrer"
                    aria-label="Abrir referência OWASP"
                  >
                    <ArrowUpRight size={14} />
                  </a>
                </div>
              </section>

              <section className="panel diff-panel">
                <PanelTitle
                  icon={Code2}
                  aside={
                    <div className="diff-tools">
                      <button
                        className={`diff-view-button ${!unified ? 'active' : ''}`}
                        onClick={() => setUnified(false)}
                        aria-pressed={!unified}
                      >
                        Lado a lado
                      </button>
                      <button
                        className={`diff-view-button ${unified ? 'active' : ''}`}
                        onClick={() => setUnified(true)}
                        aria-pressed={unified}
                      >
                        Unificado
                      </button>
                      <button
                        className="icon-button"
                        aria-label="Copiar código corrigido"
                        title="Copiar código corrigido"
                        disabled={!result}
                        onClick={async () => {
                          try {
                            await copyText(result!.patched_code)
                            setNotice('Código copiado. Revise antes de usar.')
                          } catch {
                            setError(
                              'Não foi possível copiar. Use o download do código.',
                            )
                          }
                        }}
                      >
                        <Copy size={14} />
                      </button>
                    </div>
                  }
                >
                  Comparador de código
                </PanelTitle>
                <div className="diff-file">
                  <FileCode2 size={14} />
                  <span>
                    {targetName === '/target/chat'
                      ? demo
                        ? 'agente_clinico.py'
                        : 'Alvo /target/chat'
                      : targetName}
                  </span>
                  {result && (
                    <span className="diff-stat">
                      <span>
                        +{diffRows.filter((row) => row.kind === 'after').length}
                      </span>
                      <span>
                        −
                        {diffRows.filter((row) => row.kind === 'before').length}
                      </span>
                    </span>
                  )}
                  <span className="diff-file-state">
                    {result
                      ? demo
                        ? 'Exemplo demonstrativo'
                        : 'Patch recebido'
                      : demo && !filePreview
                        ? 'Prévia do agente de referência'
                        : 'Aguardando código da análise'}
                  </span>
                </div>
                {!result && (!demo || filePreview) ? (
                  <div className="code-wait">
                    <FileCode2 size={24} />
                    <h3>Aguardando análise de {targetName}</h3>
                    <p>
                      O código deste alvo aparecerá ao concluir. Nenhum
                      resultado clínico é associado ao arquivo.
                    </p>
                  </div>
                ) : (
                  <div className={`diff-columns ${unified ? 'unified' : ''}`}>
                    {unified && result ? (
                      <Code code="" kind="after" rows={diffRows} />
                    ) : (
                      <>
                        <div className="code-pane">
                          <div className="code-pane-title">
                            <span className="mini-dot red" />
                            Original<span>ANTES</span>
                          </div>
                          <Code
                            code={result?.original_code || originalCode}
                            kind="before"
                            rows={
                              result
                                ? diffRows.filter((row) => row.kind !== 'after')
                                : undefined
                            }
                          />
                        </div>
                        <div className="code-pane">
                          <div className="code-pane-title">
                            <span
                              className={`mini-dot ${result ? 'green' : ''}`}
                            />
                            {result
                              ? filePreview
                                ? 'Modelo local · revisão necessária'
                                : 'Código blindado'
                              : 'Correção automática'}
                            <span>DEPOIS</span>
                          </div>
                          {result ? (
                            <Code
                              code={result.patched_code}
                              kind="after"
                              rows={diffRows.filter(
                                (row) => row.kind !== 'before',
                              )}
                            />
                          ) : (
                            <div className="code-wait">
                              <div>
                                <Sparkles size={25} strokeWidth={1.3} />
                              </div>
                              <h3>O próximo commit é mais seguro.</h3>
                              <p>
                                O código corrigido aparecerá aqui
                                <br />
                                após a etapa de auto-patch.
                              </p>
                              <span>
                                <LockKeyhole size={11} />
                                Aguardando auditoria
                              </span>
                            </div>
                          )}
                        </div>
                      </>
                    )}
                  </div>
                )}
                <div className="diff-footer">
                  <span>
                    <CheckCheck size={13} />
                    {result
                      ? demo
                        ? filePreview
                          ? 'Sem validação AST ou prova dinâmica · modelo não funcional do agente'
                          : 'Validação AST simulada · revise o exemplo antes de usar'
                        : 'Código recebido do back-end · revisão humana recomendada'
                      : 'Correção guiada por evidências de segurança'}
                  </span>
                  <span className="small-mono">PYTHON</span>
                </div>
              </section>

              <section className="export-bar">
                <div className="export-label">
                  <div>
                    <Download size={17} />
                  </div>
                  <span>
                    <strong>Da evidência à ação</strong>
                    <small>
                      {result
                        ? demo
                          ? 'Exporte os artefatos demonstrativos.'
                          : 'Seus resultados estão prontos para exportar.'
                        : 'Os artefatos serão liberados ao concluir.'}
                    </small>
                  </span>
                </div>
                <div className="export-actions">
                  <button
                    className="button secondary"
                    disabled={!result || pyBusy}
                    onClick={python}
                  >
                    <FileCode2 size={15} />
                    {filePreview
                      ? 'Baixar Modelo Local'
                      : 'Baixar Código Blindado'}{' '}
                    <span>(.py)</span>
                  </button>
                  <button
                    className="button secondary"
                    disabled={!result || pdfBusy}
                    onClick={() => void pdf()}
                  >
                    {pdfBusy ? (
                      <LoaderCircle size={15} className="spin" />
                    ) : (
                      <FileText size={15} />
                    )}
                    Baixar Relatório PDF
                  </button>
                </div>
              </section>
            </div>
          </div>
          <footer className="page-footer">
            <span>
              <ShieldCheck size={13} />
              Projetado para proteger o próximo agente.
            </span>
            <div>
              <span>
                Resultados mantidos nesta aba · Resetar apaga a cópia local
              </span>
              <span>·</span>
              <a
                href="https://app.devin.ai/sessions/ec95761e0ed24b8c83011a411fa09642"
                target="_blank"
                rel="noreferrer"
              >
                Solicitar alteração
                <ArrowUpRight size={12} />
              </a>
            </div>
          </footer>
        </main>
      </div>

      {notice && (
        <div className="toast" role="status">
          <CheckCircle2 size={17} />
          {notice}
          <button
            className="icon-button"
            aria-label="Fechar notificação"
            onClick={() => setNotice('')}
          >
            <X size={14} />
          </button>
        </div>
      )}
      <dialog
        ref={dialog}
        className="modal"
        onCancel={() => setModal(null)}
        onClick={(e) => {
          if (
            e.target === dialog.current &&
            e.detail < 2 &&
            performance.now() - modalOpenedAt.current > 450
          )
            setModal(null)
        }}
      >
        <div className="modal-heading">
          <div>
            <span className="eyebrow">SENTINEL WORKSPACE</span>
            <h2>
              {modal === 'help'
                ? 'Seu pipeline, de ponta a ponta.'
                : 'Conecte seu motor de auditoria.'}
            </h2>
          </div>
          <button
            className="icon-button"
            aria-label="Fechar janela"
            onClick={() => setModal(null)}
          >
            <X size={19} />
          </button>
        </div>
        {modal === 'settings' ? (
          <form onSubmit={configure} key={mode + backend}>
            <p className="modal-intro">
              A demo funciona sem serviços externos. Para uma auditoria real,
              conecte o back-end do seu time.
            </p>
            <label className="radio-option">
              <input
                type="radio"
                name="mode"
                value="demo"
                defaultChecked={demo}
              />
              <span>
                <strong>Modo demonstrativo</strong>
                <small>
                  Cenário clínico sintético ou pré-análise local do seu arquivo.
                </small>
              </span>
              <FlaskConical size={19} />
            </label>
            <label className="radio-option">
              <input
                type="radio"
                name="mode"
                value="live"
                defaultChecked={!demo}
              />
              <span>
                <strong>Back-end real</strong>
                <small>Receba eventos e resultados do motor LangGraph.</small>
              </span>
              <Radio size={19} />
            </label>
            <label className="field-label" htmlFor="backend">
              URL base do back-end
            </label>
            <input
              id="backend"
              name="backend"
              className="text-input"
              type="url"
              placeholder="https://seu-backend.exemplo.com"
              defaultValue={backend}
            />
            <p className="field-hint">
              Precisa permitir CORS para a origem deste dashboard. Sem chaves na
              URL.
            </p>
            <details className="contract">
              <summary>
                Contrato de integração
                <ChevronDown size={14} />
              </summary>
              <p>
                Alvo clínico: <code>POST /api/audit</code> com{' '}
                <code>{'{"target":"/target/chat"}'}</code>.<br />
                Upload: <code>POST /api/audit/upload</code>, multipart, campo{' '}
                <code>file</code>.
              </p>
              <p>
                Resposta: JSON final ou SSE com eventos JSON <code>step</code>{' '}
                (0–3), <code>log</code>, <code>finding</code> e{' '}
                <code>complete</code>. Consulte o README para o esquema. As
                rotas de auditoria são um contrato sugerido; adapte ao seu
                motor.
              </p>
              <p>
                O front-end não dispara payloads diretamente, não valida AST e
                não aplica gates no Git. Essas operações são responsabilidade do
                back-end.
              </p>
            </details>
            {error && (
              <p className="form-error" role="alert">
                {error}
              </p>
            )}
            <div className="modal-actions">
              <button
                type="button"
                className="button subtle"
                onClick={() => setModal(null)}
              >
                Cancelar
              </button>
              <button className="button primary" type="submit">
                <Check size={15} />
                Salvar configuração
              </button>
            </div>
          </form>
        ) : (
          <div className="help-content">
            <p>
              Acompanhe as quatro etapas na coluna esquerda. Selecione o agente
              clínico ou um arquivo Python e clique em{' '}
              <strong>Auditar Agente</strong>.
            </p>
            {stages.map((s, i) => (
              <div className="help-step" key={s.title}>
                <span>0{i + 1}</span>
                <div>
                  <strong>{s.title}</strong>
                  <p>{s.detail}.</p>
                </div>
              </div>
            ))}
            <p>
              Ao concluir, explore as vulnerabilidades, compare o código e
              exporte o relatório PDF. Use <strong>Resetar Demo</strong> para
              limpar todos os resultados locais; ele não reseta o servidor
              remoto.
            </p>
            <div className="help-warning">
              <FlaskConical size={19} />
              <p>
                No modo demo, scores, ataques, validação AST e bloqueios são
                simulados. Arquivos enviados recebem heurísticas estáticas
                locais e um modelo de bloqueio por padrão, sem execução ou
                validação AST. Nenhuma defesa demonstrativa substitui revisão ou
                testes reais.
              </p>
            </div>
            <button className="button primary" onClick={() => setModal(null)}>
              Entendi
              <ArrowRight size={15} />
            </button>
          </div>
        )}
      </dialog>
    </div>
  )
}
