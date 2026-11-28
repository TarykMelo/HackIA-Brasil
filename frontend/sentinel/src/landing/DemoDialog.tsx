import { useEffect, useRef, useState } from 'react'
import { ArrowRight, X } from 'lucide-react'
import { RouteLink } from '../RouteLink'

const stages = [
  { title: 'Ataque controlado', message: 'Lendo um cenário fictício.' },
  { title: 'Análise de achados', message: 'Revisando os achados de exemplo.' },
  { title: 'Cálculo do score', message: 'Apresentando a pontuação.' },
]

export function DemoDialog({
  score,
  findingCount,
}: {
  score: number
  findingCount: number
}) {
  const [open, setOpen] = useState(false)
  const [step, setStep] = useState(-1)
  const dialog = useRef<HTMLDialogElement>(null)
  const execute = useRef<HTMLButtonElement>(null)
  const results = useRef<HTMLAnchorElement>(null)
  const focusResults = useRef(false)
  const done = step === stages.length
  const running = step >= 0 && !done

  useEffect(() => {
    if (open && done && focusResults.current) results.current?.focus()
  }, [done, open])

  useEffect(() => {
    if (!open || !running) return
    const timer = window.setTimeout(() => {
      if (step + 1 === stages.length)
        focusResults.current = document.activeElement === execute.current
      setStep(step + 1)
    }, 700)
    return () => window.clearTimeout(timer)
  }, [open, running, step])

  function openDemo() {
    if (!dialog.current || dialog.current.open) return
    focusResults.current = false
    setStep(-1)
    setOpen(true)
    dialog.current.showModal()
  }

  return (
    <>
      <div className="final-cta__actions">
        <button
          type="button"
          className="btn btn--primary btn--large"
          onClick={openDemo}
        >
          Iniciar demonstração
          <ArrowRight className="icon" aria-hidden="true" />
        </button>
        <RouteLink className="btn btn--outline btn--large" href="/auditoria">
          Abrir dashboard
          <ArrowRight className="icon" aria-hidden="true" />
        </RouteLink>
      </div>
      <dialog
        className="demo"
        ref={dialog}
        aria-labelledby="demo-title"
        onClose={() => setOpen(false)}
      >
        <div className="demo__head">
          <div>
            <p className="eyebrow">Cenário fictício</p>
            <h2 id="demo-title">Execução de exemplo</h2>
          </div>
          <form method="dialog">
            <button
              type="submit"
              className="demo__close"
              aria-label="Fechar demonstração"
            >
              <X className="icon" aria-hidden="true" />
            </button>
          </form>
        </div>
        <p className="demo__description">
          Acompanhe as etapas com dados já preparados. Nenhuma aplicação será
          acessada.
        </p>
        <ol className="demo__steps">
          {stages.map(({ title }, index) => (
            <li
              key={title}
              aria-current={step === index ? 'step' : undefined}
              data-state={index < step ? 'done' : undefined}
            >
              <span>0{index + 1}</span>
              {title}
            </li>
          ))}
        </ol>
        <p className="demo__status" role="status">
          {done
            ? `Concluída: ${score}/100, ${findingCount} achados e ${findingCount} correções sugeridas.`
            : running
              ? `Etapa ${step + 1} de ${stages.length}: ${stages[step].message}`
              : 'Aguardando início.'}
        </p>
        {done ? (
          <a
            className="btn btn--outline"
            href="#vulnerabilidades"
            ref={results}
            onClick={() => dialog.current?.close()}
          >
            Ver os achados de exemplo
            <ArrowRight className="icon" aria-hidden="true" />
          </a>
        ) : (
          <button
            type="button"
            className="btn btn--primary"
            ref={execute}
            aria-disabled={running}
            onClick={() => {
              if (!running) setStep(0)
            }}
          >
            Simular execução
            <ArrowRight className="icon" aria-hidden="true" />
          </button>
        )}
      </dialog>
    </>
  )
}
