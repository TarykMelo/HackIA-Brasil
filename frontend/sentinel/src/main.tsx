import React from 'react'
import ReactDOM from 'react-dom/client'

const container = document.getElementById('root')!
const isDashboard = /^\/auditoria\/?$/.test(window.location.pathname)
const page = isDashboard ? import('./App') : import('./landing/Landing')

if (isDashboard) document.title = 'Sentinel | Central de auditoria'

page
  .then(({ default: Page }) => {
    ReactDOM.createRoot(container).render(
      <React.StrictMode>
        <Page />
      </React.StrictMode>,
    )
  })
  .catch(() => {
    const message = document.createElement('p')
    message.setAttribute('role', 'alert')
    message.textContent =
      'Não foi possível carregar o Sentinel. Recarregue a página para tentar novamente.'
    container.replaceChildren(message)
  })
