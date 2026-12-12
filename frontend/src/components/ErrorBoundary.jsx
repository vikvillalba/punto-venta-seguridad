import { Component } from 'react'

// CORRECCION DATA-04 (ADR-0014): antes mostraba la respuesta cruda del backend (con el
// stack trace del servidor) y el stack de JavaScript, y escribia el error en la consola.
// Ahora solo muestra un mensaje generico; el detalle real queda en el log del servidor.
export default class ErrorBoundary extends Component {
  constructor(props) {
    super(props)
    this.state = { error: null }
  }

  static getDerivedStateFromError(error) {
    return { error }
  }

  render() {
    const { error } = this.state
    if (!error) return this.props.children

    return (
      <div style={{ padding: '2rem', fontFamily: 'system-ui, sans-serif' }}>
        <h1>Ocurrio un error</h1>
        <p>Algo salio mal al mostrar esta pantalla. Recarga la pagina o vuelve a intentarlo mas tarde.</p>
        <button onClick={() => window.location.reload()}>Recargar</button>
      </div>
    )
  }
}