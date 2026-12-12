// Pruebas de exposicion de datos sensibles en el frontend (ADR-0014: DATA-01, 4.5, 4.7).
// Usan el runner que trae Node (node:test): no requieren dependencias.
// Ejecutar desde frontend/:  npm test
//
// ROJO sin la correccion:
//   - Diagnostico.jsx guardaba jwt.secret en localStorage (pv_cfg) y pasarela.secret
//     en IndexedDB (pv_cache)                                  -> fallan las de almacenamiento
//   - Pagos.jsx hacia console.log del formulario con la tarjeta -> falla "consola"
//   - Pagos.jsx y FacturaDetalle.jsx pintaban p.numeroTarjeta y p.cvv -> falla "PAN y CVV"
//   - Diagnostico.jsx enlazaba /actuator/env y /actuator/heapdump    -> falla "actuator"
import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const RAIZ = path.join(path.dirname(fileURLToPath(import.meta.url)), '..')
const leer = (ruta) => fs.readFileSync(path.join(RAIZ, ruta), 'utf8')

function archivosDe(carpeta) {
  return fs.readdirSync(path.join(RAIZ, carpeta), { withFileTypes: true }).flatMap((e) => {
    const ruta = path.join(carpeta, e.name)
    if (e.isDirectory()) return archivosDe(ruta)
    return /\.(jsx?|tsx?)$/.test(e.name) ? [ruta] : []
  })
}

// Lineas de codigo (sin comentarios de una linea) que cumplen la expresion
function buscar(expresion) {
  return archivosDe('src').flatMap((ruta) =>
    leer(ruta)
      .split('\n')
      .map((linea, i) => ({ ruta, n: i + 1, linea: linea.replace(/\/\/.*$/, '').trim() }))
      .filter(({ linea }) => !linea.startsWith('*') && !linea.startsWith('{/*') && expresion.test(linea))
      .map(({ ruta, n, linea }) => `${ruta}:${n}  ${linea}`),
  )
}

test('almacenamiento: localStorage solo guarda pv_usuario (nombre y roles para el menu)', () => {
  const escrituras = buscar(/localStorage\.setItem\(/).filter((l) => !/setItem\(CLAVE_USUARIO/.test(l))
  assert.deepEqual(escrituras, [], `localStorage con otros datos:\n${escrituras.join('\n')}`)
  assert.equal(buscar(/sessionStorage\.setItem\(/).length, 0)
})

test('almacenamiento: nada se guarda en IndexedDB ni en cookies legibles por JS', () => {
  assert.deepEqual(buscar(/indexedDB\.open\(/), [])
  assert.deepEqual(buscar(/document\.cookie\s*=/), [])
})

test('almacenamiento: Diagnostico borra lo que dejaron versiones anteriores', () => {
  const diagnostico = leer('src/pages/Diagnostico.jsx')
  assert.match(diagnostico, /localStorage\.removeItem\('pv_cfg'\)/)
  assert.match(diagnostico, /indexedDB\.deleteDatabase\('pv_cache'\)/)
  assert.doesNotMatch(diagnostico, /\.get\('\/configuracion'\)/, 'Diagnostico ya no descarga la tabla configuracion')
})

test('consola: no se imprimen datos del formulario de pago', () => {
  assert.deepEqual(buscar(/console\.(log|info|debug|warn)\([^)]*(form|tarjeta|cvv)/i), [])
})

test('PAN y CVV: ninguna pantalla pinta numeroTarjeta ni cvv de la API', () => {
  assert.deepEqual(buscar(/\b(p|pago|respuesta|data)\.(numeroTarjeta|cvv|apiKeyUtilizada)\b/), [])
})

test('actuator: no se enlazan endpoints que ya no existen (env, heapdump, configprops)', () => {
  assert.deepEqual(buscar(/\/actuator\/(env|heapdump|configprops|beans|mappings)/), [])
})

test('layout: ya no hay boton "Diagnostico del sistema" en el pie de pagina', () => {
  assert.doesNotMatch(leer('src/layout/Layout.jsx'), /Diagnostico del sistema/)
})

test('consola: el cliente HTTP no escribe peticiones ni respuestas (contrasenas, tarjetas)', () => {
  const cliente = leer('src/api/client.js').split('\n').filter((l) => !l.trim().startsWith('//')).join('\n')
  assert.doesNotMatch(cliente, /console\.(log|info|debug|warn|error)\(/)
})

test('errores: la pantalla de error no muestra la respuesta del backend ni el stack', () => {
  const boundary = leer('src/components/ErrorBoundary.jsx').split('\n').filter((l) => !l.trim().startsWith('//')).join('\n')
  assert.doesNotMatch(boundary, /error\.response|error\.stack|console\.(log|error)\(/)
})
