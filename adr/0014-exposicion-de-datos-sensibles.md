# ADR-0014 · Exposición de datos sensibles: DTO enmascarados, diagnóstico mínimo, errores genéricos y nada secreto en el navegador

## Contexto

ADR-0004 sacó las contraseñas de las respuestas y ADR-0010 dejó configuración, diagnóstico y búsqueda por tarjeta solo para ADMIN. Pero lo que esas rutas devolvían seguía siendo peligroso, incluso para el ADMIN (o para quien le robe la sesión, o un XSS en su navegador):

| Hallazgo | Qué pasaba | Dónde |
|---|---|---|
| DATA-01 · PAN y CVV en las respuestas | `GET /api/pagos`, `/pagos/venta/{id}` y `/pagos/tarjeta` devolvían la entidad `Pago` con PAN, CVV y vencimiento; `POST /pagos/procesar` respondía con `numeroTarjeta`, `cvv` y `apiKeyUtilizada`; la pantalla de pagos los mostraba en la tabla e imprimía el formulario en la consola | `pago/PagoControlador.java`, `pago/PagoServicio.java`, `frontend/src/pages/Pagos.jsx`, `FacturaDetalle.jsx` |
| DATA-02 · Secretos en configuración y diagnóstico | `/api/configuracion` devolvía la API key y el secreto de la pasarela, el secreto JWT y la contraseña del correo en claro. `/api/diagnostico` devolvía **todas las variables de entorno** (con `DB_APP_PASSWORD`, `JWT_SECRET`, `PAGADORA_SECRET`...), usuario y contraseña de la BD, rutas y usuario del sistema. `/api/configuracion/variables` devolvía el entorno filtrable. `/api/pagos/configuracion` dejaba la API key en la cookie `pv_gw` | `config/ConfiguracionControlador.java`, `pago/PagoControlador.java` |
| DATA-04 · Stack traces al cliente | El manejador genérico respondía **200** con la clase de la excepción, el mensaje (con SQL) y el stack trace completo; la página `/error` de Spring tenía `include-stacktrace: always` | `common/ManejadorGlobalDeErrores.java`, `application.yml` |
| CRY-02 · Datos de tarjeta en logs y auditoría | El log tenía `apiKey`, `apiSecret`, `tarjeta` y `cvv` de cada cobro; la tabla `auditoria` guardaba el `PagoRequest` completo; `ServicioAuditoria` repetía en el log cada payload (datos de clientes); Hibernate en DEBUG escribía las consultas nativas con los valores concatenados (el número de tarjeta de la búsqueda) | `PagoServicio`, `log/ServicioAuditoria.java`, `application.yml` |
| 4.7 · Secretos en el navegador | `Diagnostico.jsx` descargaba la configuración y guardaba `jwt.secret` y `correo.admin` en `localStorage` (`pv_cfg`) y `pasarela.secret` en IndexedDB (`pv_cache`) | `frontend/src/pages/Diagnostico.jsx` |

## Decisión

Regla general: **lo que el cliente no necesita, no se le manda**. Las rutas son relativas a `backend/src/main/java/com/curso/pv/`, salvo las que empiezan con `frontend/`.

### 1. Un solo lugar para enmascarar: `common/Enmascarar.java` (nuevo)

- `tarjeta("4111111111111111")` → `**** 1111`.
- `secreto(...)` → `****` + últimos 4 si el valor es largo (para saber *cuál* credencial está configurada, como hacen las pasarelas), o `****` si es corto.

### 2. Pagos (DATA-01)

- **`pago/PagoDTO.java` (nuevo):** id, venta, método, titular, `tarjeta` enmascarada, monto, estado, referencia y fecha. **No tiene campos** para el PAN completo, el CVV ni el vencimiento, así que no hay forma de que se cuelen (mismo principio que `UsuarioDTO`, ADR-0004).
- `PagoControlador.java:35, 40, 47`: listar, por venta y por tarjeta devuelven `PagoDTO`.
- `PagoServicio.procesar` (líneas 105-122): la respuesta solo trae `estado`, `referencia`, `monto` y `tarjeta`. El log y la auditoría guardan `ventaId`, método, tarjeta enmascarada, monto y referencia.
- Frontend: `Pagos.jsx` ya no tiene columna CVV, muestra `p.tarjeta` y no hace `console.log` del formulario; `FacturaDetalle.jsx:88` igual.

### 3. Configuración y diagnóstico (DATA-02)

- **`config/ConfiguracionDTO.java` (nuevo):** si la clave parece una credencial (`key`, `secret`, `password`, `pwd`, `token`, `credencial`, `contrasena`), el valor sale enmascarado y `sensible: true`. Se decide por el **nombre** para que una credencial nueva (`facturacion.api.token`) quede oculta sin acordarse de agregarla a una lista. Lo usan `GET /api/configuracion` y `/configuracion/categoria/{c}` (`ConfiguracionControlador.java:30, 40`).
- `GET /api/diagnostico` (línea 49) solo responde `estado`, `horaServidor` y cuántos parámetros hay. Para depurar están los logs del servidor.
- **`GET /api/configuracion/variables` se eliminó** (línea 57): no hay uso legítimo para mandar el entorno del contenedor a un navegador.
- `PagoServicio.configuracionPasarela` (líneas 155-156): `apiKey` enmascarada y `secretoConfigurado: true/false`. `PagoControlador.java:61` ya no pone la API key en `pv_gw`; manda la cookie **expirada** para que los navegadores que la tenían la borren.

### 4. Errores genéricos (DATA-04)

`common/ManejadorGlobalDeErrores.java`:

| Caso | Antes | Ahora |
|---|---|---|
| Error no controlado | 200 con `error` (clase), `mensaje`, `stackTrace`, `causa` | **500** `{"error": "Error interno", "id": "a1b2c3d4"}`; el stack trace va al log con el mismo `id` (línea 74) |
| Ruta inexistente, método no permitido, parámetro faltante (errores de Spring MVC) | 200 con el stack trace | Su código (404, 405, 400) con `No encontrado` / `Peticion invalida` (línea 66) |
| JSON mal formado o id que no es número (`/api/pagos/venta/abc`) | 200 con `NumberFormatException` | 400 `Datos invalidos` (línea 52) |
| `AccessDeniedException` dentro de un controlador | 200 | 403 `Acceso denegado` |

`application.yml:6-8`: `include-stacktrace: never`, `include-message: never`, `include-exception: false`, para la página `/error` de Spring (errores que no pasan por el manejador).

### 5. Logs y auditoría (CRY-02)

- `log/ServicioAuditoria.java:38`: el log ya no repite el payload; queda solo en la tabla `auditoria`, que lee el ADMIN.
- `application.yml:119-120`: `com.curso.pv: INFO` y `org.hibernate.SQL: WARN`. En DEBUG, las consultas nativas inseguras (con valores concatenados) terminaban en el log.

### 6. Navegador (4.7) y actuator (4.5)

- `Diagnostico.jsx` ya no descarga `/configuracion` ni guarda nada en `localStorage`/IndexedDB. Al abrirse, `borrarCacheAntigua()` (línea 23) borra `pv_cfg` y la base `pv_cache` que dejaron versiones anteriores. Muestra el diagnóstico mínimo y la configuración enmascarada de la pasarela.
- `localStorage` solo conserva `pv_usuario` (nombre y roles para pintar el menú; el backend decide los permisos, ADR-0010).
- Actuator ya estaba limitado a `health` sin detalles por HARD-02 (`application.yml:103`); se quitaron de `Diagnostico.jsx` los enlaces a actuator: `env`, `configprops` y `heapdump` ya no existen, y `health` tampoco servía desde el navegador porque nginx solo reenvía `/api/` al backend (abría la propia app). El estado del backend ya se muestra con `/api/salud`.
- Se quitó del pie de página (`frontend/src/layout/Layout.jsx`) el botón "Diagnostico del sistema".

### 7. Regresión corregida de paso: CSP en nginx (ADR-0011)

El merge de cifrado en reposo pasó `frontend/nginx.conf` a HTTPS y en el camino **se perdieron la CSP y las cabeceras de seguridad** de ADR-0011 (volvió el comentario "sin cabeceras de seguridad"). Las pruebas `frontend/tests/xss.test.js` lo detectaron. Se restauraron dentro del `server` del 443 (`nginx.conf:25-28`), sin tocar el resto de la configuración TLS.

### 8. Correcciones agregadas en la revisión del 2026-12-11

| Problema | Corrección | Prueba |
|---|---|---|
| `frontend/src/api/client.js` escribía **cada petición y respuesta** en la consola del navegador: la contraseña del login, el número de tarjeta y el CVV del cobro, y todo lo que devolvía la API | Se quitaron los interceptores que registraban | `datos-sensibles.test.js` › consola del cliente HTTP |
| `frontend/src/components/ErrorBoundary.jsx` mostraba la respuesta cruda del backend y el stack de JavaScript | Muestra un mensaje genérico | `datos-sensibles.test.js` › pantalla de error |
| `reporte/ReporteServicio.ventasPorPeriodo` respondía 200 con el mensaje de MySQL **y la consulta SQL completa** cuando fallaba | 500 `No se pudo generar el reporte`; el detalle va al log | `reporte/ReporteErroresTest` |
| `POST /api/usuarios/{id}/password` recibía la contraseña en la URL (queda en el historial y en los logs de nginx) | Cuerpo JSON validado (`usuario/CambioPasswordRequest.java`) | `config/CambioPasswordTest` |
| `PagoDTO` enmascaraba `numero_tarjeta`, que desde ADR-0016 guarda el PAN **cifrado**: mostraba 4 dígitos sin sentido | Usa `pan_ultimos4` | `PagoDatosSensiblesTest.pagoDtoSinCampos` (ahora con un cifrado de ejemplo) |

## Alternativas consideradas

- **`@JsonIgnore` en `Pago.cvv` y `Pago.numeroTarjeta`:** más corto, pero el PAN completo se necesitaría en otros lados y un campo nuevo de la entidad saldría por defecto. El DTO hace explícito lo que se expone.
- **Lista fija de claves sensibles de configuración:** frágil: cada credencial nueva habría que agregarla. Se enmascara por patrón en el nombre; el costo es que una clave inocente con "key" en el nombre también se oculta, lo cual es un error seguro.
- **Borrar `/api/diagnostico`:** la pantalla de diagnóstico lo usa; con la respuesta mínima ya no expone nada.
- **Enmascarar en el frontend:** no sirve: el dato completo ya viajó y se ve en DevTools o en un proxy.

## Consecuencias

- La pantalla de pagos ya no permite ver el número completo ni el CVV de ningún pago (tampoco al ADMIN). Si algún proceso legítimo necesitara el PAN, debe ir por la pasarela/tokenización, no por esta API.
- El ADMIN ve que una credencial existe y sus últimos 4, pero no puede copiarla desde la API: para cambiarla, en `.env`.
- Los errores no controlados ahora responden 500 en lugar de 200. Cualquier cliente que asumiera "200 = éxito" ahora ve el error real.
- Los registros viejos de `backend/logs/punto-venta.log` y de la tabla `auditoria` **siguen** teniendo los datos de tarjeta escritos antes de este cambio. Hay que borrarlos o rotarlos; el código ya no escribe nuevos.

### Lo que queda pendiente (otras familias)

- **Cifrado en reposo (familia 5):** el PAN y el CVV **todavía se guardan en claro** en la tabla `pagos` (`PagoServicio.procesar` sigue haciendo `setNumeroTarjeta` y `setCvv`). El CHECKLIST marcaba 5.2 y 5.3 como corregidos con `CifradorTarjeta`, pero ese código no está en ninguna rama del repositorio. Este ADR solo evita que esos datos **salgan**; no cambia cómo se guardan.
- **Sesiones (familia 6):** `sessionId` en la respuesta del login y de `/api/auth/sesion` (6.7).
- **SQLi:** `/pagos/tarjeta` y `/configuracion/categoria/{c}` siguen concatenando; ahora al menos lo que devuelven pasa por los DTO.
- **Seed (5.4):** `database/seed.sql` sigue teniendo los secretos de ejemplo en la tabla `configuracion`.

## Pruebas

| Prueba | Qué demuestra |
|---|---|
| `common/EnmascararTest.java` | Enmascarado de tarjeta y secretos; qué claves de configuración se consideran sensibles (las 4 del seed y otras) y cuáles no; `ConfiguracionDTO` no deja salir el `jwt.secret` del seed |
| `pago/PagoDatosSensiblesTest.java` | Con el `PagoServicio` y el `ServicioAuditoria` reales: la respuesta del cobro solo trae `estado`, `referencia`, `monto` y `tarjeta`; la fila de auditoría y **todo el log** (capturado con un `ListAppender` de Logback, en nivel DEBUG) no contienen PAN, CVV, vencimiento ni credenciales; `PagoDTO` no tiene esos campos; `configuracionPasarela` no devuelve el secreto |
| `config/DatosSensiblesWebTest.java` | Por HTTP como ADMIN: `/api/pagos` y `/pagos/venta/{id}` sin PAN ni CVV; `pv_gw` expirada; `/api/configuracion` y `/categoria/{c}` enmascaradas; `/api/diagnostico` sin entorno ni credenciales; `/configuracion/variables` da 404; un error interno da 500 sin stack trace, clase ni SQL; `/pagos/venta/abc` da 400 |
| `config/PropiedadesSinFugasTest.java` | `application.yml`: `/error` sin stack trace/mensaje/excepción, actuator solo `health`, Hibernate sin SQL en DEBUG |
| `pago/PagoServicioSecretosTest.java` (ADR-0009, adaptada) | Sigue comprobando que la API key es la inyectada y no un literal, pero ahora sobre el valor enmascarado; además, que no se devuelve `apiSecret` |
| `frontend/tests/datos-sensibles.test.js` | `localStorage` solo guarda `pv_usuario`; nada en IndexedDB ni cookies por JS; `Diagnostico` borra la caché vieja y no descarga `/configuracion`; sin `console.log` del formulario de pago; ninguna pantalla pinta `numeroTarjeta`, `cvv` ni `apiKeyUtilizada`; sin enlaces a actuator `env`/`heapdump` |

Comandos:

```bash
cd backend && ./mvnw test
cd frontend && npm test
```

### Sabotaje (para ver que las pruebas sí fallan)

| Sabotaje | Debe fallar |
|---|---|
| Volver a `public List<Pago> listar()` devolviendo `servicio.listar()` | `DatosSensiblesWebTest.pagosEnmascarados` |
| Volver a poner `respuesta.put("cvv", guardado.getCvv())` en `procesar` | `PagoDatosSensiblesTest.respuestaSinDatosDeTarjeta` |
| Volver a auditar `datos` (el `PagoRequest`) en lugar de `detalle` | `PagoDatosSensiblesTest.auditoriaSinDatosDeTarjeta` |
| Volver a poner el `log.info(... tarjeta={} cvv={} ...)` | `PagoDatosSensiblesTest.logSinDatosSensibles` |
| En `ConfiguracionDTO.de`, devolver siempre `fila.getValor()` | `EnmascararTest.configuracionDelSeed`, `DatosSensiblesWebTest.configuracionEnmascarada` |
| Volver a poner `info.put("variablesEntorno", System.getenv())` en `diagnostico` | `DatosSensiblesWebTest.diagnosticoSinSecretos` |
| Volver a devolver `stackTrace` en el manejador genérico | `DatosSensiblesWebTest.errorSinStackTrace` |
| `include-stacktrace: always` en `application.yml` | `PropiedadesSinFugasTest.errorSinDetalles` |
| Volver a la versión anterior de `Diagnostico.jsx`, `Pagos.jsx` y `FacturaDetalle.jsx` | `datos-sensibles.test.js`: las 6 pruebas (comprobado) |

### Comprobado fuera de Maven

En el entorno de desarrollo no hay acceso a Maven Central. `Enmascarar` y `ConfiguracionDTO` se compilaron con Java y se corrieron todos los casos de `EnmascararTest` y los valores que usan `PagoDatosSensiblesTest` y la prueba de ADR-0009: **0 fallos**. Los patrones de `PropiedadesSinFugasTest` se comprobaron contra el `application.yml` real. El frontend compila (`vite build`) y `npm test` pasa 11/11 (6 de datos sensibles y 5 de XSS).

### Resultados

| Suite | Resultado |
|---|---|
| `npm test` (frontend) | 11/11 en verde; con las páginas originales, las 6 de datos sensibles fallan (comprobado) |
| Casos de `Enmascarar` / `ConfiguracionDTO` (fuera de Maven) | 21 casos, 0 fallos |
| `./mvnw test` (backend) | Pendiente de ejecutar en una máquina con acceso a Maven Central |
