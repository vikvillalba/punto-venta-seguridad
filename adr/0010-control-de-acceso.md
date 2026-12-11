# ADR-0010 · Control de acceso: roles, propiedad de objetos, CSRF y CORS

## Contexto

ADR-0001 hizo que la API exigiera sesión, pero dejó documentado que **cualquier usuario autenticado podía usar todos los módulos**. Con una cuenta de VENDEDOR:

| Hallazgo | Qué pasaba |
|---|---|
| BAC-03 · Funciones de administrador sin rol (BFLA) | Un VENDEDOR administraba usuarios, leía reportes, la estructura de la BD, la configuración y el diagnóstico, y usaba las integraciones |
| BAC-04 · Mass assignment | El registro tomaba `rol` del body; `POST`/`PUT /api/usuarios` recibían la entidad `Usuario` completa; el checkout aceptaba `usuarioId` y `estado` |
| BAC-05 · BOLA / IDOR | El vendedor leía, anulaba y cobraba la venta del cajero cambiando el id; `GET /api/ventas` y `/api/pagos` devolvían todo |
| BAC-03 · El frontend era la única barrera | El menú se filtraba con el rol de `localStorage`, pero la API no repetía el control |
| BAC-06 · CSRF desactivado y CORS abierto | `csrf.disable()` y `allowedOriginPatterns("*")` con credenciales: otro sitio podía operar con la sesión de la víctima |

## Decisión

Las rutas son relativas a `backend/src/main/java/com/curso/pv/`, salvo las que empiezan con `frontend/`.

### Lo que corrigió el commit "Seguridad en APIs" (Marisol)

- **RBAC** en `config/SecurityConfig.java`: usuarios, configuración, diagnóstico, integraciones, registro, búsqueda por tarjeta y escritura del catálogo, solo `ROL_ADMIN`.
- **BOLA:**
  - `venta/AutorizacionVenta.java` responde 404 si la venta no existe y 403 si es de otro vendedor.
  - `VentaServicio.obtener`, `itemsDe` y `anular` lo usan; `listar` y `porCliente` filtran por el vendedor de la sesión.
  - `PagoServicio` cobra y lista solo pagos de ventas propias.
- **Mass assignment:** DTO validados con `@Valid`.
  - `auth/RegistroRequest.java` no tiene `rol`: siempre crea un VENDEDOR.
  - `usuario/UsuarioRequest.java` limita `rol` a `ADMIN|VENDEDOR`.
  - `venta/CheckoutRequest.java` no tiene `usuarioId` ni `estado`: el vendedor sale de la sesión y el estado se fija en `COMPLETADA`.
- **Códigos:** `common/ManejadorGlobalDeErrores.java` responde 400 a datos inválidos y respeta el código de `ResponseStatusException` (403, 404, 409).

### Lo que se agregó encima (este ADR)

| Cambio | Dónde | Por qué |
|---|---|---|
| **CSRF activo**: token en la cookie `XSRF-TOKEN`, que axios copia en la cabecera `X-XSRF-TOKEN` | `config/SecurityConfig.java:35-37`, `config/SpaCsrfTokenRequestHandler.java` | Otro sitio no puede leer la cookie, así que no puede armar una petición válida aunque el navegador mande la sesión (BAC-06) |
| **CORS con lista blanca** (`app.cors.origenes`, por defecto `http://localhost:5173`) | `config/CorsConfig.java:34`, `application.yml` | Antes cualquier origen podía leer las respuestas con credenciales (BAC-06) |
| **Más rutas solo ADMIN**: `/api/reportes/**` (antes solo `base-datos`), `/api/ventas/buscar`, `/api/ventas/inventario/**`, `/actuator/**`, `PUT /api/categorias/**` | `config/SecurityConfig.java:59-67` | `/api/ventas/buscar` devolvía las ventas de **todos** los vendedores (BOLA), y un vendedor leía reportes, el kardex y actuator (BAC-03) |
| **Rate limit antes de CSRF** | `config/SecurityConfig.java:82` | Si quedara después, CSRF cortaría con 403 los intentos de login sin token y no se contarían (CTRL-02, ADR-0008) |
| **Se eliminó `UsuarioActual.usuarioForzado()`** | `security/UsuarioActual.java:55` | Devolvía el id que mandara el cliente en lugar del de la sesión (BAC-05). No lo usaba nadie, pero era una puerta abierta |
| **Frontend según el rol** | `frontend/src/App.jsx`, `layout/Layout.jsx` y páginas | Oculta lo que el rol no puede usar. Es comodidad: cada regla está en el backend |
| **Roles correctos al recargar** | `frontend/src/auth/ContextoAuth.jsx` | Normaliza la respuesta de `/auth/login` y `/auth/yo`; antes, tras recargar, un ADMIN perdía su menú |
| **Sin "Vendedor (id)" ni selector de rol** | `frontend/src/pages/PuntoVenta.jsx`, `Registro.jsx` | El backend ya ignora esos campos; se quitan para no sugerir que se pueden elegir |

Matriz resultante:

| Acceso | Rutas |
|---|---|
| **Público** | `POST /api/auth/login`, `/api/auth/logout`; `GET /api/salud`, `/actuator/health`; `/error` |
| **Solo ADMIN** | `/api/usuarios/**`, `/api/configuracion/**`, `/api/diagnostico`, `/api/integraciones/**`, `/api/reportes/**`, `/actuator/**`, `/api/ventas/buscar`, `/api/ventas/inventario/**`, `POST /api/auth/registro`, `GET /api/pagos/tarjeta`, `GET /api/pagos/configuracion`, escritura de productos y categorías, `DELETE` de clientes |
| **Con sesión** | Todo lo demás. Ventas y pagos, solo los propios (el ADMIN ve todos) |

## Alternativas consideradas

| Opción | Pros | Contras |
|---|---|---|
| `@PreAuthorize` en cada controlador | La regla queda junto al código | Repartida; un endpoint nuevo sin anotación queda abierto (descartada en ADR-0001) |
| Excluir el login de CSRF en vez de mover el rate limit | Un cambio menos | Deja el login sin protección CSRF |
| **Reglas por URL + propiedad en el servicio + DTO + CSRF/CORS (elegida)** | Un lugar central para los roles; la propiedad se revisa donde se carga el objeto | Cada ruta nueva de ADMIN hay que agregarla a la lista |

## Consecuencias

- **Positivas:**
  - Un VENDEDOR ya no alcanza funciones de administrador ni datos de otros vendedores.
  - El cliente no puede fijar su rol, el vendedor de una venta ni el estado.
  - Otro sitio no puede usar la sesión de un usuario (CSRF) ni leer las respuestas (CORS).
- **Negativas / costos:**
  - **Postman o curl:** los POST/PUT/DELETE necesitan la cabecera `X-XSRF-TOKEN` con el valor de la cookie `XSRF-TOKEN` (se obtiene con cualquier GET, por ejemplo `/api/salud`).
  - **Registro:** la pantalla pública solo funciona con una sesión de ADMIN.
  - **Vendedores:** ya no ven reportes ni la búsqueda global de ventas.
- **Fuera del alcance (otras familias):**
  - SQLi en las búsquedas.
  - PAN y CVV en las respuestas de pagos.
  - La configuración y el diagnóstico devuelven secretos, aunque ya solo a un ADMIN.
  - Un usuario desactivado todavía puede iniciar sesión (autenticación, SES-04).

## Pruebas

| Prueba | Qué demuestra |
|---|---|
| `config/RbacTest.java` (Marisol) | VENDEDOR recibe 403 en usuarios, registro, configuración, diagnóstico, `base-datos`, tarjeta y borrados; ADMIN sí entra; el vendedor sigue vendiendo y cobrando. Se le agregó `.with(csrf())` para que el 403 solo pueda venir de la regla de rol |
| `venta/BolaVentaTest.java`, `auth/MassAssignmentRegistroTest.java`, `auth/ValidacionEsquemaTest.java` (Marisol) | Propiedad de las ventas, registro sin rol y validación de los DTO |
| `config/RbacCsrfCorsTest.java` | Las rutas agregadas (reportes, búsqueda global, kardex, actuator, `PUT` de categorías) dan 403 al VENDEDOR y no al ADMIN; POST sin token o con token falso, 403; se emite la cookie `XSRF-TOKEN`; preflight de un origen desconocido, 403; del frontend, permitido |
| `config/ControlDeAccesoTest.java` (ADR-0001) | Ajustada para mandar token CSRF y para no esperar que un vendedor lea reportes |
| `config/RateLimitLoginTest.java` (ADR-0008) | Sigue verde porque el rate limit va antes de CSRF |

Comando:

```bash
cd backend && ./mvnw test
```

Para ver que fallan sin la defensa, rompe una a la vez y deshazla con Ctrl+Z (no con `git checkout`, que borraría todos los cambios sin commit):

| Sabotaje | Debe fallar |
|---|---|
| `config/SecurityConfig.java`: cambiar el bloque `.csrf(...)` por `.csrf(csrf -> csrf.disable())` | `RbacCsrfCorsTest.postSinTokenCsrfRecibe403` y `tokenCsrfInvalidoRecibe403` |
| `config/SecurityConfig.java`: quitar la línea de `/api/ventas/buscar` | `RbacCsrfCorsTest.vendedorRecibe403` |
| `config/CorsConfig.java`: `setAllowedOriginPatterns(List.of("*"))` | `RbacCsrfCorsTest.origenDesconocidoRechazado` |
| `venta/AutorizacionVenta.java`: comentar el `if` con su `throw` en `exigirAcceso` | `BolaVentaTest.vendedorNoPuedeAccederAVentaAjena` |

Resultado (completar al ejecutar):

| Versión | Resultado |
|---|---|
| Con un sabotaje | 🔴 _pendiente_ |
| Con las correcciones | 🟢 _pendiente_ |
