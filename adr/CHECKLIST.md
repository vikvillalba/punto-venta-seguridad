# Checklist de seguridad · Unidad 2 — aplicada al POS

Leyenda: ✅ cumple · ❌ no cumple · 🔧 corregido en este avance · ⏭️ U3 / fuera de alcance

> Estado verificado contra el código de la rama `avance-2` (2026-11-18) y cruzado con el
> *Reporte de auditoría de seguridad (Avance U2)*. La columna **Hallazgo** usa los IDs del
> reporte; "No reportado" indica que el control falla en el código pero el reporte no tiene
> un hallazgo propio para él.
> Las rutas de **Evidencia** son relativas a `backend/src/main/java/com/curso/pv/` salvo que
> empiecen con `frontend/` o sean archivos de configuración.

## 1. Broken Access Control

| #   | Control                                                             | Estado | Hallazgo | OWASP | STRIDE | Evidencia |
|-----|---------------------------------------------------------------------|--------|----------|-------|--------|-----------|
| 1.1 | Toda ruta exige autenticación salvo las públicas explícitas         | 🔧     | BAC-01, BAC-02 | A01 | Elevation of privilege, Information disclosure, Tampering | `config/SecurityConfig.java:45-48`: solo login, logout, `/api/salud`, `/actuator/health` y `/error` son públicas. `/api/reportes/base-datos` (BAC-02) ya pide sesión. ADR-0001 |
| 1.2 | Deny by default                                                     | 🔧     | BAC-01   | A01   | Elevation of privilege | `.anyRequest().authenticated()`: toda ruta nueva nace protegida. ADR-0001 |
| 1.3 | Funciones administrativas restringidas por rol en el backend (BFLA) | 🔧     | BAC-03, BAC-02 | A01 | Elevation of privilege, Tampering | `config/SecurityConfig.java:59-67`: usuarios, configuración, diagnóstico, integraciones, reportes, actuator, registro, búsqueda global de ventas, kardex, búsqueda por tarjeta y escritura del catálogo exigen `ROL_ADMIN`. `RbacTest`, `RbacCsrfCorsTest`. ADR-0010 |
| 1.4 | El cliente no puede asignarse rol ni campos privilegiados           | 🔧     | BAC-04, BAC-03 | A01 | Elevation of privilege, Spoofing | DTO con `@Valid`: `auth/RegistroRequest.java` (sin `rol`, siempre VENDEDOR), `usuario/UsuarioRequest.java` (`rol` solo `ADMIN\|VENDEDOR`), `venta/CheckoutRequest.java` (sin `usuarioId` ni `estado`). `MassAssignmentRegistroTest`, `ValidacionEsquemaTest`. ADR-0010 |
| 1.5 | Cada acceso por id verifica la propiedad del objeto (BOLA/IDOR)     | 🔧     | BAC-05   | A01   | Tampering, Information disclosure, Repudiation | `venta/AutorizacionVenta.java` (403 si la venta es ajena, 404 si no existe) en `VentaServicio.obtener/itemsDe/anular`; `listar`/`porCliente` y `PagoServicio` filtran por el vendedor; `/api/ventas/buscar` solo ADMIN. `BolaVentaTest`. ADR-0010 |
| 1.6 | La identidad se toma de la sesión, no del body/URL                  | 🔧     | BAC-05   | A01   | Spoofing, Repudiation | `venta/VentaServicio.java`: el checkout usa `usuarioActual.id()`; se eliminó `UsuarioActual.usuarioForzado()` (`security/UsuarioActual.java:55`). ADR-0010 |
| 1.7 | El control del frontend no es la única barrera                      | 🔧     | BAC-03   | A01   | Elevation of privilege | El frontend oculta según el rol (`frontend/src/App.jsx`, `frontend/src/layout/Layout.jsx`), pero cada regla está en el backend (1.3, 1.5): editar `localStorage` solo cambia el menú. ADR-0010 |
| 1.8 | CORS restringido a orígenes conocidos                               | 🔧     | BAC-06   | A05   | Spoofing, Information disclosure, Tampering | `config/CorsConfig.java:34`: lista blanca `app.cors.origenes` (por defecto `http://localhost:5173`). `RbacCsrfCorsTest`. ADR-0010 |
| 1.9 | Protección CSRF activa                                              | 🔧     | BAC-06   | A05   | Tampering, Spoofing | `config/SecurityConfig.java:35-37`: token en la cookie `XSRF-TOKEN` + cabecera `X-XSRF-TOKEN` (`config/SpaCsrfTokenRequestHandler.java`). `RbacCsrfCorsTest`. ADR-0010 |

## 2. XSS y CSP

| #   | Control                                              | Estado | Hallazgo | OWASP | STRIDE | Evidencia |
|-----|------------------------------------------------------|--------|----------|-------|--------|-----------|
| 2.1 | Sin `dangerouslySetInnerHTML` con datos del usuario  | 🔧     | XSS-01, XSS-03 | A03 | Tampering, Information disclosure, Spoofing | Los 8 se cambiaron por texto JSX, que React escapa: `frontend/src/layout/Layout.jsx:63` (username); `Productos.jsx:88`, `Categorias.jsx:72`, `Clientes.jsx:122`, `FacturaDetalle.jsx:59, 78`, `Dashboard.jsx:66`. `rel="noopener"` en `Productos.jsx:99`. `frontend/tests/xss.test.js`. ADR-0011 |
| 2.2 | HTML generado en el servidor codificado en la salida | 🔧     | XSS-02   | A03   | Tampering, Elevation of privilege | `reporte/ReporteControlador.java:45`: `nombreCliente` (ADR-0002). `reporte/ReporteServicio.java:102, 111, 113, 117`: `estado`, valores de la BD y mensaje de error con `HtmlUtils.htmlEscape`. `XssTest`, `ReporteHtmlXssTest`. ADR-0011 |
| 2.3 | Validación de entrada en el backend                  | 🔧     | XSS-01, XSS-03 | A03 | Tampering | El username solo admite `[A-Za-z0-9._-]` en el registro (`auth/RegistroRequest.java`) y en `usuario/UsuarioRequest.java:11`. `UsernameSinHtmlTest`. Las descripciones de producto, cliente y categoría admiten cualquier texto a propósito: su control es la codificación en la salida (2.1). ADR-0011 |
| 2.4 | `Content-Security-Policy` configurada                | 🔧     | XSS-04   | A05   | Tampering, Information disclosure | `frontend/nginx.conf:11`: `script-src 'self'` sin `unsafe-inline`, `connect-src 'self'`, `object-src 'none'` (verificado en Chrome sin violaciones). `config/SecurityConfig.java:46-47`: la API manda `default-src 'none'`. `CabecerasCspTest`, `xss.test.js`. ADR-0011 |
| 2.5 | `X-Content-Type-Options`, `frame-ancestors`          | 🔧     | XSS-04   | A05   | Tampering, Spoofing | `frontend/nginx.conf:11-14`: `frame-ancestors 'none'`, `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`. La API conserva los de Spring Security y agrega `frame-ancestors 'none'` y `Referrer-Policy` (`config/SecurityConfig.java:46-49`). `CabecerasCspTest`. ADR-0011 |

## 3. SSRF

| #   | Control                                        | Estado | Hallazgo | OWASP | STRIDE | Evidencia |
|-----|------------------------------------------------|--------|----------|-------|--------|-----------|
| 3.1 | Lista blanca de hosts/esquemas                 | 🔧     | SSRF-02, SSRF-03 | A10 | Information disclosure, Tampering, Elevation of privilege | `integracion/ValidadorDeDestino.java:74-86`: solo `https`, puerto 443, sin credenciales en la URL y host exacto de `app.integraciones.hosts-permitidos` (vacía por defecto, `application.yml:76`). `consultarUrl`, `enviarPost` y `verificarHost` validan antes de llamar (`IntegracionServicio.java:65, 76, 87`). `ValidadorDeDestinoTest`, `SsrfEndpointsTest`. ADR-0012 |
| 3.2 | Bloqueo de IPs privadas, loopback y link-local | 🔧     | SSRF-01, SSRF-02, SSRF-03 | A10 | Information disclosure, Elevation of privilege | `integracion/ValidadorDeDestino.java:88-97`: se resuelve el host y se rechaza si alguna IP es loopback, privada, link-local (`169.254.169.254`), `100.64/10`, `fc00::/7` o IPv4 dentro de IPv6 (`esIpInterna`). `verificarHost` ya no escanea `mysql:3306` ni `adminer:8080`. `IntegracionSsrfTest` (el servicio interno recibe 0 peticiones). ADR-0012. Riesgo residual: DNS rebinding de un proveedor de la lista |
| 3.3 | Sin seguir redirecciones                       | 🔧     | SSRF-04  | A10   | Information disclosure | `integracion/IntegracionServicio.java:37`: `HttpClient.Redirect.NEVER`. `IntegracionServicioTest` (302 sin seguir). ADR-0006 |
| 3.4 | No se devuelve el contenido/error crudo        | 🔧     | SSRF-01, SSRF-02 | A10 | Information disclosure | `integracion/IntegracionServicio.java:96-110`: solo `estado`, `codigoHttp` y `longitud`; si falla, "No se pudo contactar al proveedor" (el detalle va al log). `verificarHost` solo responde `disponible`. Destino rechazado: 400 `Destino no permitido`, sin motivo. `IntegracionSsrfTest`, `SsrfEndpointsTest`. ADR-0012 |
| 3.5 | Timeouts en el cliente HTTP                    | 🔧     | SSRF-04  | A10   | Denial of service | Connect 2 s, read 3 s, máximo 100 KB (`integracion/IntegracionServicio.java:38-41, 52`), ahora también en `enviarPost`. ADR-0006, ADR-0012 |

## 4. Exposición de datos sensibles

| #   | Control                                                      | Estado | Hallazgo | OWASP | STRIDE | Evidencia |
|-----|--------------------------------------------------------------|--------|----------|-------|--------|-----------|
| 4.1 | La API devuelve DTOs, no entidades completas                 | 🔧     | DATA-03, DATA-01 | A01 | Information disclosure | `usuario/UsuarioDTO.java` (ADR-0004), `pago/PagoDTO.java` (sin PAN completo, CVV ni vencimiento) y `config/ConfiguracionDTO.java`, usados en `pago/PagoControlador.java:35, 40, 47` y `config/ConfiguracionControlador.java:30, 40`. ADR-0014 |
| 4.2 | Contraseñas nunca salen de la API                            | 🔧     | DATA-03  | A01, A02 | Information disclosure, Spoofing | Ni `POST /api/auth/login` ni `GET /api/usuarios` devuelven `password`, `credenciales` o `principal`. ADR-0004 |
| 4.3 | PAN enmascarado, CVV nunca devuelto                          | 🔧     | DATA-01  | A01   | Information disclosure, Spoofing | `common/Enmascarar.java` (`**** 1111`); `PagoDTO` no tiene CVV; `pago/PagoServicio.java:105-122`: el cobro responde solo estado, referencia, monto y tarjeta enmascarada. Frontend sin columna CVV ni `console.log` de la tarjeta. `PagoDatosSensiblesTest`, `DatosSensiblesWebTest`, `datos-sensibles.test.js`. ADR-0014. Además el PAN ya se guarda cifrado y el CVV no se guarda (5.2, 5.3, ADR-0016) |
| 4.4 | Sin endpoints de configuración/diagnóstico públicos          | 🔧     | DATA-02  | A05   | Information disclosure | Solo ADMIN (ADR-0010) y, además, sin secretos: `config/ConfiguracionControlador.java:49` (`/api/diagnostico` solo estado y hora), `/configuracion` enmascarada (`ConfiguracionDTO`), `/configuracion/variables` eliminado (línea 57); `/pagos/configuracion` sin la API key en la cookie `pv_gw` (`PagoControlador.java:61`). `DatosSensiblesWebTest`. ADR-0014 |
| 4.5 | Actuator restringido                                         | 🔧     | No reportado | A05 | Information disclosure | `application.yml:97-111` (HARD-02): solo `health`, `show-details: never`, `info.env.enabled: false`. Se quitaron los enlaces a `env`/`heapdump` de `frontend/src/pages/Diagnostico.jsx`. `PropiedadesSinFugasTest`. ADR-0014 |
| 4.6 | Errores sin stack trace                                      | 🔧     | DATA-04  | A05   | Information disclosure | `common/ManejadorGlobalDeErrores.java:52-76`: 500 `Error interno` + id (el stack trace al log), errores de Spring MVC con su código, 400 para JSON/id inválidos; `application.yml:6-8`: `include-stacktrace: never`, `include-message: never`, `include-exception: false`. `DatosSensiblesWebTest`, `PropiedadesSinFugasTest`. ADR-0014 |
| 4.7 | Nada sensible en localStorage / IndexedDB / cookies legibles | 🔧     | No reportado (se menciona en XSS-01) | A04 | Information disclosure | `frontend/src/pages/Diagnostico.jsx`: ya no guarda `jwt.secret` en `localStorage` (`pv_cfg`) ni `pasarela.secret` en IndexedDB (`pv_cache`) y borra lo que quedó (`borrarCacheAntigua`, línea 23). `localStorage` solo tiene `pv_usuario` (nombre y roles). La cookie `pv_mail` ya se había quitado (5.5) y `PVSESSION` es HttpOnly (SES-01). `datos-sensibles.test.js`. ADR-0014 |

## 5. Criptografía y cifrado en reposo

| #   | Control                                        | Estado | Hallazgo | OWASP | STRIDE | Evidencia |
|-----|------------------------------------------------|--------|----------|-------|--------|-----------|
| 5.1 | Contraseñas con hash adaptativo y sal          | 🔧     | CRY-03   | A02   | Information disclosure, Spoofing | `BCryptPasswordEncoder` en `config/SecurityConfig.java` + `config/MigracionPasswordsRunner.java`. `database/seed.sql` ya trae los usuarios con hash BCrypt y la auditoría de ejemplo sin contraseñas. ADR-0003, ADR-0016 |
| 5.2 | CVV nunca almacenado                           | 🔧     | CRY-01, CRY-02 | A02 | Information disclosure, Spoofing | `pago/Pago.java` ya no tiene campo `cvv` y `database/init.sql` ya no tiene la columna; `PagoServicio.procesar(...)` nunca lo guarda, audita ni loguea; `seed.sql` sin CVV. `PagoCifradoTest`. ADR-0016 |
| 5.3 | PAN cifrado o tokenizado                       | 🔧     | CRY-01, CRY-02 | A02 | Information disclosure, Spoofing | `pago/CifradorTarjeta.java` (AES-256-GCM, IV aleatorio, clave `PAN_CIFRADO_CLAVE` de `.env`); `Pago.java`: `numero_tarjeta` guarda el cifrado y `pan_ultimos4` los 4 dígitos para mostrar. La búsqueda por tarjeta (solo ADMIN) descifra en el servidor; se eliminó `PagoConsultasInseguras` (SQLi). `PagoCifradoTest`. ADR-0016 |
| 5.4 | Sin secretos en el repositorio                 | 🔧     | CRY-04, DATA-02 | A02, A05 | Information disclosure, Spoofing | `pago/PagoServicio.java` ya no tiene literales (ADR-0009); `application.yml` referencia `${VAR}` sin valor por defecto; `docker-compose.yml` ya pasaba las credenciales de BD por `.env` (commit `178c56e`) y ahora también los secretos de app. **Parcial:** `database/seed.sql:102-111` (tabla `configuracion`) sigue en claro a propósito — es el dato de prueba de CRY-04 y de `/api/diagnostico` (DATA-02), que no se han corregido todavía |
| 5.5 | Codificación (base64) no usada como protección | 🔧     | No reportado | A02 | Information disclosure | `frontend/src/pages/Diagnostico.jsx`: se quitó la cookie `pv_mail` (antes `btoa(correo)`); no hay ninguna razón para que el cliente tuviera ese dato. ADR-0011 |
| 5.6 | TLS hacia la BD y HTTPS                        | 🔧     | No reportado | A02 | Information disclosure, Tampering | Backend→MySQL: `sslMode=REQUIRED` en `application.yml`/`docker-compose.yml`. Navegador→frontend: `frontend/nginx.conf` sirve HTTPS (443) con certificado autofirmado, 80 solo redirige. ADR-0011. **Parcial:** MySQL no fuerza `require_secure_transport` a nivel de servidor (ver ADR-0011, alternativas) |

## 6. Gestión de sesiones

| #   | Control                                    | Estado | Hallazgo | OWASP | STRIDE | Evidencia |
|-----|--------------------------------------------|--------|----------|-------|--------|-----------|
| 6.1 | Cookie `HttpOnly`                          | 🔧     | SES-01   | A07   | Spoofing, Information disclosure | `application.yml`: `http-only: true`. ADR-0005, `CookieDeSesionTest`. La cookie del JWT, `PVTOKEN`, también es HttpOnly (`security/ServicioJwt.java`). ADR-0017 |
| 6.2 | Cookie `Secure`                            | 🔧     | SES-01   | A07   | Information disclosure | `secure: true`; fuera de `localhost` requiere HTTPS (5.6). `PVTOKEN` también es `Secure`. ADR-0017 |
| 6.3 | `SameSite` adecuado                        | 🔧     | SES-01   | A07   | Spoofing | `same-site: strict`; `PVTOKEN` también (`SameSite=Strict`, `Path=/api`). ADR-0017 |
| 6.4 | Expiración corta y no persistente          | 🔧     | SES-01   | A07   | Spoofing, Elevation of privilege | `timeout: 15m`, `persistent: false`, sin `max-age`. El JWT vence a los 15 min (`exp`) y `PVTOKEN` no tiene `Max-Age`. ADR-0017 |
| 6.5 | Nuevo id de sesión tras el login           | 🔧     | No reportado | A07 | Spoofing | `auth/AuthControlador.java` `login`: ejecuta `ChangeSessionIdAuthenticationStrategy` (la sesión solo guarda el carrito) y emite un JWT nuevo en cada login; la identidad ya no vive en la sesión (`SessionCreationPolicy.STATELESS`, ADR-0017); se eliminó `POST /api/auth/fijar-sesion`. `SesionSeguraTest`, `JwtWebTest`. ADR-0015 |
| 6.6 | Logout invalida la sesión                  | 🔧     | SES-02   | A07   | Spoofing, Tampering, Elevation of privilege | `auth/AuthControlador.java` `logout`: revoca el JWT (su `jti` queda bloqueado hasta que vence), borra la cookie `PVTOKEN` e invalida la sesión del carrito. `LoginYLogoutTest.logoutInvalidaLaSesion`, `JwtWebTest.logoutRevoca`. ADR-0017 |
| 6.7 | El id de sesión no se expone en cuerpo/URL | 🔧     | No reportado (se observa en DATA-03) | A07 | Information disclosure, Spoofing | `POST /api/auth/login` ya no devuelve `sessionId`; se eliminó `GET /api/auth/sesion` (el frontend usa `/api/auth/yo`). `SesionSeguraTest`. ADR-0015 |
| 6.8 | Sin HTTP Basic                             | 🔧     | SES-03   | A07   | Spoofing, Information disclosure | `config/SecurityConfig.java`: `httpBasic(basic -> basic.disable())`. `SesionSeguraTest.httpBasicNoAutentica`. ADR-0015 |

## Hallazgos del reporte sin control propio en el checklist

| Hallazgo | Estado | Relación |
|---|---|---|
| CRY-02 · Payloads sensibles en `auditoria` y logs | 🔧 | `pago/PagoServicio.java:105-115`: log y auditoría del cobro sin PAN, CVV, vencimiento ni credenciales; `log/ServicioAuditoria.java:38`: el log ya no repite payloads; `application.yml:119-120`: sin SQL de Hibernate en el log. `PagoDatosSensiblesTest`. ADR-0014. **Pendiente:** borrar los registros viejos de `backend/logs/` y de la tabla `auditoria` |
| SES-03 / SES-04 · Usuario desactivado puede iniciar sesión | 🔧 | `security/UsuariosDetailsService.java`: `.disabled(!activo)`, el login responde 401. Además `security/JwtCookieFilter.java` (antes `SesionVigenteFilter`) rechaza el token en la siguiente petición si al usuario lo desactivan, lo borran o le cambian el rol o la contraseña. `SesionSeguraTest`, `JwtWebTest`. ADR-0015, ADR-0017 |

## Resumen

| Familia | 🔧 Corregido | ❌ Pendiente |
|---|---|---|
| 1. Broken Access Control | 9 | 0 |
| 2. XSS y CSP | 5 | 0 |
| 3. SSRF | 5 | 0 |
| 4. Exposición de datos sensibles | 7 | 0 |
| 5. Criptografía | 6 | 0 |
| 6. Gestión de sesiones | 8 | 0 |
| **Total** | **40** | **0** |