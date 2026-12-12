# ADR-0015 · Sin fijación de sesión, sin id de sesión expuesto, sin HTTP Basic y sin sesiones de usuarios desactivados

- **Estado:** Aceptado
- **Fecha:** 2026-12-11
- **Autor(es):** Marisol Ruiz Pachco
- **Hallazgos relacionados:** SES-03 (HTTP Basic, control 6.8); SES-04 (usuario desactivado); controles 6.5 (fijación de sesión) y 6.7 (id de sesión expuesto), no reportados
- **Relacionado con:** ADR-0005 (cookie de sesión segura), SES-02 (logout invalida la sesión)

## Contexto

ADR-0005 dejó la cookie `PVSESSION` como `HttpOnly; Secure; SameSite=Strict`, con
15 min de inactividad y sin persistencia. Aun así quedaban cinco formas de robar
o reutilizar una sesión:

1. **Fijación de sesión (6.5).** `AuthControlador.login` autentica a mano y guarda el
   `SecurityContext` en la sesión que ya traía el navegador, sin cambiarle el id.
   `SecurityConfig` declaraba `.sessionFixation(fixacion -> { })`, pero esa estrategia
   solo la ejecutan los filtros de login de Spring (`formLogin`, `httpBasic`), no un
   controlador propio. Si un atacante logra que la víctima use un id que él conoce
   y la víctima inicia sesión, el atacante queda autenticado con ese id.
2. **Endpoint de fijación.** `POST /api/auth/fijar-sesion` creaba una sesión y
   devolvía su id junto al "solicitado": no tenía uso legítimo.
3. **Id de sesión en el cuerpo (6.7).** `POST /api/auth/login` devolvía `sessionId`
   y `GET /api/auth/sesion` devolvía el id, los nombres de los atributos y la versión
   del servidor. `HttpOnly` impide que un script lea la cookie, pero un XSS podía
   leer el mismo id desde estas respuestas.
4. **HTTP Basic (6.8).** `httpBasic(basic -> { })` aceptaba `Authorization: Basic`
   en cualquier ruta. Las credenciales viajan en cada petición (solo en base64) y
   la autenticación no pasa por `/api/auth/login`, así que tampoco por su rate limit
   (ADR-0008).
5. **Usuario desactivado (SES-04).** `UsuariosDetailsService` no revisaba `activo`:
   un usuario dado de baja podía seguir iniciando sesión. Y aunque se revisara en el
   login, las sesiones que ya tenía abiertas seguían funcionando; lo mismo si le
   cambiaban el rol o la contraseña.

OWASP A07 — Identification and Authentication Failures. STRIDE: Spoofing, Information disclosure.

## Decisión

| Cambio | Dónde |
|---|---|
| El login ejecuta `ChangeSessionIdAuthenticationStrategy` **antes** de guardar el contexto: si había sesión, `request.changeSessionId()` le asigna un id nuevo y conserva sus atributos (el carrito); si no había, Spring crea una nueva al guardar. | `auth/AuthControlador.java` (`login`) |
| Se declara la misma estrategia en la configuración (`sessionFixation().changeSessionId()`) para cualquier login de Spring que se agregue después. | `config/SecurityConfig.java` |
| El login ya no devuelve `sessionId`; se pasa el `HttpServletResponse` real a `saveContext`. | `auth/AuthControlador.java` |
| Se eliminan `GET /api/auth/sesion` y `POST /api/auth/fijar-sesion`. El frontend no los usaba; para saber quién está conectado sigue `GET /api/auth/yo`. | `auth/AuthControlador.java` |
| Se desactiva HTTP Basic: `httpBasic(basic -> basic.disable())`. Sin sesión, la API sigue respondiendo 401 por el `HttpStatusEntryPoint`. | `config/SecurityConfig.java` |
| Un usuario con `activo = false` (o nulo) queda deshabilitado: Spring lanza `DisabledException` y el login responde 401. | `security/UsuariosDetailsService.java` |
| Filtro que en cada petición recarga al usuario de la sesión: si ya no existe, está desactivado, cambió su rol o su contraseña (se compara un SHA-256 del hash guardado al iniciar sesión), invalida la sesión y la petición sigue como anónima (401 en rutas protegidas; el login sigue funcionando). | `config/SesionVigenteFilter.java`, registrado en `SecurityConfig` |

## Alternativas consideradas

| Opción | Pros | Contras |
|---|---|---|
| `migrateSession()` (sesión nueva y copia de atributos) | Funciona en contenedores Servlet < 3.1 | Crea un objeto de sesión nuevo; innecesario con Tomcat actual |
| `newSession()` | Descarta todo lo que había antes del login | Se pierde el carrito armado antes de iniciar sesión |
| Invalidar la sesión a mano y crear otra en el login | No depende de Spring Security | Repite lo que ya hace la estrategia de Spring; más código propio que mantener |
| Mover el login a `formLogin`/un filtro de Spring | La estrategia se aplicaría sola | Cambia el contrato JSON del frontend y el manejo de errores 401 |
| Dejar `/api/auth/sesion` sin el id | Conserva el endpoint | Nadie lo usa; seguiría exponiendo atributos y versión del servidor |
| **`changeSessionId()` llamado desde el login + quitar endpoints + sin Basic (elegida)** | Cambio mínimo, conserva el carrito, el frontend no se toca | Hay que recordar llamar a la estrategia si se agrega otro login manual (lo cubre la prueba) |

## Consecuencias

- **Positivas:**
    - Un id de sesión conocido antes del login deja de servir después del login.
    - El id de sesión solo existe en la cookie `HttpOnly`; ninguna respuesta lo repite.
    - La única forma de autenticarse es `POST /api/auth/login` (con CSRF y rate limit).
    - Dar de baja a un usuario, cambiarle el rol o la contraseña corta sus sesiones abiertas en la siguiente petición.
- **Negativas / costos:**
    - El filtro hace una consulta a la base por cada petición con sesión.
    - Herramientas que llamaban a la API con `curl -u usuario:clave` dejan de funcionar:
      hay que hacer login y reutilizar la cookie (`curl -c cookies.txt` / `-b cookies.txt`).
    - El token CSRF no se regenera en el login (Spring lo haría con
      `CsrfAuthenticationStrategy` en un login propio de Spring). El riesgo es bajo
      con `SameSite=Strict`, pero queda anotado.
- **Prueba que demuestra el control:** `backend/src/test/java/com/curso/pv/config/SesionSeguraTest.java`
    - `loginRenuevaElIdDeSesion`: llega con una sesión de id conocido; tras el login el id es otro, el carrito se conserva y el contexto quedó guardado.
    - `loginNoDevuelveElIdDeSesion`: el JSON del login no trae `sessionId`.
    - `fijarSesionYaNoExiste` / `infoDeSesionYaNoExiste`: las rutas ya no existen (404/405).
    - `httpBasicNoAutentica`: `Authorization: Basic` con credenciales válidas responde 401.
    - `usuarioDesactivadoNoIniciaSesion`: un usuario desactivado recibe 401 en el login.
    - `sesionSeCierraSiDesactivanAlUsuario`, `sesionSeCierraSiCambiaElRol`, `sesionSeCierraSiCambiaLaContrasena`: 401 y sesión invalidada; `sesionSigueSiNadaCambia`: 200; `loginFuncionaConSesionViejaQueYaNoSirve`: 200.
    - Comando: `./mvnw test -Dtest=SesionSeguraTest+LoginYLogoutTest+CookieDeSesionTest`.