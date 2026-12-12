# ADR-0017 · Autenticación con JWT en cookie HttpOnly

## Contexto

Hasta ahora el usuario se identificaba con una **sesión de servidor**: el login guardaba el `SecurityContext` en la `HttpSession` y el navegador solo tenía la cookie `PVSESSION` (HttpOnly, Secure, SameSite=Strict, 15 min; ADR-0005 y ADR-0015). El proyecto pide usar **JWT**.

Un JWT mal implementado abre problemas que la sesión no tenía:

| Riesgo | Por qué importa |
|---|---|
| Guardarlo en `localStorage` | Cualquier XSS lo lee y lo manda a otro servidor (es lo que se quitó en 4.7, ADR-0014) |
| Aceptar `alg: none` u otro algoritmo | Un atacante fabrica un token sin firma o firmado con otra cosa y entra como quien quiera |
| Secreto débil o el de ejemplo | Con el secreto se puede firmar cualquier token |
| No se puede revocar | Cerrar sesión, desactivar a un usuario o cambiarle la contraseña no invalida un token que todavía no vence (rompería SES-02 y SES-04) |
| Datos sensibles en el payload | El payload es base64: cualquiera lo decodifica |

## Decisión

**JWT firmado (HS256) que viaja solo en una cookie HttpOnly, validado en cada petición contra la base, con revocación al cerrar sesión.** Las rutas son relativas a `backend/src/main/java/com/curso/pv/`.

### 1. `security/ServicioJwt.java` (nuevo)

- **Librería:** Nimbus JOSE+JWT (`com.nimbusds:nimbus-jose-jwt`, la que usa Spring Security para JWT). Llega con `spring-security-oauth2-jose`, cuya versión fija Spring Boot (`backend/pom.xml`).
- **Firma HS256** con `app.jwt-secret` (`JWT_SECRET` en `.env`). Si el secreto está vacío, mide menos de 32 bytes (256 bits) o sigue siendo el valor de ejemplo de `.env.example`, **el backend no arranca**.
- **Claims:** `sub` (usuario), `roles`, `ver` (huella de la contraseña), `iss` (`punto-venta`), `iat`, `exp` (**15 min**, igual que la sesión anterior) y `jti` (id único). No lleva la contraseña ni su hash.
- **Huella de la contraseña (`ver`):** HMAC-SHA256 del hash BCrypt con el secreto. Si el usuario cambia su contraseña, la huella cambia y sus tokens anteriores dejan de servir. Sin el secreto no se puede calcular ni revela el hash.
- **Al validar se rechaza:** cualquier algoritmo que no sea HS256 (incluido `none`), firma que no coincide, otro emisor, token vencido o emitido en el futuro (más de 30 s), y tokens revocados.

### 2. La cookie `PVTOKEN`

`HttpOnly` (JavaScript no la lee), `Secure` (solo HTTPS), `SameSite=Strict` (no viaja en peticiones desde otros sitios) y `Path=/api` (solo se manda a la API). Sin `Max-Age`: se borra al cerrar el navegador, y el `exp` del token limita su vida a 15 minutos. El token **nunca** aparece en el cuerpo de una respuesta, en `localStorage` ni en la cabecera `Authorization`; tampoco se acepta por cabecera.

La protección CSRF (`XSRF-TOKEN` + `X-XSRF-TOKEN`, ADR-0010) se mantiene: aunque el token esté en una cookie, cada `POST`/`PUT`/`DELETE` necesita el token CSRF.

### 3. `security/JwtCookieFilter.java` (nuevo) — autentica cada petición

1. Lee `PVTOKEN` y lo valida con `ServicioJwt`.
2. Carga al usuario de la base y comprueba que **siga activo, con el mismo rol y la misma huella de contraseña**. Es lo que hacía `SesionVigenteFilter` (SES-04, ADR-0015), que se eliminó porque leía la identidad de la sesión.
3. Si todo está bien, pone la identidad en el `SecurityContext` solo para esa petición. Si no, **borra la cookie** y la petición sigue como anónima (las rutas protegidas responden 401).
4. Si ya pasó la mitad de la vigencia, emite un token nuevo: un usuario activo no pierde la sesión a los 15 minutos.

### 4. `config/SecurityConfig.java`

- `SessionCreationPolicy.STATELESS` y `RequestAttributeSecurityContextRepository`: Spring Security ya **no guarda la identidad en la sesión** del servidor.
- `JwtCookieFilter` reemplaza a `SesionVigenteFilter` en la cadena.
- Bean `ServicioJwt` con `@Value("${app.jwt-secret}")`. Se quitaron los beans de `HttpSessionSecurityContextRepository`.
- Sin cambios: RBAC, CSRF, CORS, CSP, rate limit del login, sin HTTP Basic.

### 5. `auth/AuthControlador.java`

- **Login:** autentica igual que antes (BCrypt, usuario activo), le sigue cambiando el id a la sesión del carrito (6.5) y emite el JWT en la cookie. El usuario se vuelve a cargar de la base para firmar con el hash actual, porque Spring borra la contraseña del principal después de autenticar. La respuesta no cambia (`username`, `autoridades`), así que el frontend no se tocó.
- **Logout:** **revoca** el token (su `jti` queda bloqueado hasta que vence), borra la cookie e invalida la sesión del carrito.

### 6. Qué queda en la sesión del servidor

Solo el **carrito** del punto de venta (`VentaServicio`), con la cookie `PVSESSION` de siempre (HttpOnly, Secure, SameSite=Strict, 15 min; `CookieDeSesionTest` sigue vigente). La sesión ya no dice quién es el usuario: sin un `PVTOKEN` válido, la API responde 401 aunque haya sesión.

### 7. Configuración

`.env.example` documenta `JWT_SECRET` (mínimo 32 caracteres, `openssl rand -base64 48`). Las pruebas usan un secreto propio en `backend/src/test/resources/application.properties`, que no es un secreto real.

## Alternativas consideradas

| Opción | Por qué no |
|---|---|
| JWT en `localStorage` + cabecera `Authorization: Bearer` | Un XSS roba el token; va contra 4.7 (ADR-0014) |
| Bearer en memoria + refresh token en cookie | Más piezas (endpoint de refresh, rotación, manejo de 401 en el frontend) para el mismo resultado en una SPA del mismo origen |
| JWT solo para clientes externos, sesión para el navegador | No cumple "el sistema usa JWT": el login real seguiría siendo de sesión |
| RS256 (par de llaves) | Útil cuando otro servicio valida tokens sin poder firmarlos; aquí emite y valida el mismo backend, HS256 basta |
| Validar solo la firma, sin consultar la base | Un usuario desactivado o con el rol cambiado seguiría entrando hasta que venza su token |

## Consecuencias

- **Arranque:** si `JWT_SECRET` en tu `.env` es el valor de ejemplo o mide menos de 32 caracteres, el backend no arranca y el log dice cómo generarlo.
- **Una consulta por petición:** el filtro carga al usuario de la base en cada petición para poder revocar (es lo mismo que ya hacía `SesionVigenteFilter`).
- **La revocación del logout vive en memoria:** sirve con una sola instancia del backend (como corre en Docker). Si el backend se reinicia, un token cerrado antes del reinicio podría usarse hasta que venza (máximo 15 minutos). Con varias instancias habría que guardarla en la base o en Redis.
- **Pruebas de la sesión anterior adaptadas:** `SesionSeguraTest` (ADR-0015) ahora usa la cookie `PVTOKEN` en lugar de la sesión. Siguen probando lo mismo: el login cambia el id de la sesión y conserva el carrito, no se expone el id, no hay HTTP Basic, y un usuario desactivado, con el rol cambiado o con otra contraseña queda fuera.

## Pruebas

| Prueba | Qué demuestra |
|---|---|
| `security/ServicioJwtTest.java` | Emite y valida; el payload no tiene la contraseña ni su hash; **rechaza** `alg: none`, payload alterado (vendedor que se pone `ROL_ADMIN`), otro secreto, otro algoritmo (HS512 con el mismo secreto), otro emisor, token vencido, token revocado y basura; la huella cambia con la contraseña; renueva solo pasada la mitad de la vigencia; no arranca con secreto vacío, corto o el de ejemplo; la cookie es HttpOnly, Secure, SameSite=Strict, `Path=/api` |
| `config/JwtWebTest.java` | Con la `SecurityConfig` real: el login emite `PVTOKEN` con esos atributos y el token **no** sale en el cuerpo; la sesión no guarda la identidad; con la cookie se entra y sin ella, 401; un `Authorization: Bearer` no sirve; un token alterado da 401 y borra la cookie; después del logout la misma cookie da 401; usuario desactivado, rol cambiado o contraseña cambiada dan 401 |
| `config/SesionSeguraTest.java` (ADR-0015, adaptada) | Lo mismo que antes, ahora con la cookie del JWT |
| `config/LoginYLogoutTest.java`, `CookieDeSesionTest.java`, `RbacTest`, `ControlDeAccesoTest`... | Sin cambios: contraseña incorrecta 401, logout invalida la sesión del carrito, cookie `PVSESSION` segura, RBAC |

Comando:

```bash
cd backend && ./mvnw test
```

### Sabotaje (para ver que las pruebas sí fallan)

| Sabotaje | Debe fallar |
|---|---|
| En `ServicioJwt.validar`, quitar `!jwt.verify(verificador)` | `ServicioJwtTest.rechazaPayloadAlterado`, `rechazaOtroSecreto`; `JwtWebTest.tokenAlteradoNoSirve` |
| Quitar la comparación con `JWSAlgorithm.HS256` | `ServicioJwtTest.rechazaOtroAlgoritmo` |
| Quitar `!expira.toInstant().isAfter(ahora)` | `ServicioJwtTest.rechazaVencido` |
| Quitar `jwt.validar(...).ifPresent(jwt::revocar)` del logout | `JwtWebTest.logoutRevoca` |
| En `JwtCookieFilter.sigueVigente`, quitar la comparación de la huella | `JwtWebTest.contrasenaCambiada`, `SesionSeguraTest.sesionSeCierraSiCambiaLaContrasena` |
| Poner `.httpOnly(false)` en la cookie | `ServicioJwtTest.cookieSegura`, `JwtWebTest.loginEmiteCookieSegura` |
| Devolver el token en el cuerpo del login | `JwtWebTest.loginEmiteCookieSegura` |
