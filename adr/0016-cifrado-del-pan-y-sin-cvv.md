# ADR-0016 · PAN cifrado en reposo, sin CVV y contraseñas del seed con hash

- **Estado:** Aceptado
- **Fecha:** 2026-12-11
- **Autor(es):** Lucia Vasquez Gastelum
- **Hallazgos relacionados:** CRY-01 (PAN en claro), CRY-02 (CVV almacenado, datos sensibles en auditoría), CRY-03 (contraseñas en claro en el seed)
- **Relacionado con:** ADR-0003 (hash de contraseñas), ADR-0009 (secretos fuera del código), ADR-0014 (exposición de datos sensibles)

## Contexto

ADR-0014 hizo que el PAN, el CVV y el vencimiento ya no **salieran** de la API, el log
ni la auditoría, pero se seguían **guardando** en claro:

- `pago/Pago.java` tenía los campos `numeroTarjeta` (PAN completo) y `cvv`, y
  `PagoServicio.procesar` guardaba los dos tal cual en la tabla `pagos`.
- `database/init.sql` tenía las columnas `numero_tarjeta VARCHAR(25)` (PAN en claro)
  y `cvv`, y `database/seed.sql` insertaba tarjetas de ejemplo con su CVV.
- `GET /api/pagos/tarjeta` (solo ADMIN) buscaba con SQL concatenado
  (`PagoConsultasInseguras`), que además era inyectable.
- `database/seed.sql` sembraba los usuarios con contraseña en claro (`admin/admin`) y la
  tabla `auditoria` con registros que incluían contraseñas.

Cualquiera con acceso a la base, a un respaldo o al repositorio obtenía tarjetas
completas con su CVV. PCI DSS prohíbe guardar el CVV después de autorizar el cobro y
exige que el PAN guardado sea ilegible.

OWASP A02 — Cryptographic Failures. STRIDE: Information disclosure, Spoofing.

## Decisión

| Cambio | Dónde |
|---|---|
| Nueva clase que cifra el PAN con **AES-256-GCM** (cifra y detecta alteraciones). IV aleatorio de 12 bytes por cada cifrado, guardado junto al dato. La clave sale de `PAN_CIFRADO_CLAVE` (`.env`, 32 bytes en base64); si falta o no mide 32 bytes la app no arranca. | `pago/CifradorTarjeta.java` |
| `numero_tarjeta` guarda el PAN cifrado; columna nueva `pan_ultimos4` para mostrar `**** 1111` sin descifrar. | `pago/Pago.java`, `database/init.sql` |
| Se quita el campo y la columna `cvv`. El CVV se recibe para el cobro pero no se guarda en ningún lado. | `pago/Pago.java`, `pago/PagoServicio.java`, `database/init.sql` |
| `PagoDTO` arma la tarjeta enmascarada con `pan_ultimos4`. | `pago/PagoDTO.java` |
| La búsqueda por tarjeta (solo ADMIN) descifra en el servidor y compara; se valida que sea un número de 13 a 19 dígitos. Se elimina `PagoConsultasInseguras` (SQLi). | `pago/PagoServicio.java`, `pago/PagoControlador.java` |
| El seed ya no trae PAN ni CVV (solo los últimos 4), los usuarios vienen con hash BCrypt y la auditoría de ejemplo no tiene contraseñas. | `database/seed.sql` |

## Alternativas consideradas

| Opción | Pros | Contras |
|---|---|---|
| No guardar el PAN (solo los últimos 4) | Lo más seguro | Se pierde la búsqueda por tarjeta que usa el ADMIN |
| Tokenizar con la pasarela | Estándar de la industria | La pasarela es simulada; no hay a quién pedir el token |
| AES-CBC | Muy conocido | No detecta si alguien alteró el dato; hay que agregar un MAC aparte |
| Cifrado de MySQL (`AES_ENCRYPT`) | Sin código Java | La clave viajaría en cada consulta SQL y quedaría en logs de la base |
| Hash del PAN para buscar | Búsqueda por índice | Un PAN tiene pocas combinaciones: un hash sin clave se rompe por fuerza bruta |
| **AES-256-GCM en el backend + últimos 4 aparte (elegida)** | Ilegible en la base, detecta alteraciones, la clave vive solo en `.env`, se conserva la búsqueda | La búsqueda descifra todos los pagos (aceptable con el volumen de un POS) |

## Consecuencias

- **Positivas:**
    - En la base, un respaldo o el repositorio ya no hay PAN legible ni CVV.
    - El mismo PAN cifrado dos veces da resultados distintos: no se puede saber si dos pagos usaron la misma tarjeta mirando la base.
    - Se elimina la SQLi de la búsqueda por tarjeta.
    - El repositorio ya no tiene contraseñas en claro en el seed.
- **Negativas / costos:**
    - **Hay que agregar `PAN_CIFRADO_CLAVE` al `.env`** (`openssl rand -base64 32`). Si se pierde la clave, los PAN guardados ya no se pueden descifrar.
    - **Cambió el esquema de `pagos`:** las bases ya creadas necesitan recrearse (`docker compose down -v` y `docker compose up --build`), porque el usuario de la app no tiene permisos de `ALTER` (HARD-03).
    - Los pagos de ejemplo del seed no tienen PAN cifrado (solo los últimos 4), así que la búsqueda por tarjeta solo encuentra pagos hechos desde la app.
    - Rotar la clave requiere descifrar y volver a cifrar los pagos (no implementado).
- **Prueba que demuestra el control:** `backend/src/test/java/com/curso/pv/pago/PagoCifradoTest.java`
    - `panSeGuardaCifrado`: lo que se manda a guardar no contiene el PAN, se descifra al PAN original y `pan_ultimos4` es `1111`.
    - `pagoSinCampoCvv` / `cvvNoSeGuardaEnNingunCampo`: la entidad no tiene campo CVV y ningún campo guardado es el CVV.
    - `cifradoDistintoCadaVez`, `datoAlteradoNoSeDescifra`, `claveInvalidaFalla`.
    - `busquedaPorTarjetaFunciona`, `busquedaRechazaTextoRaro`.
    - **Antes (rojo):** no compila / falla, `Pago` tenía `cvv` y guardaba el PAN tal cual. **Después (verde).**
    - Comando: `./mvnw test -Dtest=PagoCifradoTest+PagoDatosSensiblesTest+PagoServicioSecretosTest+DatosSensiblesWebTest`.