# ADR-0012 · SSRF: lista blanca de proveedores, solo IP públicas y respuestas sin contenido

## Contexto

`/api/integraciones` deja que el usuario elija a qué URL le hace una petición el backend. ADR-0006 le puso timeouts, límite de tamaño y quitó las redirecciones, pero dejó escrito que **eso no impide el SSRF**: el servidor seguía aceptando cualquier host, puerto y esquema. Desde la pantalla *Reportes → Verificar URL de proveedor*, que además traía precargada la URL de metadatos de la nube:

| Hallazgo | Qué pasaba | Ejemplo |
|---|---|---|
| SSRF-01 · Escaneo de la red interna | `GET /verificar-host` respondía `abierto: true/false` y el error de Java, que distingue "puerto cerrado" de "host inexistente" | `?host=mysql&puerto=3306`, `?host=adminer&puerto=8080` |
| SSRF-02 · Lectura de servicios internos | `POST /consultar-url` devolvía el `contenido` de la respuesta y el `error` crudo | `http://169.254.169.254/latest/meta-data/` (credenciales de la nube), `http://localhost:8080/api/configuracion`, `http://adminer:8080/` |
| SSRF-03 · Envío de datos a servicios internos | `POST /enviar` mandaba el cuerpo del usuario a cualquier URL y devolvía la respuesta, sin el límite de tamaño de ADR-0006 | `http://adminer:8080/` con un formulario de login |

Las rutas ya eran solo de ADMIN (ADR-0010), pero eso no basta: un ADMIN con la sesión robada, o un XSS que corra en su navegador, podía usar el backend para entrar a una red a la que el atacante no llega.

## Decisión

Las rutas son relativas a `backend/src/main/java/com/curso/pv/`, salvo las que empiezan con `frontend/`.

### 1. `integracion/ValidadorDeDestino.java` (nuevo)

Toda URL que venga del usuario pasa por `validar(url)` antes de llegar al cliente HTTP, y el servicio usa la `URI` que devuelve el validador, no el texto original. Solo pasa si cumple **todo**:

| Regla | Línea | Qué bloquea |
|---|---|---|
| Esquema `https` | 74 | `http://`, `file:///etc/passwd`, `gopher://`, `jar:`, `ftp://` |
| Sin usuario ni contraseña en la URL | 77 | `https://api.proveedor.com@169.254.169.254/` (el host real es el de después de la `@`) |
| Puerto 443 (o sin puerto) | 80 | Usar un proveedor permitido para tocar otros servicios (`:22`, `:8080`) |
| Host exacto en `app.integraciones.hosts-permitidos` | 84 | `localhost`, `mysql`, `adminer`, IP literales y sus disfraces (`2130706433`, `0x7f000001`, `[::1]`), hosts parecidos (`api.proveedor.com.atacante.com`) |
| Todas las IP del host son públicas | 94 | Un host de la lista que resuelve (por error o por un DNS manipulado) a la red interna |

`esIpInterna` considera internas: `0.0.0.0/8`, loopback (`127/8`, `::1`), privadas (`10/8`, `172.16/12`, `192.168/16`), link-local (`169.254/16` con los metadatos de la nube, `fe80::/10`), NAT de operador (`100.64/10`), `192.0.0/24`, `198.18/15`, `240/4`, multicast, `fc00::/7`, y las IPv4 escondidas en IPv6 (`::ffff:a.b.c.d`, `::a.b.c.d`, `64:ff9b::/96`).

Si algo falla, responde **400 `{"error": "Destino no permitido"}`**, siempre el mismo mensaje. El motivo exacto va solo al log (sin saltos de línea, para que la URL no pueda inventar líneas): si la API dijera "resuelve a una IP interna", le confirmaría al atacante que ese nombre existe por dentro.

### 2. La lista blanca es configuración, y vacía por defecto

`backend/src/main/resources/application.yml:76`:

```yaml
app:
  integraciones:
    hosts-permitidos: ${APP_INTEGRACIONES_HOSTS:}
```

La variable se pasa en `docker-compose.yml:59` y está documentada en `.env.example:34`. Ejemplo: `APP_INTEGRACIONES_HOSTS=api.pagadora.com,api.facturacion.com`. **Vacía significa ninguno:** las integraciones quedan cerradas hasta que alguien decida a qué proveedores se puede llamar (deny by default, igual que en ADR-0001).

### 3. `integracion/IntegracionServicio.java`: nada interno sale en la respuesta

| Método | Antes | Ahora |
|---|---|---|
| `consultarUrl` (línea 65) | `url`, `estado`, `contenido` completo, `error` de Java | `url`, `estado`, `codigoHttp`, `longitud` |
| `enviarPost` (línea 76) | Cualquier URL; devolvía la respuesta completa, sin límite de tamaño | Mismo filtro; misma respuesta que `consultarUrl`; ahora también lee como máximo 100 KB |
| `verificarHost` (línea 87) | `http://host:puerto/` de cualquier host; `abierto` + error de Java | Solo `https://` a la lista blanca en el 443; responde `host` y `disponible` |
| Errores (línea 108) | `error.getMessage()` (revelaba la topología interna) | `"No se pudo contactar al proveedor"`; el detalle, al log |

Los tres usan un único camino, `llamar()` → `ejecutar()`, con el cliente de ADR-0006 (timeouts, sin redirecciones, 100 KB). En `IntegracionControlador.java:36` el puerto por defecto de `verificar-host` pasó de 80 a 443.

### 4. Frontend

`frontend/src/pages/Reportes.jsx` ya no trae precargada `http://169.254.169.254/latest/meta-data/` (ahora empieza con `https://`) y muestra la respuesta como JSON, en lugar de `[object Object]`.

## Alternativas consideradas

- **Lista negra (bloquear `localhost`, `mysql`, `adminer`, `169.254.169.254`...):** siempre se queda corta: hay decenas de formas de escribir la misma IP (`127.1`, `2130706433`, `0x7f.1`, `[::ffff:127.0.0.1]`, un DNS propio que apunte a `10.0.0.5`). Se usa la lista blanca como control principal y el bloqueo de IP como segunda barrera.
- **Solo validar la IP, sin lista blanca:** permitiría usar el servidor como proxy hacia cualquier sitio de Internet (atacar a terceros con la IP del POS).
- **Eliminar `/api/integraciones`:** lo más seguro, pero rompe la pantalla "Verificar URL de proveedor". Con la lista vacía por defecto el efecto es casi el mismo, y se puede habilitar por proveedor.
- **Fijar la IP validada en la conexión (contra DNS rebinding):** con el `HttpClient` del JDK y HTTPS implica reescribir el cliente (SNI, certificados). Ver Consecuencias.

## Consecuencias

- Para usar "Verificar URL de proveedor" hay que poner los proveedores en `APP_INTEGRACIONES_HOSTS`. Sin eso, todo responde 400.
- Solo HTTPS en el 443: un proveedor que solo hable `http` o use otro puerto no se puede integrar sin cambiar el validador (y debe discutirse).
- El usuario ya no ve el contenido de la respuesta del proveedor, solo si respondió y con qué código. Si alguna integración real necesita datos, debe tener su propio método que lea campos concretos, no un "devuelve lo que llegue".
- **Riesgo residual (DNS rebinding):** el validador resuelve el host y después el `HttpClient` lo vuelve a resolver. Un DNS controlado por el atacante podría responder una IP pública la primera vez y una interna la segunda. Como solo se resuelven hosts de la lista blanca, el atacante tendría que controlar el DNS de un proveedor de confianza. Se acepta; si se agregan proveedores poco confiables, hay que fijar la IP en la conexión.
- La prueba de ADR-0006 (`config/IntegracionServicioTest.java`) se adaptó: usa un validador simulado que deja pasar `127.0.0.1` (sigue midiendo solo el cliente HTTP) y revisa `codigoHttp`/`longitud` en lugar de `contenido`, que ya no existe.

## Pruebas

| Prueba | Qué demuestra |
|---|---|
| `integracion/ValidadorDeDestinoTest.java` | 33 URL rechazadas: los ejemplos del reporte, otros esquemas, otros puertos, credenciales en la URL, hosts parecidos, IP disfrazadas, hosts de la lista que resuelven a `10.0.0.5`, `127.0.0.1`, `169.254.169.254`, `100.64.0.1`, `fd00::1` o `::ffff:192.168.1.10`, y basura. 5 URL válidas aceptadas (mayúsculas, `:443`, punto final). Clasificación de 27 IP internas y públicas. DNS simulado: no usa la red |
| `integracion/IntegracionSsrfTest.java` | Con el servicio y el validador reales, un servidor en `127.0.0.1` hace de servicio interno y **recibe 0 peticiones** desde `consultarUrl`, `enviarPost` y `verificarHost`, aunque `localhost` y `127.0.0.1` estén por error en la lista blanca. Si un proveedor falla, la respuesta solo trae `url`, `estado` y un mensaje genérico; `verificarHost` solo `host` y `disponible` |
| `config/SsrfEndpointsTest.java` | Por HTTP con un ADMIN: los ataques del reporte (`169.254.169.254`, `localhost:8080`, `adminer`, `file://`, `mysql:3306`) responden 400 `Destino no permitido`, sin `contenido`, `abierto` ni nombres de excepciones |
| `config/IntegracionServicioTest.java` (ADR-0006, adaptada) | Sigue probando que no se siguen redirecciones (`codigoHttp` 302), el timeout y el límite de 100 KB |

Comando:

```bash
cd backend && ./mvnw test -Dtest='ValidadorDeDestinoTest,IntegracionSsrfTest,SsrfEndpointsTest,IntegracionServicioTest'
```

### Sabotaje (para ver que las pruebas sí fallan)

| Sabotaje | Debe fallar |
|---|---|
| En `ValidadorDeDestino.validar`, quitar la regla del esquema `https` | `ValidadorDeDestinoTest` (`file://`, `gopher://`, `http://`) |
| Quitar el `if (!hostsPermitidos.contains(host))` | `ValidadorDeDestinoTest` (hosts fuera de la lista, IP literales) |
| Quitar el `for` que revisa `esIpInterna` | `ValidadorDeDestinoTest.rechazaHostPermitidoQueApuntaAdentro`, `IntegracionSsrfTest` (`https://localhost/`) |
| Quitar la regla del puerto 443 | `ValidadorDeDestinoTest` (`:8080`, `:22`), `IntegracionSsrfTest` (`https://localhost:<puerto>`) |
| En `consultarUrl`, volver a usar `url` sin `validador.validar(url)` | `IntegracionSsrfTest.consultarUrlNoLlegaAdentro` (el servidor interno recibe peticiones), `SsrfEndpointsTest` |
| En `llamar()`, volver a poner `respuesta.put("error", error.getMessage())` | `IntegracionSsrfTest.errorGenerico` |

### Comprobado fuera de Maven

En el entorno de desarrollo no hay acceso a Maven Central. `ValidadorDeDestino` se compiló con Java contra stubs mínimos de Spring y se corrieron todos los casos de `ValidadorDeDestinoTest` y los de `IntegracionSsrfTest` que dependen del validador: **0 fallos**. El frontend compila (`vite build`) y `npm test` sigue 5/5.

### Resultados

| Suite | Resultado |
|---|---|
| Casos del validador (fuera de Maven) | 33 rechazos + 5 permitidos + 27 IP, 0 fallos |
| `./mvnw test` (backend) | Pendiente de ejecutar en una máquina con acceso a Maven Central |
