import { useEffect, useState } from 'react'
import cliente from '../api/client'

// CORRECCION 4.7 (ADR-0014): esta pantalla ya no copia secretos al navegador. Antes
// guardaba jwt.secret y correo.admin en localStorage (pv_cfg) y pasarela.secret en
// IndexedDB (pv_cache), donde cualquier script de la pagina (o un XSS) los leia. Los
// secretos se quedan en el servidor; aqui solo se borra lo que dejaron versiones anteriores.
function borrarCacheAntigua() {
    try {
        localStorage.removeItem('pv_cfg')
        indexedDB.deleteDatabase('pv_cache')
    } catch {
        /* ignorar */
    }
}

export default function Diagnostico() {
    const [salud, setSalud] = useState(null)
    const [diagnostico, setDiagnostico] = useState(null)
    const [pasarela, setPasarela] = useState(null)

    useEffect(() => {
        borrarCacheAntigua()
        cliente.get('/salud').then((r) => setSalud(r.data)).catch(() => {})
        cliente.get('/diagnostico').then((r) => setDiagnostico(r.data)).catch(() => {})

        // CORRECCION CRY (5.5, ADR-0011): antes se guardaba la contrasena de correo en
        // una cookie legible por JS codificada en base64 (`btoa(correo)`); base64 no es
        // cifrado. Se quito: si un dato no deberia ser legible por el cliente, no se manda.

        // CORRECCION DATA-02 (ADR-0014): /pagos/configuracion ya no deja la API key en la
        // cookie pv_gw (la expira) y responde la configuracion enmascarada
        cliente.get('/pagos/configuracion').then((r) => setPasarela(r.data)).catch(() => {})
    }, [])

    return (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            <h1>Diagnostico del sistema</h1>

            <section>
                <h2>Estado del servicio</h2>
                {salud && <pre>{JSON.stringify(salud, null, 2)}</pre>}
            </section>

            <section>
                <h2>Diagnostico</h2>
                {diagnostico && <pre>{JSON.stringify(diagnostico, null, 2)}</pre>}
            </section>

            <section>
                <h2>Pasarela de pago</h2>
                {pasarela && <pre>{JSON.stringify(pasarela, null, 2)}</pre>}
            </section>

            <section>
                <h2>Spring Boot Actuator</h2>
                {/* CORRECCION 4.5 (HARD-02, ADR-0014): solo health esta expuesto; env,
                    configprops y heapdump ya no existen, asi que no se enlazan */}
                <p>
                    <a href="/actuator/health" target="_blank" rel="noreferrer">
                        /actuator/health
                    </a>
                </p>
            </section>
        </div>
    )
}