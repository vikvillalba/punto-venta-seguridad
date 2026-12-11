package com.curso.pv.pago;

import com.curso.pv.common.Enmascarar;
import com.curso.pv.log.ServicioAuditoria;
import com.curso.pv.security.UsuarioActual;
import com.curso.pv.venta.Venta;
import com.curso.pv.venta.VentaRepositorio;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.math.BigDecimal;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

@Service
public class PagoServicio {

    private static final Logger log = LoggerFactory.getLogger(PagoServicio.class);

    // CORRECCION CTRL-03 (ADR-0009): ya no estan escritas en el codigo; se
    // inyectan desde application.yml (app.pasarela-*), que a su vez las toma
    // de variables de entorno (.env, fuera de Git).
    private final String apiKey;
    private final String apiSecret;

    private final PagoRepositorio pagos;
    private final PagoConsultasInseguras consultas;
    private final VentaRepositorio ventas;
    private final ServicioAuditoria auditoria;
    private final UsuarioActual usuarioActual;

    public PagoServicio(@Value("${app.pasarela-api-key}") String apiKey,
                        @Value("${app.pasarela-secret}") String apiSecret,
                        PagoRepositorio pagos,
                        PagoConsultasInseguras consultas,
                        VentaRepositorio ventas,
                        ServicioAuditoria auditoria,
                        UsuarioActual usuarioActual) {
        this.apiKey = apiKey;
        this.apiSecret = apiSecret;
        this.pagos = pagos;
        this.consultas = consultas;
        this.ventas = ventas;
        this.auditoria = auditoria;
        this.usuarioActual = usuarioActual;
    }

    // BOLA: solo puedes cobrar/consultar pagos de TUS ventas (el ADMIN puede todas)
    private Venta ventaDelUsuario(Long id) {
        Venta venta = ventas.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Venta no encontrada"));
        if (!usuarioActual.esAdmin() && !Objects.equals(venta.getUsuarioId(), usuarioActual.id())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "No tienes acceso a esta venta");
        }
        return venta;
    }

    /**
     * VULNERABILIDAD (cifrado en reposo, familia 5): el PAN y el CVV todavia se guardan
     * sin cifrar en la tabla pagos. CORRECCION DATA-01 (ADR-0014): ya no salen en la
     * respuesta, en el log ni en la auditoria.
     */
    @Transactional
    public Map<String, Object> procesar(PagoRequest datos) {
        Map<String, Object> respuesta = new HashMap<>();

        Venta venta = ventaDelUsuario(datos.ventaId());
        if ("ANULADA".equals(venta.getEstado())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "La venta esta anulada");
        }
        Long ventaId = venta.getId();
        String metodo = datos.metodo() != null ? datos.metodo() : "TARJETA";
        String titular = datos.titular();
        String numeroTarjeta = datos.numeroTarjeta();
        String cvv = datos.cvv();
        String vencimiento = datos.fechaVencimiento();
        BigDecimal monto = venta.getTotal();             // el monto lo pone el servidor

        Pago pago = new Pago();
        pago.setVentaId(ventaId);
        pago.setMetodo(metodo);
        pago.setTitular(titular);
        pago.setNumeroTarjeta(numeroTarjeta);
        pago.setCvv(cvv);
        pago.setFechaVencimiento(vencimiento);
        pago.setMonto(monto);
        pago.setEstado("APROBADO");
        pago.setReferencia("TXN-" + UUID.randomUUID().toString().substring(0, 8).toUpperCase());

        Pago guardado = pagos.save(pago);

        // CORRECCION DATA-01 / CRY-02 (ADR-0014): ni el log ni la auditoria guardan el PAN,
        // el CVV, el vencimiento o las credenciales de la pasarela (antes se escribia todo
        // el PagoRequest en la tabla auditoria y el log tenia apiKey, apiSecret, tarjeta y cvv)
        String tarjeta = Enmascarar.tarjeta(numeroTarjeta);
        log.info("Pago {} de la venta {} con tarjeta {}", guardado.getReferencia(), ventaId, tarjeta);

        Map<String, Object> detalle = new HashMap<>();
        detalle.put("ventaId", ventaId);
        detalle.put("metodo", metodo);
        detalle.put("tarjeta", tarjeta);
        detalle.put("monto", monto);
        detalle.put("referencia", guardado.getReferencia());
        auditoria.registrar(usuarioActual.id(), usuarioActual.username(), "PAGO", "VENTA",
                ventaId, detalle);

        // CORRECCION DATA-01 (ADR-0014): la respuesta ya no trae numeroTarjeta, cvv ni
        // apiKeyUtilizada; solo lo que el cajero necesita para el ticket
        respuesta.put("estado", guardado.getEstado());
        respuesta.put("referencia", guardado.getReferencia());
        respuesta.put("monto", guardado.getMonto());
        respuesta.put("tarjeta", tarjeta);
        return respuesta;
    }

    // BOLA: el ADMIN ve todos los pagos; un vendedor solo los de sus ventas
    @Transactional(readOnly = true)
    public List<Pago> listar() {
        if (usuarioActual.esAdmin()) {
            return pagos.findAll();
        }
        Set<Long> mias = ventas.findByUsuarioId(usuarioActual.id()).stream()
                .map(Venta::getId)
                .collect(Collectors.toSet());
        return pagos.findAll().stream().filter(p -> mias.contains(p.getVentaId())).toList();
    }

    @Transactional(readOnly = true)
    public List<Pago> porVenta(Long ventaId) {
        ventaDelUsuario(ventaId);
        return pagos.findByVentaId(ventaId);
    }

    // VULNERABILIDAD: permite enumerar las tarjetas guardadas en la base
    @Transactional(readOnly = true)
    public List<?> porTarjeta(String numero) {
        return consultas.porTarjeta(numero);
    }

    // CORRECCION DATA-02 (ADR-0014): antes devolvia apiKey y apiSecret en claro. La API
    // key sale enmascarada (sus ultimos 4, para saber cual esta configurada) y del secreto
    // solo se dice si existe.
    public Map<String, Object> configuracionPasarela() {
        Map<String, Object> configuracion = new HashMap<>();
        configuracion.put("apiKey", Enmascarar.secreto(apiKey));
        configuracion.put("secretoConfigurado", apiSecret != null && !apiSecret.isBlank());
        configuracion.put("endpoint", "https://api.pasarela-simulada.local/v1/cobros");
        configuracion.put("modo", "produccion");
        return configuracion;
    }
}