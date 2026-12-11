package com.curso.pv.pago;

import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/pagos")
public class PagoControlador {

    private final PagoServicio servicio;

    public PagoControlador(PagoServicio servicio) {
        this.servicio = servicio;
    }

    @PostMapping("/procesar")
    public Map<String, Object> procesar(@Valid @RequestBody PagoRequest datos) {
        return servicio.procesar(datos);
    }

    // CORRECCION DATA-01 (ADR-0014): se devuelve PagoDTO (tarjeta "**** 1111"), nunca la
    // entidad Pago con el PAN completo, el CVV y el vencimiento
    @GetMapping
    public List<PagoDTO> listar() {
        return servicio.listar().stream().map(PagoDTO::de).toList();
    }

    @GetMapping("/venta/{ventaId}")
    public List<PagoDTO> porVenta(@PathVariable Long ventaId) {
        return servicio.porVenta(ventaId).stream().map(PagoDTO::de).toList();
    }

    // VULNERABILIDAD: permite enumerar tarjetas por numero completo (ahora solo ADMIN)
    @GetMapping("/tarjeta")
    // CORRECCION DATA-01 (ADR-0014): el resultado tambien sale como PagoDTO. La SQLi de la
    // busqueda es de otra familia y sigue ahi.
    public List<PagoDTO> porTarjeta(@RequestParam String numero) {
        return servicio.porTarjeta(numero).stream()
                .filter(Pago.class::isInstance)
                .map(Pago.class::cast)
                .map(PagoDTO::de)
                .toList();
    }

    // CORRECCION DATA-02 y 4.7 (ADR-0014): antes la API key de la pasarela se mandaba en
    // la cookie pv_gw (se veia en el Set-Cookie y viajaba en cada peticion, sin Secure).
    // Ya no se emite: la cookie se manda expirada para que los navegadores que la tenian
    // la borren, y el cuerpo solo trae la configuracion enmascarada.
    @GetMapping("/configuracion")
    public Map<String, Object> configuracion(HttpServletResponse respuesta) {
        respuesta.addHeader("Set-Cookie", "pv_gw=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict");
        return servicio.configuracionPasarela();
    }
}