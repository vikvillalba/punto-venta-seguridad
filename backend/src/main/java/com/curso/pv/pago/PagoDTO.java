package com.curso.pv.pago;

import java.math.BigDecimal;
import java.time.LocalDateTime;

/**
 * CORRECCION DATA-01 (ADR-0014): lo que la API devuelve de un pago. Antes se devolvia la
 * entidad Pago completa, con el PAN, el CVV y la fecha de vencimiento.
 *
 * Aqui no existen esos campos: la tarjeta sale enmascarada ("**** 1111") y el CVV y el
 * vencimiento no salen nunca. Igual que UsuarioDTO (ADR-0004), un campo nuevo de la
 * entidad no se expone hasta que alguien lo agregue aqui a proposito.
 */
public record PagoDTO(
        Long id,
        Long ventaId,
        String metodo,
        String titular,
        String tarjeta,
        BigDecimal monto,
        String estado,
        String referencia,
        LocalDateTime procesadoEn) {

    public static PagoDTO de(Pago pago) {
        return new PagoDTO(
                pago.getId(),
                pago.getVentaId(),
                pago.getMetodo(),
                pago.getTitular(),
                // numero_tarjeta ahora guarda el PAN cifrado (ADR-0016): los ultimos 4 salen de
                // pan_ultimos4. Enmascarar el cifrado daria 4 digitos sin sentido.
                pago.getPanUltimos4() != null ? "**** " + pago.getPanUltimos4() : "****",
                pago.getMonto(),
                pago.getEstado(),
                pago.getReferencia(),
                pago.getProcesadoEn());
    }
}
