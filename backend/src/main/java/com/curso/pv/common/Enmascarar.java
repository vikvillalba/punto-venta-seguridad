package com.curso.pv.common;

/**
 * CORRECCION DATA-01, DATA-02 (ADR-0014): un solo lugar para decidir como se muestra
 * un dato sensible fuera del servidor (respuestas de la API, auditoria y logs).
 */
public final class Enmascarar {

    private Enmascarar() {
    }

    /** "4111 1111 1111 1111" -> "**** 1111". El PAN completo nunca sale del servidor. */
    public static String tarjeta(String pan) {
        if (pan == null) {
            return null;
        }
        String digitos = pan.replaceAll("\\D", "");
        return digitos.length() < 4 ? "****" : "**** " + digitos.substring(digitos.length() - 4);
    }

    /**
     * Credenciales (API keys, secretos, contrasenas): "****" y, solo si el valor es largo,
     * sus ultimos 4 caracteres para poder distinguir cual esta configurada (como hacen las
     * pasarelas de pago). Un valor corto se oculta completo.
     */
    public static String secreto(String valor) {
        if (valor == null) {
            return null;
        }
        return valor.length() < 12 ? "****" : "****" + valor.substring(valor.length() - 4);
    }
}
