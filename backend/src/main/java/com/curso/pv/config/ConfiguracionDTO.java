package com.curso.pv.config;

import com.curso.pv.common.Enmascarar;

import java.util.regex.Pattern;

/**
 * CORRECCION DATA-02 (ADR-0014): una fila de la tabla configuracion tal como sale por la
 * API. Si la clave parece una credencial (key, secret, password, token...), el valor se
 * enmascara: el ADMIN ve que existe y cual es (ultimos 4), pero no puede copiarla.
 *
 * Se decide por el nombre de la clave para que una credencial nueva (por ejemplo
 * "facturacion.api.token") quede oculta sin tener que acordarse de agregarla a una lista.
 */
public record ConfiguracionDTO(Long id, String clave, String valor, String categoria, boolean sensible) {

    private static final Pattern CLAVE_SENSIBLE =
            Pattern.compile("(?i).*(key|secret|password|passwd|pwd|token|credencial|contrasena).*");

    public static boolean esSensible(String clave) {
        return clave != null && CLAVE_SENSIBLE.matcher(clave).matches();
    }

    public static ConfiguracionDTO de(Configuracion fila) {
        boolean sensible = esSensible(fila.getClave());
        return new ConfiguracionDTO(
                fila.getId(),
                fila.getClave(),
                sensible ? Enmascarar.secreto(fila.getValor()) : fila.getValor(),
                fila.getCategoria(),
                sensible);
    }
}
