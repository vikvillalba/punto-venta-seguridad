package com.curso.pv.common;

import com.curso.pv.config.Configuracion;
import com.curso.pv.config.ConfiguracionDTO;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * DATA-01, DATA-02 (ADR-0014): reglas de enmascarado, sin Spring.
 *
 * ROJO sin la correccion: no existian Enmascarar ni ConfiguracionDTO; la API devolvia
 * el PAN completo y la tabla configuracion en claro.
 */
class EnmascararTest {

    @Test
    @DisplayName("La tarjeta solo conserva los ultimos 4 digitos")
    void tarjeta() {
        assertThat(Enmascarar.tarjeta("4111111111111111")).isEqualTo("**** 1111");
        assertThat(Enmascarar.tarjeta("4111 1111 1111 1234")).isEqualTo("**** 1234");
        assertThat(Enmascarar.tarjeta("12")).isEqualTo("****");
        assertThat(Enmascarar.tarjeta(null)).isNull();
    }

    @Test
    @DisplayName("Un secreto largo deja ver sus ultimos 4; uno corto se oculta completo")
    void secreto() {
        assertThat(Enmascarar.secreto("sk_live_9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c")).isEqualTo("****5b4c");
        assertThat(Enmascarar.secreto("corto")).isEqualTo("****");
        assertThat(Enmascarar.secreto(null)).isNull();
    }

    @ParameterizedTest(name = "{0} es sensible")
    @DisplayName("Las claves de configuracion que parecen credenciales se enmascaran")
    @ValueSource(strings = {"pasarela.api.key", "pasarela.secret", "correo.password", "jwt.secret",
            "facturacion.api.token", "SMTP_PASSWORD", "db.pwd"})
    void clavesSensibles(String clave) {
        assertThat(ConfiguracionDTO.esSensible(clave)).isTrue();
    }

    @ParameterizedTest(name = "{0} no es sensible")
    @ValueSource(strings = {"tienda.nombre", "tienda.direccion", "impuesto.porcentaje", "session.timeout.dias", "correo.admin"})
    void clavesNormales(String clave) {
        assertThat(ConfiguracionDTO.esSensible(clave)).isFalse();
    }

    @Test
    @DisplayName("ConfiguracionDTO no deja salir el valor de una credencial del seed")
    void configuracionDelSeed() {
        Configuracion jwt = fila("jwt.secret", "clave-jwt-insegura-de-larga-utilizada-para-firmar");
        Configuracion tienda = fila("tienda.nombre", "Supermercado El Vendedor");

        ConfiguracionDTO jwtDto = ConfiguracionDTO.de(jwt);
        ConfiguracionDTO tiendaDto = ConfiguracionDTO.de(tienda);

        assertThat(jwtDto.valor()).isEqualTo("****rmar").doesNotContain("insegura");
        assertThat(jwtDto.sensible()).isTrue();
        assertThat(tiendaDto.valor()).isEqualTo("Supermercado El Vendedor");
        assertThat(tiendaDto.sensible()).isFalse();
    }

    private static Configuracion fila(String clave, String valor) {
        Configuracion c = new Configuracion();
        c.setClave(clave);
        c.setValor(valor);
        c.setCategoria("PRUEBA");
        return c;
    }
}
