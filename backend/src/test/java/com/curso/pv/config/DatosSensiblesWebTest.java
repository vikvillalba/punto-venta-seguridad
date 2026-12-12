package com.curso.pv.config;

import com.curso.pv.pago.Pago;
import com.curso.pv.pago.PagoControlador;
import com.curso.pv.pago.PagoServicio;
import com.curso.pv.security.UsuariosDetailsService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import java.math.BigDecimal;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.hamcrest.Matchers.allOf;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * DATA-01, DATA-02 y DATA-04 (ADR-0014) por HTTP. Se entra como ADMIN a proposito: es el
 * rol que si puede abrir estas rutas (ADR-0010), y aun asi no debe ver PAN, CVV,
 * contrasenas, variables de entorno ni stack traces.
 *
 * ROJO sin la correccion: /api/pagos devolvia la entidad con numeroTarjeta y cvv;
 * /api/configuracion y /api/diagnostico, los secretos en claro; /configuracion/variables
 * existia; pv_gw llevaba la API key; un error respondia 200 con stackTrace.
 */
@WebMvcTest(controllers = {PagoControlador.class, ConfiguracionControlador.class})
@Import({SecurityConfig.class, CorsConfig.class})
class DatosSensiblesWebTest {

    private static final RequestPostProcessor ADMIN = user("admin").authorities(() -> "ROL_ADMIN");
    private static final String PAN = "4111111111111111";
    private static final String JWT_SECRET = "clave-jwt-insegura-de-larga-utilizada-para-firmar";

    @Autowired
    private MockMvc mvc;

    @MockitoBean
    private UsuariosDetailsService usuariosDetailsService;
    @MockitoBean
    private PagoServicio pagoServicio;
    @MockitoBean
    private ConfiguracionRepositorio configuracionRepositorio;
    @MockitoBean
    private ConfiguracionConsultasInseguras configuracionConsultas;

    private static Pago pagoConTarjeta() {
        Pago pago = new Pago();
        pago.setId(1L);
        pago.setVentaId(7L);
        // Aunque el campo trajera el PAN en claro, la API solo arma "**** 1111" con los ultimos 4
        pago.setNumeroTarjeta(PAN);
        pago.setPanUltimos4("1111");
        pago.setFechaVencimiento("12/29");
        pago.setMonto(new BigDecimal("150.00"));
        pago.setReferencia("TXN-ABCDEF12");
        return pago;
    }

    private static Configuracion fila(String clave, String valor) {
        Configuracion c = new Configuracion();
        c.setClave(clave);
        c.setValor(valor);
        c.setCategoria("PRUEBA");
        return c;
    }

    @Test
    @DisplayName("GET /api/pagos: tarjeta enmascarada, sin PAN, CVV ni vencimiento")
    void pagosEnmascarados() throws Exception {
        when(pagoServicio.listar()).thenReturn(List.of(pagoConTarjeta()));

        mvc.perform(get("/api/pagos").with(ADMIN))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].tarjeta").value("**** 1111"))
                .andExpect(jsonPath("$[0].numeroTarjeta").doesNotExist())
                .andExpect(jsonPath("$[0].cvv").doesNotExist())
                .andExpect(jsonPath("$[0].fechaVencimiento").doesNotExist())
                .andExpect(content().string(not(containsString(PAN))));
    }

    @Test
    @DisplayName("GET /api/pagos/venta/{id}: mismo DTO")
    void pagosPorVentaEnmascarados() throws Exception {
        when(pagoServicio.porVenta(7L)).thenReturn(List.of(pagoConTarjeta()));

        mvc.perform(get("/api/pagos/venta/7").with(ADMIN))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].tarjeta").value("**** 1111"))
                .andExpect(jsonPath("$[0].cvv").doesNotExist())
                .andExpect(content().string(not(containsString(PAN))));
    }

    @Test
    @DisplayName("GET /api/pagos/configuracion: ya no deja la API key en la cookie pv_gw")
    void pasarelaSinCookieConCredencial() throws Exception {
        Map<String, Object> cfg = new HashMap<>();
        cfg.put("apiKey", "****1234");
        when(pagoServicio.configuracionPasarela()).thenReturn(cfg);

        mvc.perform(get("/api/pagos/configuracion").with(ADMIN))
                .andExpect(status().isOk())
                // La respuesta trae varias Set-Cookie (tambien XSRF-TOKEN): se busca entre todas
                .andExpect(header().stringValues("Set-Cookie",
                        hasItem(allOf(containsString("pv_gw=;"), containsString("Max-Age=0")))))
                .andExpect(header().stringValues("Set-Cookie", not(hasItem(containsString("pv_gw=****")))));
    }

    @Test
    @DisplayName("GET /api/configuracion: las credenciales salen enmascaradas")
    void configuracionEnmascarada() throws Exception {
        when(configuracionRepositorio.findAll()).thenReturn(List.of(
                fila("jwt.secret", JWT_SECRET),
                fila("tienda.nombre", "Supermercado El Vendedor")));

        mvc.perform(get("/api/configuracion").with(ADMIN))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].valor").value("****rmar"))
                .andExpect(jsonPath("$[0].sensible").value(true))
                .andExpect(jsonPath("$[1].valor").value("Supermercado El Vendedor"))
                .andExpect(content().string(not(containsString(JWT_SECRET))));
    }

    @Test
    @DisplayName("GET /api/configuracion/categoria/{c}: tambien enmascarada")
    void configuracionPorCategoriaEnmascarada() throws Exception {
        // porCategoria devuelve List<?>: doReturn evita el cast
        doReturn(List.of(fila("jwt.secret", JWT_SECRET))).when(configuracionConsultas).porCategoria("SEGURIDAD");

        mvc.perform(get("/api/configuracion/categoria/SEGURIDAD").with(ADMIN))
                .andExpect(status().isOk())
                .andExpect(content().string(not(containsString(JWT_SECRET))));
    }

    @Test
    @DisplayName("GET /api/diagnostico: sin variables de entorno, credenciales de BD ni configuracion")
    void diagnosticoSinSecretos() throws Exception {
        when(configuracionRepositorio.count()).thenReturn(9L);

        mvc.perform(get("/api/diagnostico").with(ADMIN))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.estado").value("UP"))
                .andExpect(jsonPath("$.variablesEntorno").doesNotExist())
                .andExpect(jsonPath("$.conexionBaseDatos").doesNotExist())
                .andExpect(jsonPath("$.configuracionSecreta").doesNotExist())
                .andExpect(jsonPath("$.propiedadesSistema").doesNotExist())
                .andExpect(content().string(not(containsString("password"))));
    }

    @Test
    @DisplayName("GET /api/configuracion/variables ya no existe (devolvia el entorno del contenedor)")
    void variablesEliminado() throws Exception {
        mvc.perform(get("/api/configuracion/variables").with(ADMIN))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error").value("No encontrado"))
                .andExpect(content().string(not(containsString("PATH"))));
    }

    @Test
    @DisplayName("Un error interno responde 500 generico, sin stack trace, clase ni SQL")
    void errorSinStackTrace() throws Exception {
        when(pagoServicio.listar()).thenThrow(
                new IllegalStateException("could not execute statement [SELECT numero_tarjeta FROM pagos]"));

        mvc.perform(get("/api/pagos").with(ADMIN))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.error").value("Error interno"))
                .andExpect(jsonPath("$.id").exists())
                .andExpect(jsonPath("$.stackTrace").doesNotExist())
                .andExpect(jsonPath("$.mensaje").doesNotExist())
                .andExpect(content().string(allOf(
                        not(containsString("SELECT")),
                        not(containsString("IllegalStateException")),
                        not(containsString("com.curso")))));
    }

    @Test
    @DisplayName("Un id que no es numero responde 400, no 500 ni 200 con la excepcion")
    void idInvalido() throws Exception {
        mvc.perform(get("/api/pagos/venta/abc").with(ADMIN))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Datos invalidos"))
                .andExpect(content().string(not(containsString("NumberFormatException"))));
    }
}