package com.curso.pv.pago;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.curso.pv.log.Auditoria;
import com.curso.pv.log.AuditoriaRepositorio;
import com.curso.pv.log.ServicioAuditoria;
import com.curso.pv.security.UsuarioActual;
import com.curso.pv.venta.Venta;
import com.curso.pv.venta.VentaRepositorio;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.slf4j.LoggerFactory;

import java.math.BigDecimal;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * DATA-01 y CRY-02 (ADR-0014): al cobrar, el PAN, el CVV, el vencimiento y las
 * credenciales de la pasarela no salen del servidor: ni en la respuesta, ni en la tabla
 * auditoria, ni en el log.
 *
 * Usa el PagoServicio y el ServicioAuditoria reales (solo los repositorios son mocks) y
 * un ListAppender de Logback para leer lo que se escribe en el log.
 *
 * ROJO sin la correccion: la respuesta traia numeroTarjeta, cvv y apiKeyUtilizada; la
 * auditoria guardaba el PagoRequest completo; el log tenia apiKey, apiSecret, tarjeta y cvv.
 */
class PagoDatosSensiblesTest {

    private static final String PAN = "4111111111111111";
    private static final String CVV = "737";
    private static final String VENCIMIENTO = "12/29";
    private static final String API_KEY = "sk_test_clave-de-pasarela-1234";
    private static final String API_SECRET = "secreto-de-pasarela-5678";

    private final PagoRepositorio pagos = mock(PagoRepositorio.class);
    private final VentaRepositorio ventas = mock(VentaRepositorio.class);
    private final AuditoriaRepositorio auditoriaRepo = mock(AuditoriaRepositorio.class);
    private final UsuarioActual usuarioActual = mock(UsuarioActual.class);
    private PagoServicio servicio;

    private final Logger logApp = (Logger) LoggerFactory.getLogger("com.curso.pv");
    private final ListAppender<ILoggingEvent> log = new ListAppender<>();
    private Level nivelAnterior;

    @BeforeEach
    void preparar() {
        Venta venta = new Venta();
        venta.setId(7L);
        venta.setUsuarioId(1L);
        venta.setTotal(new BigDecimal("150.00"));
        venta.setEstado("COMPLETADA");
        when(ventas.findById(7L)).thenReturn(Optional.of(venta));
        when(usuarioActual.esAdmin()).thenReturn(true);
        when(usuarioActual.id()).thenReturn(1L);
        when(usuarioActual.username()).thenReturn("cajero");
        when(pagos.save(any(Pago.class))).thenAnswer(i -> i.getArgument(0));

        servicio = new PagoServicio(API_KEY, API_SECRET, pagos,
                new CifradorTarjeta(Base64.getEncoder().encodeToString(new byte[32])),
                ventas, new ServicioAuditoria(auditoriaRepo), usuarioActual);

        // Se captura todo, incluso DEBUG: ningun nivel de log debe llevar estos datos
        nivelAnterior = logApp.getLevel();
        logApp.setLevel(Level.DEBUG);
        log.start();
        logApp.addAppender(log);
    }

    @AfterEach
    void limpiar() {
        logApp.detachAppender(log);
        logApp.setLevel(nivelAnterior);
    }

    private Map<String, Object> cobrar() {
        return servicio.procesar(new PagoRequest(7L, "TARJETA", "Ana Perez", PAN, CVV, VENCIMIENTO));
    }

    @Test
    @DisplayName("La respuesta del cobro trae la tarjeta enmascarada y nada mas sensible")
    void respuestaSinDatosDeTarjeta() {
        Map<String, Object> respuesta = cobrar();

        assertThat(respuesta).containsOnlyKeys("estado", "referencia", "monto", "tarjeta");
        assertThat(respuesta.get("tarjeta")).isEqualTo("**** 1111");
        assertThat(respuesta.toString()).doesNotContain(PAN, API_KEY, "cvv=");
    }

    @Test
    @DisplayName("La auditoria guarda el pago sin PAN, CVV, vencimiento ni credenciales")
    void auditoriaSinDatosDeTarjeta() {
        String referencia = String.valueOf(cobrar().get("referencia"));

        ArgumentCaptor<Auditoria> guardada = ArgumentCaptor.forClass(Auditoria.class);
        verify(auditoriaRepo).save(guardada.capture());
        String detalles = guardada.getValue().getDetalles();

        assertThat(detalles).contains("**** 1111", "ventaId=7")
                .doesNotContain(PAN, VENCIMIENTO, API_KEY, API_SECRET)
                .doesNotContainPattern("(?i)cvv");
        // La referencia es aleatoria (TXN-xxxxxxxx) y podria contener "737" por casualidad
        assertThat(detalles.replace(referencia, "")).doesNotContain(CVV);
    }

    @Test
    @DisplayName("El log no contiene la tarjeta, el CVV ni las credenciales de la pasarela")
    void logSinDatosSensibles() {
        String referencia = String.valueOf(cobrar().get("referencia"));

        String todo = log.list.stream().map(ILoggingEvent::getFormattedMessage).collect(Collectors.joining("\n"));
        assertThat(log.list).isNotEmpty();
        assertThat(todo).doesNotContain(PAN, API_KEY, API_SECRET, VENCIMIENTO)
                .doesNotContainPattern("(?i)cvv");
        assertThat(todo.replace(referencia, "")).doesNotContain(CVV);
    }

    @Test
    @DisplayName("PagoDTO no tiene campos para el PAN completo, el CVV ni el vencimiento")
    void pagoDtoSinCampos() {
        Pago pago = new Pago();
        // Como queda en la base desde ADR-0016: el PAN cifrado (con digitos que no son los
        // de la tarjeta) y los ultimos 4 aparte. Si el DTO enmascarara numero_tarjeta,
        // saldria "**** 9876" en lugar de "**** 1111".
        pago.setNumeroTarjeta("q8Zt2Lw7Xc0Vb5Nm3Kj1Hg9Fd4Sa-cifrado-9876");
        pago.setPanUltimos4("1111");
        pago.setFechaVencimiento(VENCIMIENTO);

        PagoDTO dto = PagoDTO.de(pago);

        assertThat(Arrays.stream(PagoDTO.class.getRecordComponents()).map(c -> c.getName()))
                .doesNotContain("numeroTarjeta", "cvv", "fechaVencimiento");
        assertThat(dto.tarjeta()).isEqualTo("**** 1111");
        assertThat(dto.toString()).doesNotContain(PAN, VENCIMIENTO).doesNotContain("=" + CVV);
    }

    @Test
    @DisplayName("La configuracion de la pasarela no devuelve el secreto y enmascara la API key")
    void configuracionPasarelaEnmascarada() {
        Map<String, Object> configuracion = servicio.configuracionPasarela();

        assertThat(configuracion).doesNotContainKey("apiSecret");
        assertThat(configuracion.get("apiKey")).isEqualTo("****1234");
        assertThat(configuracion.get("secretoConfigurado")).isEqualTo(true);
        assertThat(configuracion.values().toString()).doesNotContain(API_KEY, API_SECRET);
    }
}