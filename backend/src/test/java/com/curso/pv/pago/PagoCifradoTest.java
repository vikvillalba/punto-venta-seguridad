package com.curso.pv.pago;

import com.curso.pv.log.ServicioAuditoria;
import com.curso.pv.security.UsuarioActual;
import com.curso.pv.venta.Venta;
import com.curso.pv.venta.VentaRepositorio;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.web.server.ResponseStatusException;

import java.lang.reflect.Field;
import java.math.BigDecimal;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

// CRY-01 y CRY-02: el PAN se guarda cifrado y el CVV no se guarda nunca.
// ROJO sin la correccion: Pago tenia el campo cvv y numero_tarjeta guardaba el PAN en claro.
class PagoCifradoTest {

    private static final String PAN = "4111111111111111";
    private static final String CVV = "737";
    // Clave de prueba (32 bytes en cero), no es una clave real
    private static final String CLAVE = Base64.getEncoder().encodeToString(new byte[32]);

    private final CifradorTarjeta cifrador = new CifradorTarjeta(CLAVE);
    private final PagoRepositorio pagos = mock(PagoRepositorio.class);
    private final VentaRepositorio ventas = mock(VentaRepositorio.class);
    private final UsuarioActual usuarioActual = mock(UsuarioActual.class);
    private PagoServicio servicio;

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
        when(pagos.save(any(Pago.class))).thenAnswer(i -> i.getArgument(0));

        servicio = new PagoServicio("api-key-de-prueba", "secreto-de-prueba", pagos, cifrador,
                ventas, mock(ServicioAuditoria.class), usuarioActual);
    }

    // Cobra con tarjeta y regresa el Pago tal como se mando a guardar
    private Pago cobrarYCapturar() {
        servicio.procesar(new PagoRequest(7L, "TARJETA", "Ana Perez", PAN, CVV, "12/29"));
        ArgumentCaptor<Pago> guardado = ArgumentCaptor.forClass(Pago.class);
        verify(pagos).save(guardado.capture());
        return guardado.getValue();
    }

    @Test
    @DisplayName("Al cobrar, el PAN se guarda cifrado y solo se guardan en claro los ultimos 4")
    void panSeGuardaCifrado() {
        Pago pago = cobrarYCapturar();

        assertThat(pago.getNumeroTarjeta()).isNotNull().doesNotContain(PAN);
        assertThat(cifrador.descifrar(pago.getNumeroTarjeta())).isEqualTo(PAN);
        assertThat(pago.getPanUltimos4()).isEqualTo("1111");
    }

    @Test
    @DisplayName("La entidad Pago ya no tiene campo para el CVV")
    void pagoSinCampoCvv() {
        assertThat(Arrays.stream(Pago.class.getDeclaredFields()).map(Field::getName))
                .noneMatch(nombre -> nombre.toLowerCase().contains("cvv"));
    }

    @Test
    @DisplayName("Lo guardado no contiene el CVV en ningun campo")
    void cvvNoSeGuardaEnNingunCampo() throws Exception {
        Pago pago = cobrarYCapturar();

        for (Field campo : Pago.class.getDeclaredFields()) {
            campo.setAccessible(true);
            assertThat(String.valueOf(campo.get(pago))).as(campo.getName()).isNotEqualTo(CVV);
        }
    }

    @Test
    @DisplayName("Cifrar dos veces el mismo PAN da resultados distintos (IV aleatorio)")
    void cifradoDistintoCadaVez() {
        assertThat(cifrador.cifrar(PAN)).isNotEqualTo(cifrador.cifrar(PAN));
    }

    @Test
    @DisplayName("Un dato alterado o cifrado con otra clave no se descifra")
    void datoAlteradoNoSeDescifra() {
        String cifrado = cifrador.cifrar(PAN);
        byte[] bytes = Base64.getDecoder().decode(cifrado);
        bytes[bytes.length - 1] ^= 1;
        String alterado = Base64.getEncoder().encodeToString(bytes);

        byte[] otraClave = new byte[32];
        otraClave[0] = 1;
        CifradorTarjeta otro = new CifradorTarjeta(Base64.getEncoder().encodeToString(otraClave));

        assertThat(cifrador.descifrar(alterado)).isNull();
        assertThat(otro.descifrar(cifrado)).isNull();
        assertThat(cifrador.descifrar(PAN)).isNull();
    }

    @Test
    @DisplayName("Sin clave valida la app no arranca (no se guarda nada en claro)")
    void claveInvalidaFalla() {
        assertThatThrownBy(() -> new CifradorTarjeta("")).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> new CifradorTarjeta("no-es-base64!!")).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> new CifradorTarjeta(Base64.getEncoder().encodeToString(new byte[16])))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    @DisplayName("La busqueda por tarjeta (ADMIN) sigue funcionando con el PAN cifrado")
    void busquedaPorTarjetaFunciona() {
        Pago conTarjeta = new Pago();
        conTarjeta.setNumeroTarjeta(cifrador.cifrar(PAN));
        Pago otra = new Pago();
        otra.setNumeroTarjeta(cifrador.cifrar("5555555555554444"));
        Pago efectivo = new Pago();
        when(pagos.findAll()).thenReturn(List.of(conTarjeta, otra, efectivo));

        assertThat(servicio.porTarjeta(PAN)).containsExactly(conTarjeta);
    }

    @Test
    @DisplayName("La busqueda por tarjeta rechaza texto que no es un numero de tarjeta (sin SQLi)")
    void busquedaRechazaTextoRaro() {
        assertThatThrownBy(() -> servicio.porTarjeta("' OR '1'='1"))
                .isInstanceOf(ResponseStatusException.class);
    }
}