package com.curso.pv.reporte;

import com.curso.pv.venta.VentaRepositorio;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.web.server.ResponseStatusException;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * DATA-04 (ADR-0014): si falla la consulta del reporte de ventas, el cliente no recibe el
 * mensaje de MySQL ni la consulta SQL.
 *
 * ROJO sin la correccion: ventasPorPeriodo respondia (con 200) una fila con "error" (el
 * mensaje de MySQL) y "sql" (la consulta completa, con lo que haya inyectado el atacante).
 */
class ReporteErroresTest {

    @Test
    @DisplayName("Un error de la base responde 500 generico, sin el mensaje ni el SQL")
    void errorSinDetalles() throws SQLException {
        DataSource dataSource = mock(DataSource.class);
        Connection conexion = mock(Connection.class);
        Statement statement = mock(Statement.class);
        when(dataSource.getConnection()).thenReturn(conexion);
        when(conexion.createStatement()).thenReturn(statement);
        when(statement.executeQuery(anyString()))
                .thenThrow(new SQLException("You have an error in your SQL syntax near 'pagos'"));
        ReporteServicio servicio = new ReporteServicio(mock(VentaRepositorio.class), dataSource);

        assertThatThrownBy(() -> servicio.ventasPorPeriodo("2000-01-01", "2099-12-31", "x' OR '1'='1"))
                .isInstanceOf(ResponseStatusException.class)
                .satisfies(e -> {
                    ResponseStatusException r = (ResponseStatusException) e;
                    org.assertj.core.api.Assertions.assertThat(r.getStatusCode().value()).isEqualTo(500);
                    org.assertj.core.api.Assertions.assertThat(r.getReason())
                            .isEqualTo("No se pudo generar el reporte")
                            .doesNotContain("SQL", "SELECT", "pagos", "OR '1'='1");
                });
    }
}
