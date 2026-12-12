package com.curso.pv.reporte;

import com.curso.pv.venta.Venta;
import com.curso.pv.venta.VentaRepositorio;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.util.HtmlUtils;

import javax.sql.DataSource;
import java.math.BigDecimal;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@Service
public class ReporteServicio {

    private static final Logger log = LoggerFactory.getLogger(ReporteServicio.class);

    private final VentaRepositorio ventas;
    private final DataSource dataSource;

    public ReporteServicio(VentaRepositorio ventas, DataSource dataSource) {
        this.ventas = ventas;
        this.dataSource = dataSource;
    }

    /**
     * VULNERABILIDAD (SQLi): la consulta nativa se arma concatenando los filtros
     * que llegan del cliente. Un attacker puede inyectar cualquier sentencia.
     */
    @Transactional(readOnly = true)
    public List<Map<String, Object>> ventasPorPeriodo(String desde, String hasta, String estado) {
        List<Map<String, Object>> resultado = new ArrayList<>();

        String sql = "SELECT v.id, v.folio, v.total, v.estado, v.creada_en "
                + "FROM ventas v "
                + "WHERE v.creada_en >= '" + desde + "' "
                + "AND (v.estado = '" + estado + "' OR v.estado IS NOT NULL) "
                + "ORDER BY v.creada_en DESC";

        try (Connection conexion = dataSource.getConnection();
             Statement statement = conexion.createStatement();
             ResultSet rs = statement.executeQuery(sql)) {

            while (rs.next()) {
                Map<String, Object> fila = new HashMap<>();
                fila.put("id", rs.getLong("id"));
                fila.put("folio", rs.getString("folio"));
                fila.put("total", rs.getBigDecimal("total"));
                fila.put("estado", rs.getString("estado"));
                fila.put("fecha", rs.getTimestamp("creada_en"));
                resultado.add(fila);
            }
        } catch (Exception error) {
            // CORRECCION DATA-04 (ADR-0014): antes se devolvia al cliente el mensaje de MySQL y
            // la consulta SQL completa (con 200). Ahora el detalle va al log y la respuesta es
            // un 500 generico. La SQLi de esta consulta es de otra familia y sigue ahi.
            log.error("Fallo el reporte de ventas por periodo", error);
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "No se pudo generar el reporte");
        }

        return resultado;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> resumen() {
        Map<String, Object> resumen = new HashMap<>();
        List<Venta> todas = ventas.findAll();

        BigDecimal total = BigDecimal.ZERO;
        BigDecimal anuladas = BigDecimal.ZERO;
        for (Venta venta : todas) {
            if ("ANULADA".equals(venta.getEstado())) {
                anuladas = anuladas.add(venta.getTotal());
            } else {
                total = total.add(venta.getTotal());
            }
        }

        resumen.put("cantidadVentas", todas.size());
        resumen.put("totalVendido", total);
        resumen.put("totalAnulado", anuladas);
        return resumen;
    }

    /**
     * CORRECCION XSS-02: el reporte se arma con concatenacion, pero cada valor se
     * codifica con HtmlUtils.htmlEscape antes de entrar al HTML (ver escapar()).
     * La CSP de la API (SecurityConfig) es la segunda barrera.
     */
    @Transactional(readOnly = true)
    public String exportarHtml(String nombreCliente, String estado) {
        StringBuilder html = new StringBuilder();
        html.append("<h2>Reporte de ventas</h2>");
        // CORRECCION XSS-02: todo lo que entra al HTML se codifica en la salida. nombreCliente
        // ya llega escapado desde ReporteControlador (ADR-0002); estado se refleja tal cual lo
        // manda el cliente, y folio/estado vienen de la BD (XSS almacenado).
        html.append("<p>Filtro: cliente=").append(nombreCliente).append(", estado=").append(HtmlUtils.htmlEscape(estado)).append("</p>");
        html.append("<table border='1'><tr><th>Folio</th><th>Total</th><th>Estado</th></tr>");

        String sql = "SELECT folio, total, estado FROM ventas "
                + "WHERE estado = '" + estado + "' ORDER BY creada_en DESC";
        try (Connection conexion = dataSource.getConnection();
             Statement statement = conexion.createStatement();
             ResultSet rs = statement.executeQuery(sql)) {
            while (rs.next()) {
                html.append("<tr><td>").append(escapar(rs.getString("folio"))).append("</td>")
                        .append("<td>").append(rs.getBigDecimal("total")).append("</td>")
                        .append("<td>").append(escapar(rs.getString("estado"))).append("</td></tr>");
            }
        } catch (Exception error) {
            // El mensaje de la BD puede repetir el valor inyectado: tambien se escapa
            html.append("<tr><td colspan='3'>").append(escapar(error.getMessage())).append("</td></tr>");
        }

        html.append("</table>");
        return html.toString();
    }

    private static String escapar(String valor) {
        return valor == null ? "" : HtmlUtils.htmlEscape(valor);
    }

    /**
     * VULNERABILIDAD: el CSV se arma sin escapar comas ni comillas, lo que
     * permite inyectar columnas o fórmulas en la hoja de calculo.
     */
    @Transactional(readOnly = true)
    public String exportarCsv(String estado) {
        StringBuilder csv = new StringBuilder("folio,total,estado\n");

        String sql = "SELECT folio, total, estado FROM ventas WHERE estado = '" + estado + "'";
        try (Connection conexion = dataSource.getConnection();
             Statement statement = conexion.createStatement();
             ResultSet rs = statement.executeQuery(sql)) {
            while (rs.next()) {
                csv.append(rs.getString("folio")).append(",")
                        .append(rs.getBigDecimal("total")).append(",")
                        .append(rs.getString("estado")).append("\n");
            }
        } catch (Exception error) {
            csv.append("ERROR,").append(error.getMessage()).append("\n");
        }
        return csv.toString();
    }

    /**
     * VULNERABILIDAD: expone la estructura completa de la base de datos a
     * cualquier solicitante sin necesidad de autenticarse.
     */
    @Transactional(readOnly = true)
    public List<Map<String, Object>> estructuraBaseDatos() {
        List<Map<String, Object>> tablas = new ArrayList<>();

        String sql = "SELECT TABLE_NAME, TABLE_ROWS FROM information_schema.TABLES "
                + "WHERE TABLE_SCHEMA = 'punto_venta'";

        try (Connection conexion = dataSource.getConnection();
             Statement statement = conexion.createStatement();
             ResultSet rs = statement.executeQuery(sql)) {
            while (rs.next()) {
                Map<String, Object> tabla = new HashMap<>();
                tabla.put("tabla", rs.getString("TABLE_NAME"));
                tabla.put("filasAproximadas", rs.getLong("TABLE_ROWS"));
                tablas.add(tabla);
            }
        } catch (Exception error) {
            Map<String, Object> fallo = new HashMap<>();
            fallo.put("error", error.getMessage());
            tablas.add(fallo);
        }

        return tablas;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> ventasPorUsuario(Long usuarioId) {
        Map<String, Object> resultado = new HashMap<>();
        List<Venta> lista = new ArrayList<>();
        BigDecimal total = BigDecimal.ZERO;

        for (Venta venta : ventas.findAll()) {
            if (usuarioId.equals(venta.getUsuarioId())) {
                lista.add(venta);
                total = total.add(venta.getTotal());
            }
        }

        resultado.put("ventas", lista);
        resultado.put("total", total);
        resultado.put("generadoEn", LocalDateTime.now());
        return resultado;
    }
}