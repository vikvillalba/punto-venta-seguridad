package com.curso.pv.log;

import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

@Service
public class ServicioAuditoria {

    private static final Logger log = LoggerFactory.getLogger(ServicioAuditoria.class);

    private final AuditoriaRepositorio repositorio;

    public ServicioAuditoria(AuditoriaRepositorio repositorio) {
        this.repositorio = repositorio;
    }

    // Registra el detalle en la tabla auditoria. Quien llama decide que va en el detalle:
    // nunca contrasenas ni datos de tarjeta (ver UsuarioServicio y PagoServicio, ADR-0014)
    public void registrar(Long usuarioId, String username, String accion, String entidad,
                          Long entidadId, Object detalles, HttpServletRequest request) {
        try {
            Auditoria auditoria = new Auditoria();
            auditoria.setUsuarioId(usuarioId);
            auditoria.setUsername(username);
            auditoria.setAccion(accion);
            auditoria.setEntidad(entidad);
            auditoria.setEntidadId(entidadId);
            auditoria.setDetalles(String.valueOf(detalles));
            auditoria.setIp(ipDe(request));
            repositorio.save(auditoria);

            // CORRECCION CRY-02 (ADR-0014): el log ya no repite el payload (datos de clientes,
            // y antes tarjetas). Queda solo en la tabla auditoria, que solo lee el ADMIN.
            log.info("[AUDITORIA] usuario={} accion={} entidad={} id={}",
                    username, accion, entidad, entidadId);
        } catch (Exception error) {
            // nunca debe romper la operacion de negocio
        }
    }

    public void registrar(Long usuarioId, String username, String accion, String entidad,
                          Long entidadId, Object detalles) {
        registrar(usuarioId, username, accion, entidad, entidadId, detalles, peticionActual());
    }

    private HttpServletRequest peticionActual() {
        var atributos = RequestContextHolder.getRequestAttributes();
        if (atributos instanceof ServletRequestAttributes servlet) {
            return servlet.getRequest();
        }
        return null;
    }

    private String ipDe(HttpServletRequest request) {
        return request != null ? request.getRemoteAddr() : null;
    }
}