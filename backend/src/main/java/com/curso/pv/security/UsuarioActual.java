package com.curso.pv.security;

import com.curso.pv.usuario.Usuario;
import com.curso.pv.usuario.UsuarioConsultasInseguras;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;

/**
 * Acceso al usuario de la sesion actual.
 *
 * La sesion vive en el servidor; el navegador solo tiene la cookie PVSESSION
 * (HttpOnly, Secure, SameSite=Strict). El id cambia al iniciar sesion.
 */
@Component
public class UsuarioActual {

    private final UsuarioConsultasInseguras consultas;

    public UsuarioActual(UsuarioConsultasInseguras consultas) {
        this.consultas = consultas;
    }

    public Usuario usuario() {
        Authentication autenticacion = SecurityContextHolder.getContext().getAuthentication();
        if (autenticacion == null || !autenticacion.isAuthenticated()
                || "anonymousUser".equals(autenticacion.getName())) {
            return null;
        }
        return consultas.porUsername(autenticacion.getName());
    }

    public Long id() {
        Usuario usuario = usuario();
        return usuario != null ? usuario.getId() : null;
    }

    public String username() {
        Usuario usuario = usuario();
        return usuario != null ? usuario.getUsername() : "anonimo";
    }

    public String rol() {
        Usuario usuario = usuario();
        return usuario != null ? usuario.getRol() : null;
    }

    public boolean esAdmin() {
        return "ADMIN".equalsIgnoreCase(rol());
    }

    // CORRECCION BAC-05: se elimino usuarioForzado(Long), que devolvia el id que mandara
    // el cliente en lugar del de la sesion. La identidad solo sale de la sesion (id()).
    // CORRECCION SES: se quito sesionActual(), no se usaba y daba acceso a la sesion completa
}