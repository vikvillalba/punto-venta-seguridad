package com.curso.pv.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Collection;
import java.util.HexFormat;
import java.util.Set;
import java.util.stream.Collectors;

// CORRECCION SES-04: revisa en cada peticion que la sesion siga siendo valida.
// Si al usuario lo desactivaron, lo borraron o le cambiaron el rol o la contrasena,
// se cierra su sesion (antes seguia funcionando hasta expirar)
public class SesionVigenteFilter extends OncePerRequestFilter {

    // Huella de la contrasena que tenia el usuario cuando inicio sesion
    static final String HUELLA = "pv_huella";

    private final UserDetailsService usuarios;

    public SesionVigenteFilter(UserDetailsService usuarios) {
        this.usuarios = usuarios;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        HttpSession sesion = request.getSession(false);
        Authentication antes = autenticacionDe(sesion);

        // Si la sesion ya no es valida se cierra y la peticion sigue como anonima
        // (las rutas protegidas responden 401; el login sigue funcionando)
        if (antes != null && sesion.getAttribute(HUELLA) != null && !sigueVigente(antes, sesion)) {
            sesion.invalidate();
            SecurityContextHolder.clearContext();
            antes = null;
        }

        chain.doFilter(request, response);

        // Si en esta peticion se inicio sesion, se guarda la huella de la contrasena
        HttpSession despues = request.getSession(false);
        Authentication ahora = autenticacionDe(despues);
        if (ahora != null && (ahora != antes || despues.getAttribute(HUELLA) == null)) {
            UserDetails usuario = cargar(ahora.getName());
            if (usuario != null) {
                despues.setAttribute(HUELLA, huella(usuario.getPassword()));
            }
        }
    }

    // Saca el login guardado en la sesion (null si no hay sesion o no hay login)
    private static Authentication autenticacionDe(HttpSession sesion) {
        if (sesion == null) {
            return null;
        }
        try {
            Object contexto = sesion.getAttribute(
                    HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY);
            return contexto instanceof SecurityContext c ? c.getAuthentication() : null;
        } catch (IllegalStateException sesionYaCerrada) {
            return null;
        }
    }

    // Sigue valida si el usuario existe, esta activo y no cambio su rol ni su contrasena
    private boolean sigueVigente(Authentication autenticacion, HttpSession sesion) {
        UserDetails usuario = cargar(autenticacion.getName());
        if (usuario == null || !usuario.isEnabled()) {
            return false;
        }
        if (!nombres(usuario.getAuthorities()).equals(nombres(autenticacion.getAuthorities()))) {
            return false;
        }
        return huella(usuario.getPassword()).equals(sesion.getAttribute(HUELLA));
    }

    private UserDetails cargar(String username) {
        try {
            return usuarios.loadUserByUsername(username);
        } catch (UsernameNotFoundException noExiste) {
            return null;
        }
    }

    // Solo se comparan los roles (ROL_...). Spring 7 agrega otras autoridades al
    // iniciar sesion (como FACTOR_PASSWORD) que no vienen de la base
    private static Set<String> nombres(Collection<? extends GrantedAuthority> autoridades) {
        return autoridades.stream()
                .map(GrantedAuthority::getAuthority)
                .filter(nombre -> nombre != null && nombre.startsWith("ROL_"))
                .collect(Collectors.toSet());
    }

    // SHA-256 del hash de la contrasena, para no guardar el hash tal cual en la sesion
    private static String huella(String hash) {
        try {
            byte[] bytes = MessageDigest.getInstance("SHA-256")
                    .digest((hash == null ? "" : hash).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(bytes);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}