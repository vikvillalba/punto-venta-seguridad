package com.curso.pv.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Optional;

/**
 * JWT (ADR-0017): autentica cada peticion con el token de la cookie PVTOKEN.
 *
 * Ademas de validar el token (ServicioJwt), revisa contra la base que el usuario siga
 * activo, con el mismo rol y la misma contrasena. Asi se conserva lo que hacia
 * SesionVigenteFilter (SES-04, ADR-0015): si desactivan al usuario o le cambian el rol o
 * la contrasena, su token deja de servir en la siguiente peticion, aunque no haya vencido.
 *
 * Si el token no sirve, se borra la cookie y la peticion sigue como anonima (las rutas
 * protegidas responden 401). Si ya paso la mitad de su vigencia, se emite uno nuevo para
 * que un usuario activo no pierda la sesion a los 15 minutos.
 */
public class JwtCookieFilter extends OncePerRequestFilter {

    private final ServicioJwt jwt;
    private final UserDetailsService usuarios;

    public JwtCookieFilter(ServicioJwt jwt, UserDetailsService usuarios) {
        this.jwt = jwt;
        this.usuarios = usuarios;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        String token = leerCookie(request);
        if (token != null) {
            Optional<ServicioJwt.TokenValido> valido = jwt.validar(token);
            UserDetails usuario = valido.map(t -> cargar(t.username())).orElse(null);

            if (valido.isPresent() && sigueVigente(valido.get(), usuario)) {
                SecurityContext contexto = SecurityContextHolder.createEmptyContext();
                contexto.setAuthentication(UsernamePasswordAuthenticationToken.authenticated(
                        usuario.getUsername(), null, usuario.getAuthorities()));
                SecurityContextHolder.setContext(contexto);

                if (jwt.convieneRenovar(valido.get())) {
                    response.addHeader(HttpHeaders.SET_COOKIE, jwt.cookie(jwt.emitir(usuario)).toString());
                }
            } else {
                // Token alterado, vencido, revocado o de un usuario que cambio: se borra
                response.addHeader(HttpHeaders.SET_COOKIE, jwt.cookieVacia().toString());
            }
        }
        chain.doFilter(request, response);
    }

    private boolean sigueVigente(ServicioJwt.TokenValido token, UserDetails usuario) {
        return usuario != null
                && usuario.isEnabled()
                && ServicioJwt.roles(usuario).equals(token.roles())
                && jwt.huella(usuario.getPassword()).equals(token.huella());
    }

    private UserDetails cargar(String username) {
        try {
            return usuarios.loadUserByUsername(username);
        } catch (UsernameNotFoundException noExiste) {
            return null;
        }
    }

    public static String leerCookie(HttpServletRequest request) {
        if (request.getCookies() == null) {
            return null;
        }
        for (Cookie cookie : request.getCookies()) {
            if (ServicioJwt.COOKIE.equals(cookie.getName()) && !cookie.getValue().isBlank()) {
                return cookie.getValue();
            }
        }
        return null;
    }
}
