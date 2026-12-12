package com.curso.pv.auth;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import jakarta.validation.Valid;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import com.curso.pv.security.JwtCookieFilter;
import com.curso.pv.security.ServicioJwt;
import com.curso.pv.security.UsuariosDetailsService;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.session.ChangeSessionIdAuthenticationStrategy;
import org.springframework.security.web.authentication.session.SessionAuthenticationStrategy;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class AuthControlador {

    private static final Logger log = LoggerFactory.getLogger(AuthControlador.class);

    private final AuthenticationManager authenticationManager;
    private final ServicioJwt jwt;
    private final UsuariosDetailsService usuarios;
    private final AuthServicio servicio;

    // CORRECCION 6.5: sirve para cambiarle el id a la sesion cuando alguien inicia sesion
    private final SessionAuthenticationStrategy estrategiaFijacion = new ChangeSessionIdAuthenticationStrategy();

    public AuthControlador(AuthenticationManager authenticationManager,
                           ServicioJwt jwt,
                           UsuariosDetailsService usuarios,
                           AuthServicio servicio) {
        this.authenticationManager = authenticationManager;
        this.jwt = jwt;
        this.usuarios = usuarios;
        this.servicio = servicio;
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody Map<String, String> credenciales,
                                   HttpServletRequest request, HttpServletResponse response) {
        String username = credenciales.get("username");
        String password = credenciales.get("password");

        log.info("Intento de login username={}", username);

        Authentication autenticacion = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(username, password));

        // CORRECCION 6.5: se cambia el id de la sesion al iniciar sesion,
        // asi un id viejo (que pudo conocer un atacante) ya no sirve
        estrategiaFijacion.onAuthentication(autenticacion, request, response);

        // JWT (ADR-0017): la identidad ya no se guarda en la sesion del servidor; se emite un
        // token firmado en la cookie HttpOnly PVTOKEN (nunca en el cuerpo). Se vuelve a cargar
        // el usuario porque Spring borra la contrasena del principal al autenticar, y la
        // huella del token se calcula con el hash actual de la base.
        UserDetails usuario = usuarios.loadUserByUsername(autenticacion.getName());
        response.addHeader(HttpHeaders.SET_COOKIE, jwt.cookie(jwt.emitir(usuario)).toString());

        // CORRECCION DATA-03: ya no se devuelven "principal" ni "credenciales"
        // CORRECCION 6.7: tampoco se devuelve el sessionId en la respuesta
        Map<String, Object> cuerpo = new HashMap<>();
        cuerpo.put("mensaje", "Sesion iniciada");
        cuerpo.put("username", autenticacion.getName());
        cuerpo.put("autoridades", autenticacion.getAuthorities());
        return ResponseEntity.ok(cuerpo);
    }

    // @Valid: se rechazan datos mal formados con 400 antes de llegar al servicio
    @PostMapping("/registro")
    public ResponseEntity<?> registro(@Valid @RequestBody RegistroRequest datos, HttpServletRequest request) {
        return ResponseEntity.ok(servicio.registrar(datos, request));
    }

    @PostMapping("/logout")
    public ResponseEntity<?> logout(HttpServletRequest request, HttpServletResponse response) {
        // JWT (ADR-0017): el token se revoca (deja de servir aunque no haya vencido) y se
        // borra la cookie PVTOKEN del navegador
        jwt.validar(JwtCookieFilter.leerCookie(request)).ifPresent(jwt::revocar);
        response.addHeader(HttpHeaders.SET_COOKIE, jwt.cookieVacia().toString());

        // CORRECCION SES-02: al cerrar sesion se borra la sesion en el servidor
        HttpSession sesion = request.getSession(false);
        if (sesion != null) {
            sesion.invalidate();
        }
        SecurityContextHolder.clearContext();
        return ResponseEntity.ok(Map.of("mensaje", "Sesion cerrada"));
    }

    @GetMapping("/yo")
    public ResponseEntity<?> yo() {
        Authentication autenticacion = SecurityContextHolder.getContext().getAuthentication();
        if (autenticacion == null || !autenticacion.isAuthenticated()) {
            return ResponseEntity.status(401).body(Map.of("error", "No hay sesion activa"));
        }
        return ResponseEntity.ok(Map.of(
                "username", autenticacion.getName(),
                "autoridades", autenticacion.getAuthorities()
        ));
    }

    // CORRECCION 6.5 y 6.7: se quitaron los endpoints /sesion y /fijar-sesion
    // porque mostraban el id de la sesion y permitian fijarla
}