package com.curso.pv.config;

import com.curso.pv.security.JwtCookieFilter;
import com.curso.pv.security.ServicioJwt;
import com.curso.pv.security.UsuariosDetailsService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.context.RequestAttributeSecurityContextRepository;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfFilter;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;

import java.time.Clock;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    private static final String ADMIN = "ROL_ADMIN";

    @Bean
    public SecurityFilterChain cadenaDeSeguridad(HttpSecurity http,
                                                 ServicioJwt jwt,
                                                 UsuariosDetailsService usuarios) throws Exception {
        http
                // CORRECCION BAC-06 (CSRF): token en la cookie XSRF-TOKEN, que axios copia en la
                // cabecera X-XSRF-TOKEN. Otro sitio no puede leer la cookie ni armar la peticion.
                .csrf(csrf -> csrf
                        .csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse())
                        .csrfTokenRequestHandler(new SpaCsrfTokenRequestHandler()))
                // CORRECCION BAC-06 (CORS): lista blanca de CorsConfig.corsConfigurationSource
                .cors(cors -> { })
                // CORRECCION XSS-04: CSP en todas las respuestas de la API. La API solo devuelve
                // JSON y el reporte HTML, que no necesitan cargar nada: si alguna vez se cuela un
                // script en una respuesta, el navegador no lo ejecuta. Se conservan los valores
                // por defecto de Spring (nosniff, X-Frame-Options: DENY, no-cache).
                .headers(headers -> headers
                        .contentSecurityPolicy(csp -> csp.policyDirectives(
                                "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"))
                        .referrerPolicy(referrer -> referrer
                                .policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.NO_REFERRER)))

                // JWT (ADR-0017): Spring Security ya no guarda la identidad en la sesion del
                // servidor (STATELESS); cada peticion se autentica con el token de la cookie
                // PVTOKEN (JwtCookieFilter). La sesion HTTP (PVSESSION) queda solo para el
                // carrito, y el login le sigue cambiando el id (6.5, AuthControlador).
                .sessionManagement(sesion -> sesion
                        .sessionCreationPolicy(SessionCreationPolicy.STATELESS))

                .securityContext(contexto -> contexto
                        .securityContextRepository(new RequestAttributeSecurityContextRepository()))

                // BAC-01 (ADR-0001): la API exige sesion.
                // RBAC: las funciones de administracion solo para ADMIN.
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(HttpMethod.POST, "/api/auth/login", "/api/auth/logout").permitAll()
                        .requestMatchers(HttpMethod.GET, "/api/salud", "/actuator/health").permitAll()
                        .requestMatchers("/error").permitAll()

                        // Solo ADMIN
                        .requestMatchers("/api/usuarios/**", "/api/configuracion/**", "/api/diagnostico",
                                "/api/integraciones/**", "/api/reportes/**", "/actuator/**").hasAuthority(ADMIN)
                        // CORRECCION BAC-03: busqueda global de ventas (devolvia las de todos) y kardex
                        .requestMatchers("/api/ventas/buscar", "/api/ventas/inventario/**").hasAuthority(ADMIN)
                        .requestMatchers(HttpMethod.POST, "/api/auth/registro").hasAuthority(ADMIN)
                        .requestMatchers(HttpMethod.GET, "/api/pagos/tarjeta", "/api/pagos/configuracion").hasAuthority(ADMIN)
                        .requestMatchers(HttpMethod.POST, "/api/productos/**", "/api/categorias/**").hasAuthority(ADMIN)
                        .requestMatchers(HttpMethod.PUT, "/api/productos/**", "/api/categorias/**").hasAuthority(ADMIN)
                        .requestMatchers(HttpMethod.DELETE, "/api/productos/**", "/api/categorias/**", "/api/clientes/**").hasAuthority(ADMIN)

                        .anyRequest().authenticated())

                // Sin sesion -> 401
                .exceptionHandling(errores -> errores
                        .authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)))

                // CORRECCION SES-03: se desactiva HTTP Basic, solo se entra por el login
                .httpBasic(basic -> basic.disable())
                .formLogin(form -> form.disable())
                .logout(logout -> logout.disable())

                // CORRECCION CTRL-02 (ADR-0008): limita intentos de login por IP antes
                // de que la peticion llegue al controlador / AuthenticationManager.
                // Va antes de CsrfFilter para contar tambien los intentos sin token CSRF.
                .addFilterBefore(rateLimitLoginFilter(), CsrfFilter.class)

                // JWT (ADR-0017): autentica con la cookie PVTOKEN. Tambien hace lo de SES-04
                // (antes SesionVigenteFilter): si desactivan al usuario o le cambian el rol o
                // la contrasena, su token deja de servir
                .addFilterAfter(new JwtCookieFilter(jwt, usuarios), SecurityContextHolderFilter.class);

        return http.build();
    }

    @Bean
    public RateLimitLoginFilter rateLimitLoginFilter() {
        return new RateLimitLoginFilter();
    }

    // JWT (ADR-0017): firma y valida los tokens con JWT_SECRET (app.jwt-secret). Si falta,
    // es corto o es el valor de ejemplo, el backend no arranca
    @Bean
    public ServicioJwt servicioJwt(@Value("${app.jwt-secret}") String secreto) {
        return new ServicioJwt(secreto, Clock.systemUTC());
    }

    // CORRECCION CRY-03: BCrypt con factor de costo 10 (el valor por defecto de Spring).
    // encode() genera un salt distinto cada vez; matches() lo extrae del hash almacenado.
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public DaoAuthenticationProvider proveedorDeAutenticacion(UsuariosDetailsService detailsService,
                                                              PasswordEncoder passwordEncoder) {
        DaoAuthenticationProvider proveedor = new DaoAuthenticationProvider(detailsService);
        proveedor.setPasswordEncoder(passwordEncoder);
        return proveedor;
    }

    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration configuration) throws Exception {
        return configuration.getAuthenticationManager();
    }
}