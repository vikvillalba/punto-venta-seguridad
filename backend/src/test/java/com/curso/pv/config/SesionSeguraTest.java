package com.curso.pv.config;

import com.curso.pv.auth.AuthControlador;
import com.curso.pv.auth.AuthServicio;
import com.curso.pv.security.UsuariosDetailsService;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// Pruebas de sesiones: fijacion de sesion, id de sesion expuesto, HTTP Basic,
// usuario desactivado y sesiones que se cierran cuando cambia el usuario
@WebMvcTest(controllers = AuthControlador.class)
@Import({SecurityConfig.class, CorsConfig.class})
class SesionSeguraTest {

    private static final String ID_DEL_ATACANTE = "id-plantado-por-el-atacante";
    private static final String CREDENCIALES = "{\"username\":\"vendedor\",\"password\":\"vendedor\"}";

    // Cada login sale de una IP distinta para no chocar con el limite de 5 intentos por IP
    private static final AtomicInteger SIGUIENTE_IP = new AtomicInteger(1);

    private static RequestPostProcessor ipNueva() {
        return peticion -> {
            peticion.setRemoteAddr("10.77.0." + SIGUIENTE_IP.getAndIncrement());
            return peticion;
        };
    }

    @Autowired
    private MockMvc mvc;

    @MockitoBean
    private UsuariosDetailsService usuariosDetailsService;

    @MockitoBean
    private AuthServicio authServicio;

    // Arma un usuario "vendedor" como lo regresaria la base
    private static UserDetails vendedor(String contrasena, String rol, boolean activo) {
        return User.withUsername("vendedor")
                .password(new BCryptPasswordEncoder().encode(contrasena))
                .authorities(rol)
                .disabled(!activo)
                .build();
    }

    // Usuario de prueba "vendedor" con contrasena "vendedor"
    @BeforeEach
    void usuarioVendedor() {
        when(usuariosDetailsService.loadUserByUsername("vendedor"))
                .thenReturn(vendedor("vendedor", "ROL_VENDEDOR", true));
    }

    // Hace login y regresa la cookie con el JWT. JWT (ADR-0017): la identidad ya no se
    // guarda en la sesion del servidor, viaja en la cookie HttpOnly PVTOKEN
    private Cookie iniciarSesion() throws Exception {
        return mvc.perform(post("/api/auth/login").with(csrf()).with(ipNueva())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(CREDENCIALES))
                .andExpect(status().isOk())
                .andReturn().getResponse().getCookie("PVTOKEN");
    }

    // Al hacer login el id de la sesion debe cambiar
    @Test
    void loginRenuevaElIdDeSesion() throws Exception {
        // Sesion con un id que el atacante ya conoce
        MockHttpSession sesion = new MockHttpSession(null, ID_DEL_ATACANTE);
        sesion.setAttribute("carrito", "se conserva");

        mvc.perform(post("/api/auth/login").session(sesion).with(csrf()).with(ipNueva())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(CREDENCIALES))
                .andExpect(status().isOk())
                // JWT (ADR-0017): el usuario queda logueado con la cookie PVTOKEN
                .andExpect(cookie().exists("PVTOKEN"));

        // El id cambio y el carrito sigue; la identidad ya no se guarda en la sesion
        assertThat(sesion.getId()).isNotEqualTo(ID_DEL_ATACANTE);
        assertThat(sesion.getAttribute("carrito")).isEqualTo("se conserva");
        assertThat(sesion.getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY)).isNull();
    }

    // El login no debe regresar el sessionId
    @Test
    void loginNoDevuelveElIdDeSesion() throws Exception {
        mvc.perform(post("/api/auth/login").with(csrf()).with(ipNueva())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(CREDENCIALES))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("vendedor"))
                .andExpect(jsonPath("$.sessionId").doesNotExist());
    }

    // El endpoint /fijar-sesion ya no debe existir
    @Test
    void fijarSesionYaNoExiste() throws Exception {
        int codigo = mvc.perform(post("/api/auth/fijar-sesion").param("sessionId", ID_DEL_ATACANTE)
                        .with(user("vendedor").authorities(() -> "ROL_VENDEDOR")).with(csrf()))
                .andReturn().getResponse().getStatus();
        assertThat(codigo).isIn(404, 405);
    }

    // El endpoint /sesion ya no debe existir
    @Test
    void infoDeSesionYaNoExiste() throws Exception {
        String cuerpo = mvc.perform(get("/api/auth/sesion")
                        .with(user("vendedor").authorities(() -> "ROL_VENDEDOR")))
                .andExpect(status().isNotFound())
                .andReturn().getResponse().getContentAsString();
        assertThat(cuerpo).doesNotContain("sessionId");
    }

    // Con HTTP Basic ya no se puede entrar
    @Test
    void httpBasicNoAutentica() throws Exception {
        String basic = "Basic " + Base64.getEncoder()
                .encodeToString("vendedor:vendedor".getBytes(StandardCharsets.UTF_8));

        mvc.perform(get("/api/auth/yo").header(HttpHeaders.AUTHORIZATION, basic))
                .andExpect(status().isUnauthorized());
    }

    // Un usuario desactivado no puede iniciar sesion
    @Test
    void usuarioDesactivadoNoIniciaSesion() throws Exception {
        when(usuariosDetailsService.loadUserByUsername("vendedor"))
                .thenReturn(vendedor("vendedor", "ROL_VENDEDOR", false));

        mvc.perform(post("/api/auth/login").with(csrf()).with(ipNueva())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(CREDENCIALES))
                .andExpect(status().isUnauthorized());
    }

    // Si nada cambia, la sesion sigue funcionando
    @Test
    void sesionSigueSiNadaCambia() throws Exception {
        Cookie token = iniciarSesion();

        mvc.perform(get("/api/auth/yo").cookie(token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("vendedor"));
    }

    // Si desactivan al usuario, su sesion abierta se cierra
    @Test
    void sesionSeCierraSiDesactivanAlUsuario() throws Exception {
        Cookie token = iniciarSesion();
        when(usuariosDetailsService.loadUserByUsername("vendedor"))
                .thenReturn(vendedor("vendedor", "ROL_VENDEDOR", false));

        mvc.perform(get("/api/auth/yo").cookie(token))
                .andExpect(status().isUnauthorized());
        // JWT (ADR-0017): ya no hay sesion que invalidar; el token deja de servir (401)
    }

    // Si le cambian el rol, su sesion abierta se cierra
    @Test
    void sesionSeCierraSiCambiaElRol() throws Exception {
        Cookie token = iniciarSesion();
        when(usuariosDetailsService.loadUserByUsername("vendedor"))
                .thenReturn(vendedor("vendedor", "ROL_ADMIN", true));

        mvc.perform(get("/api/auth/yo").cookie(token))
                .andExpect(status().isUnauthorized());
        // JWT (ADR-0017): ya no hay sesion que invalidar; el token deja de servir (401)
    }

    // Si le cambian la contrasena, su sesion abierta se cierra
    @Test
    void sesionSeCierraSiCambiaLaContrasena() throws Exception {
        Cookie token = iniciarSesion();
        when(usuariosDetailsService.loadUserByUsername("vendedor"))
                .thenReturn(vendedor("otraContrasena", "ROL_VENDEDOR", true));

        mvc.perform(get("/api/auth/yo").cookie(token))
                .andExpect(status().isUnauthorized());
        // JWT (ADR-0017): ya no hay sesion que invalidar; el token deja de servir (401)
    }

    // Con una sesion vieja que ya no sirve, el login sigue funcionando
    @Test
    void loginFuncionaConSesionViejaQueYaNoSirve() throws Exception {
        Cookie token = iniciarSesion();
        when(usuariosDetailsService.loadUserByUsername("vendedor"))
                .thenReturn(vendedor("vendedor", "ROL_ADMIN", true));

        mvc.perform(post("/api/auth/login").cookie(token).with(csrf()).with(ipNueva())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(CREDENCIALES))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("vendedor"));
    }
}