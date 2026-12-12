package com.curso.pv.config;

import com.curso.pv.auth.AuthControlador;
import com.curso.pv.auth.AuthServicio;
import com.curso.pv.security.UsuariosDetailsService;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import java.util.Base64;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.allOf;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * JWT (ADR-0017) de punta a punta, con la SecurityConfig real: el login emite el token
 * en una cookie HttpOnly, cada peticion se autentica con el, y el logout lo revoca.
 *
 * ROJO sin la correccion: el login no emitia ninguna cookie PVTOKEN (la identidad iba en
 * la sesion del servidor), asi que todas las pruebas que usan el token fallan.
 */
@WebMvcTest(controllers = AuthControlador.class)
@Import({SecurityConfig.class, CorsConfig.class})
class JwtWebTest {

    private static final String CREDENCIALES = "{\"username\":\"vendedor\",\"password\":\"vendedor\"}";

    // Cada login sale de una IP distinta para no chocar con el limite de 5 intentos por IP
    private static final AtomicInteger SIGUIENTE_IP = new AtomicInteger(1);

    private static RequestPostProcessor ipNueva() {
        return peticion -> {
            peticion.setRemoteAddr("10.88.0." + SIGUIENTE_IP.getAndIncrement());
            return peticion;
        };
    }

    @Autowired
    private MockMvc mvc;

    @MockitoBean
    private UsuariosDetailsService usuariosDetailsService;

    @MockitoBean
    private AuthServicio authServicio;

    private static UserDetails vendedor(String contrasena, String rol, boolean activo) {
        return User.withUsername("vendedor")
                .password(new BCryptPasswordEncoder().encode(contrasena))
                .authorities(rol)
                .disabled(!activo)
                .build();
    }

    @BeforeEach
    void usuarioVendedor() {
        when(usuariosDetailsService.loadUserByUsername("vendedor"))
                .thenReturn(vendedor("vendedor", "ROL_VENDEDOR", true));
    }

    private MockHttpServletResponse login() throws Exception {
        return mvc.perform(post("/api/auth/login").with(csrf()).with(ipNueva())
                        .contentType(MediaType.APPLICATION_JSON).content(CREDENCIALES))
                .andExpect(status().isOk())
                .andReturn().getResponse();
    }

    private Cookie token() throws Exception {
        Cookie cookie = login().getCookie("PVTOKEN");
        assertThat(cookie).as("el login debe emitir la cookie PVTOKEN").isNotNull();
        return cookie;
    }

    @Test
    @DisplayName("El login emite el JWT en una cookie HttpOnly, Secure, SameSite=Strict y Path=/api")
    void loginEmiteCookieSegura() throws Exception {
        MockHttpServletResponse respuesta = login();
        List<String> cookies = respuesta.getHeaders(HttpHeaders.SET_COOKIE);
        String token = respuesta.getCookie("PVTOKEN").getValue();

        assertThat(cookies).anySatisfy(c -> assertThat(c)
                .startsWith("PVTOKEN=ey").contains("HttpOnly", "Secure", "SameSite=Strict", "Path=/api"));
        assertThat(token.split("\\.")).hasSize(3); // header.payload.firma
        // El token solo va en la cookie: nunca en el cuerpo (JavaScript no debe poder leerlo)
        assertThat(respuesta.getContentAsString()).doesNotContain(token).contains("vendedor");
    }

    @Test
    @DisplayName("La identidad ya no se guarda en la sesion del servidor")
    void sinSesionDeServidor() throws Exception {
        var sesion = mvc.perform(post("/api/auth/login").with(csrf()).with(ipNueva())
                        .contentType(MediaType.APPLICATION_JSON).content(CREDENCIALES))
                .andExpect(status().isOk())
                .andReturn().getRequest().getSession(false);

        if (sesion != null) {
            assertThat(sesion.getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY)).isNull();
        }
    }

    @Test
    @DisplayName("Con la cookie se entra; sin ella, 401")
    void cookieAutentica() throws Exception {
        Cookie token = token();

        mvc.perform(get("/api/auth/yo").cookie(token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("vendedor"));
        mvc.perform(get("/api/auth/yo"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("El token en la cabecera Authorization no sirve: solo se acepta la cookie HttpOnly")
    void bearerNoSeAcepta() throws Exception {
        String valor = token().getValue();

        mvc.perform(get("/api/auth/yo").header(HttpHeaders.AUTHORIZATION, "Bearer " + valor))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("Un token con el payload cambiado (rol ADMIN) responde 401 y se borra la cookie")
    void tokenAlteradoNoSirve() throws Exception {
        String[] partes = token().getValue().split("\\.");
        String payload = new String(Base64.getUrlDecoder().decode(partes[1])).replace("ROL_VENDEDOR", "ROL_ADMIN");
        String alterado = partes[0] + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(payload.getBytes())
                + "." + partes[2];

        mvc.perform(get("/api/auth/yo").cookie(new Cookie("PVTOKEN", alterado)))
                .andExpect(status().isUnauthorized())
                .andExpect(header().stringValues(HttpHeaders.SET_COOKIE,
                        hasItem(allOf(containsString("PVTOKEN=;"), containsString("Max-Age=0")))));
    }

    @Test
    @DisplayName("El logout revoca el token: la misma cookie ya no sirve aunque no haya vencido")
    void logoutRevoca() throws Exception {
        Cookie token = token();

        mvc.perform(post("/api/auth/logout").cookie(token).with(csrf()))
                .andExpect(status().isOk())
                .andExpect(header().stringValues(HttpHeaders.SET_COOKIE,
                        hasItem(allOf(containsString("PVTOKEN=;"), containsString("Max-Age=0")))));

        mvc.perform(get("/api/auth/yo").cookie(token))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("Si desactivan al usuario, su token deja de servir (SES-04)")
    void usuarioDesactivado() throws Exception {
        Cookie token = token();
        when(usuariosDetailsService.loadUserByUsername("vendedor"))
                .thenReturn(vendedor("vendedor", "ROL_VENDEDOR", false));

        mvc.perform(get("/api/auth/yo").cookie(token)).andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("Si le cambian el rol, su token deja de servir (SES-04)")
    void rolCambiado() throws Exception {
        Cookie token = token();
        when(usuariosDetailsService.loadUserByUsername("vendedor"))
                .thenReturn(vendedor("vendedor", "ROL_ADMIN", true));

        mvc.perform(get("/api/auth/yo").cookie(token)).andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("Si le cambian la contrasena, su token deja de servir (SES-04)")
    void contrasenaCambiada() throws Exception {
        Cookie token = token();
        when(usuariosDetailsService.loadUserByUsername("vendedor"))
                .thenReturn(vendedor("otraContrasena", "ROL_VENDEDOR", true));

        mvc.perform(get("/api/auth/yo").cookie(token)).andExpect(status().isUnauthorized());
    }
}
