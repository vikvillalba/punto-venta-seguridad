package com.curso.pv.config;

import com.curso.pv.security.UsuariosDetailsService;
import com.curso.pv.usuario.UsuarioControlador;
import com.curso.pv.usuario.UsuarioServicio;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * DATA (ADR-0014): la contrasena nueva ya no viaja en la URL (?password=...), donde queda
 * en el historial del navegador y en los logs de nginx y de proxies.
 *
 * ROJO sin la correccion: el endpoint tomaba @RequestParam password, asi que la primera
 * prueba cambiaba la contrasena (200) en vez de responder 400.
 */
@WebMvcTest(controllers = UsuarioControlador.class)
@Import({SecurityConfig.class, CorsConfig.class})
class CambioPasswordTest {

    private static final RequestPostProcessor ADMIN = user("admin").authorities(() -> "ROL_ADMIN");

    @Autowired
    private MockMvc mvc;

    @MockitoBean
    private UsuariosDetailsService usuariosDetailsService;

    @MockitoBean
    private UsuarioServicio usuarioServicio;

    @Test
    @DisplayName("La contrasena en la URL ya no se acepta")
    void contrasenaEnLaUrlSeRechaza() throws Exception {
        // Sin cuerpo JSON: 400 (o 415 si no hay Content-Type). Lo que importa es que no se cambie
        mvc.perform(post("/api/usuarios/1/password").param("password", "NuevaClave123").with(ADMIN).with(csrf()))
                .andExpect(status().is4xxClientError());

        verify(usuarioServicio, never()).cambiarPassword(anyLong(), anyString());
    }

    @Test
    @DisplayName("La contrasena va en el cuerpo JSON")
    void contrasenaEnElCuerpo() throws Exception {
        mvc.perform(post("/api/usuarios/1/password").with(ADMIN).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"password\":\"NuevaClave123\"}"))
                .andExpect(status().isOk());

        verify(usuarioServicio).cambiarPassword(1L, "NuevaClave123");
    }

    @Test
    @DisplayName("Una contrasena vacia se rechaza")
    void contrasenaVacia() throws Exception {
        mvc.perform(post("/api/usuarios/1/password").with(ADMIN).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"password\":\"\"}"))
                .andExpect(status().isBadRequest());
    }
}
