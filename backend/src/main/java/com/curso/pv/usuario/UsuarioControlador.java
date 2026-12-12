package com.curso.pv.usuario;

import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/usuarios")
// RBAC: todo este controlador es solo para ADMIN (regla en SecurityConfig)
public class UsuarioControlador {

    private final UsuarioServicio servicio;

    public UsuarioControlador(UsuarioServicio servicio) {
        this.servicio = servicio;
    }

    @GetMapping
    public List<UsuarioDTO> listar() {
        return servicio.listar();
    }

    @GetMapping("/buscar")
    public List<?> buscar(@RequestParam String texto) {
        // VULNERABILIDAD (SQLi): fuera del alcance de este fix
        return servicio.buscar(texto);
    }

    @GetMapping("/{id}")
    public UsuarioDTO obtener(@PathVariable Long id) {
        return servicio.obtener(id);
    }

    @PostMapping
    public UsuarioDTO crear(@Valid @RequestBody UsuarioRequest datos) {
        return servicio.crear(datos);
    }

    @PutMapping("/{id}")
    public UsuarioDTO actualizar(@PathVariable Long id, @Valid @RequestBody UsuarioRequest datos) {
        return servicio.actualizar(id, datos);
    }

    @DeleteMapping("/{id}")
    public void eliminar(@PathVariable Long id) {
        servicio.eliminar(id);
    }

    @PostMapping("/{id}/password")
    public void cambiarPassword(@PathVariable Long id, @Valid @RequestBody CambioPasswordRequest datos) {
        // CORRECCION DATA (ADR-0014): antes la contrasena viajaba en la URL (?password=...) y
        // quedaba en el historial del navegador y en los logs de nginx y de proxies. Ahora va
        // en el cuerpo JSON, validada.
        servicio.cambiarPassword(id, datos.password());
    }
}