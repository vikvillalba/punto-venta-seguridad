package com.curso.pv.config;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api")
public class ConfiguracionControlador {

    private final ConfiguracionRepositorio repositorio;
    private final ConfiguracionConsultasInseguras consultas;

    public ConfiguracionControlador(ConfiguracionRepositorio repositorio,
                                    ConfiguracionConsultasInseguras consultas) {
        this.repositorio = repositorio;
        this.consultas = consultas;
    }

    // CORRECCION DATA-02 (ADR-0014): las claves de la pasarela, el secreto JWT y la
    // contrasena del correo salen enmascaradas (ConfiguracionDTO); el resto, tal cual
    @GetMapping("/configuracion")
    public List<ConfiguracionDTO> listar() {
        return repositorio.findAll().stream().map(ConfiguracionDTO::de).toList();
    }

    // VULNERABILIDAD (SQLi): el filtro se concatena en la consulta nativa
    @GetMapping("/configuracion/categoria/{categoria}")
    // CORRECCION DATA-02 (ADR-0014): mismo enmascarado; la SQLi es de otra familia
    public List<ConfiguracionDTO> porCategoria(@PathVariable String categoria) {
        return consultas.porCategoria(categoria).stream()
                .filter(Configuracion.class::isInstance)
                .map(Configuracion.class::cast)
                .map(ConfiguracionDTO::de)
                .toList();
    }

    // CORRECCION DATA-02 (ADR-0014): antes devolvia todas las variables de entorno (con
    // DB_APP_PASSWORD, JWT_SECRET, PAGADORA_SECRET...), la cadena de conexion con usuario
    // y contrasena, rutas y usuario del sistema, y la tabla configuracion en claro. Ahora
    // solo responde si el backend esta arriba; para algo mas, los logs del servidor.
    @GetMapping("/diagnostico")
    public Map<String, Object> diagnostico() {
        Map<String, Object> info = new HashMap<>();
        info.put("estado", "UP");
        info.put("horaServidor", LocalDateTime.now().toString());
        info.put("parametrosConfigurados", repositorio.count());
        return info;
    }

    // CORRECCION DATA-02 (ADR-0014): se elimino GET /api/configuracion/variables, que
    // devolvia las variables de entorno del contenedor (todos los secretos de .env)
}