package com.curso.pv.config;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * DATA-04, 4.5 y CRY-02 (ADR-0014): application.yml no debe volver a abrir fugas que
 * no pasan por el codigo Java: la pagina /error de Spring, el actuator y los logs de SQL.
 *
 * Lee el archivo como texto (Maven corre las pruebas desde backend/), asi que no
 * necesita levantar Spring ni la base de datos.
 *
 * ROJO sin la correccion: include-stacktrace: always, include-message: always,
 * include-exception: true y org.hibernate.SQL: DEBUG.
 */
class PropiedadesSinFugasTest {

    private static String yml;

    @BeforeAll
    static void leer() throws Exception {
        yml = Files.readString(Path.of("src/main/resources/application.yml")).replace("\r", "");
    }

    @Test
    @DisplayName("La pagina de error de Spring no incluye stack trace, mensaje ni excepcion")
    void errorSinDetalles() {
        assertThat(yml)
                .contains("include-stacktrace: never")
                .contains("include-message: never")
                .contains("include-exception: false")
                .doesNotContain("include-stacktrace: always");
    }

    @Test
    @DisplayName("Actuator solo expone health, sin detalles ni variables de entorno")
    void actuatorMinimo() {
        assertThat(yml)
                .containsPattern("include:\\s*health\\s*\\n")
                .contains("show-details: never")
                .doesNotContainPattern("include:\\s*\"\\*\"");
    }

    @Test
    @DisplayName("Hibernate no escribe en el log las consultas SQL (con valores concatenados)")
    void sinSqlEnElLog() {
        assertThat(yml).doesNotContainPattern("org\\.hibernate\\.SQL:\\s*(DEBUG|TRACE)");
        assertThat(yml).doesNotContainPattern("org\\.hibernate\\.orm\\.jdbc\\.bind:\\s*TRACE");
        // show-sql escribe en la consola sin importar el nivel de logging
        assertThat(yml).doesNotContainPattern("show-sql:\\s*true");
    }
}
