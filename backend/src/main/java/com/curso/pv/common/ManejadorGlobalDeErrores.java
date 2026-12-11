package com.curso.pv.common;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.AuthenticationException;
import org.springframework.web.ErrorResponse;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.server.ResponseStatusException;

import java.util.Map;
import java.util.UUID;

// CORRECCION DATA-04 (ADR-0014): antes devolvia el stack trace, la clase y el mensaje de
// la excepcion (con SQL, rutas y nombres internos) y respondia 200. Ahora cada error sale
// con su codigo HTTP y un mensaje generico; el detalle solo va al log del servidor.
@RestControllerAdvice
public class ManejadorGlobalDeErrores {

    private static final Logger log = LoggerFactory.getLogger(ManejadorGlobalDeErrores.class);

    // @Valid fallo -> 400
    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<Map<String, Object>> validacion(MethodArgumentNotValidException excepcion) {
        return ResponseEntity.badRequest().body(Map.of("error", "Datos invalidos"));
    }

    // 403 / 404 / 400 / 409 lanzados a proposito desde los servicios
    @ExceptionHandler(ResponseStatusException.class)
    public ResponseEntity<Map<String, Object>> estado(ResponseStatusException excepcion) {
        String razon = excepcion.getReason() != null ? excepcion.getReason() : "Error";
        return ResponseEntity.status(excepcion.getStatusCode()).body(Map.of("error", razon));
    }

    // Login rechazado (contrasena incorrecta o usuario inexistente) -> 401 con un mensaje
    // generico. Antes caia en el manejador de abajo y salia como 200: el frontend lo
    // tomaba como sesion iniciada aunque el backend hubiera rechazado la contrasena.
    @ExceptionHandler(AuthenticationException.class)
    public ResponseEntity<Map<String, Object>> autenticacion(AuthenticationException excepcion) {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "Credenciales invalidas"));
    }

    // JSON mal formado o un id que no es numero (/api/ventas/abc) -> 400, no 500
    @ExceptionHandler({HttpMessageNotReadableException.class, MethodArgumentTypeMismatchException.class})
    public ResponseEntity<Map<String, Object>> peticionInvalida(Exception excepcion) {
        return ResponseEntity.badRequest().body(Map.of("error", "Datos invalidos"));
    }

    // Por si una regla de seguridad se evalua dentro del controlador: 403, no 500
    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<Map<String, Object>> accesoDenegado(AccessDeniedException excepcion) {
        return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of("error", "Acceso denegado"));
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, Object>> manejar(Exception excepcion) {
        // Errores propios de Spring MVC (ruta inexistente 404, metodo no permitido 405,
        // parametro faltante 400...): se respeta su codigo, con un mensaje generico
        if (excepcion instanceof ErrorResponse conCodigo) {
            HttpStatusCode codigo = conCodigo.getStatusCode();
            String mensaje = codigo.value() == 404 ? "No encontrado" : "Peticion invalida";
            return ResponseEntity.status(codigo).body(Map.of("error", mensaje));
        }
        // Cualquier otro error: 500. El cliente recibe un id para reportarlo; el stack
        // trace completo queda en el log con ese mismo id.
        String id = UUID.randomUUID().toString().substring(0, 8);
        log.error("Error no controlado [{}]", id, excepcion);
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(Map.of("error", "Error interno", "id", id));
    }
}