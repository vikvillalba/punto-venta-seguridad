package com.curso.pv.usuario;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * CORRECCION DATA (ADR-0014): cuerpo de POST /api/usuarios/{id}/password. Antes la
 * contrasena llegaba como parametro de la URL. Mismo limite que UsuarioRequest (72, el
 * maximo que BCrypt toma en cuenta).
 */
public record CambioPasswordRequest(@NotBlank @Size(max = 72) String password) {
}
