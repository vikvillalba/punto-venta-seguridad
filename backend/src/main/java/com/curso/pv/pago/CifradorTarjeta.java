package com.curso.pv.pago;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;

// CORRECCION CRY-01: cifra el numero de tarjeta (PAN) antes de guardarlo en la base.
// Usa AES-256-GCM: cifra y ademas detecta si alguien modifico el dato guardado.
// La clave viene de PAN_CIFRADO_CLAVE (.env), nunca del codigo.
@Component
public class CifradorTarjeta {

    private static final String ALGORITMO = "AES/GCM/NoPadding";
    private static final int BYTES_IV = 12;
    private static final int BITS_TAG = 128;

    private final SecretKeySpec clave;
    private final SecureRandom aleatorio = new SecureRandom();

    public CifradorTarjeta(@Value("${app.cifrado.pan-clave}") String claveBase64) {
        // Si falta la clave o no mide 32 bytes, la app no arranca (mejor que guardar en claro)
        byte[] bytes;
        try {
            bytes = Base64.getDecoder().decode(claveBase64 == null ? "" : claveBase64.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("PAN_CIFRADO_CLAVE no es base64 valido");
        }
        if (bytes.length != 32) {
            throw new IllegalStateException("PAN_CIFRADO_CLAVE debe ser de 32 bytes (openssl rand -base64 32)");
        }
        this.clave = new SecretKeySpec(bytes, "AES");
    }

    // Cifra el PAN. Cada vez sale distinto porque usa un IV aleatorio
    public String cifrar(String pan) {
        if (pan == null || pan.isBlank()) {
            return null;
        }
        try {
            byte[] iv = new byte[BYTES_IV];
            aleatorio.nextBytes(iv);
            Cipher cifrador = Cipher.getInstance(ALGORITMO);
            cifrador.init(Cipher.ENCRYPT_MODE, clave, new GCMParameterSpec(BITS_TAG, iv));
            byte[] cifrado = cifrador.doFinal(pan.getBytes(StandardCharsets.UTF_8));
            // Se guarda el IV junto al cifrado: IV (12 bytes) + cifrado + tag
            byte[] todo = ByteBuffer.allocate(iv.length + cifrado.length).put(iv).put(cifrado).array();
            return Base64.getEncoder().encodeToString(todo);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("No se pudo cifrar la tarjeta", e);
        }
    }

    // Descifra el PAN. Solo se usa en el servidor, nunca se manda al cliente
    public String descifrar(String guardado) {
        if (guardado == null || guardado.isBlank()) {
            return null;
        }
        try {
            byte[] todo = Base64.getDecoder().decode(guardado);
            ByteBuffer buffer = ByteBuffer.wrap(todo);
            byte[] iv = new byte[BYTES_IV];
            buffer.get(iv);
            byte[] cifrado = new byte[buffer.remaining()];
            buffer.get(cifrado);
            Cipher cifrador = Cipher.getInstance(ALGORITMO);
            cifrador.init(Cipher.DECRYPT_MODE, clave, new GCMParameterSpec(BITS_TAG, iv));
            return new String(cifrador.doFinal(cifrado), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException | java.nio.BufferUnderflowException | GeneralSecurityException e) {
            // Dato alterado, de otra clave o que no esta cifrado: no se devuelve nada
            return null;
        }
    }
}