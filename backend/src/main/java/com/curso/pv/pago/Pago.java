package com.curso.pv.pago;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.math.BigDecimal;
import java.time.LocalDateTime;

@Entity
@Table(name = "pagos")
public class Pago {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "venta_id", nullable = false)
    private Long ventaId;

    @Column(name = "metodo", nullable = false)
    private String metodo = "TARJETA";

    @Column(name = "titular")
    private String titular;

    // CORRECCION CRY-01: aqui se guarda el PAN cifrado (CifradorTarjeta), nunca en claro
    @Column(name = "numero_tarjeta")
    private String numeroTarjeta;

    // CORRECCION CRY-01: los ultimos 4 digitos, para mostrar "**** 1111" sin descifrar
    @Column(name = "pan_ultimos4")
    private String panUltimos4;

    // CORRECCION CRY-02: se quito el campo cvv. El CVV nunca se guarda

    @Column(name = "fecha_vencimiento")
    private String fechaVencimiento;

    @Column(name = "monto", nullable = false)
    private BigDecimal monto = BigDecimal.ZERO;

    @Column(name = "estado", nullable = false)
    private String estado = "APROBADO";

    @Column(name = "referencia")
    private String referencia;

    @Column(name = "procesado_en")
    private LocalDateTime procesadoEn = LocalDateTime.now();

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public Long getVentaId() {
        return ventaId;
    }

    public void setVentaId(Long ventaId) {
        this.ventaId = ventaId;
    }

    public String getMetodo() {
        return metodo;
    }

    public void setMetodo(String metodo) {
        this.metodo = metodo;
    }

    public String getTitular() {
        return titular;
    }

    public void setTitular(String titular) {
        this.titular = titular;
    }

    public String getNumeroTarjeta() {
        return numeroTarjeta;
    }

    public void setNumeroTarjeta(String numeroTarjeta) {
        this.numeroTarjeta = numeroTarjeta;
    }

    public String getPanUltimos4() {
        return panUltimos4;
    }

    public void setPanUltimos4(String panUltimos4) {
        this.panUltimos4 = panUltimos4;
    }

    public String getFechaVencimiento() {
        return fechaVencimiento;
    }

    public void setFechaVencimiento(String fechaVencimiento) {
        this.fechaVencimiento = fechaVencimiento;
    }

    public BigDecimal getMonto() {
        return monto;
    }

    public void setMonto(BigDecimal monto) {
        this.monto = monto;
    }

    public String getEstado() {
        return estado;
    }

    public void setEstado(String estado) {
        this.estado = estado;
    }

    public String getReferencia() {
        return referencia;
    }

    public void setReferencia(String referencia) {
        this.referencia = referencia;
    }

    public LocalDateTime getProcesadoEn() {
        return procesadoEn;
    }

    public void setProcesadoEn(LocalDateTime procesadoEn) {
        this.procesadoEn = procesadoEn;
    }
}