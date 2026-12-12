import axios from 'axios'

// withCredentials manda la cookie de sesion PVSESSION. La cookie ya es HttpOnly,
// Secure y SameSite=Strict, y la API esta en el mismo origen (/api)
const cliente = axios.create({
  baseURL: '/api',
  withCredentials: true,
  timeout: 15000,
})

// CORRECCION DATA-01 (ADR-0014): antes cada peticion y respuesta se escribia en la consola
// del navegador, con la contrasena del login, el numero de tarjeta y el CVV del cobro y
// todos los datos que devolvia la API. Cualquier extension o quien abriera DevTools los
// veia. Ya no se registra nada aqui.

export default cliente