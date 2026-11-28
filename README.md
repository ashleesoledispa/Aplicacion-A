# RestoAdmin: Sistema A (Gestión de Restaurante)

Proyecto de la materia **Desarrollo de Software Seguro (ISWZ3206)**, Universidad de las Américas (UDLA).

**Integrantes:** Lenín Arévalo, David Carvajal, Roberto Manosalvas, Ashlee Soledispa

## ¿Qué es?

RestoAdmin es la aplicación web interna que usa el personal del restaurante para manejar la operación diaria. Se integra con el **Sistema B (ReservaYa)**, donde los clientes reservan mesa: las reservas confirmadas en ReservaYa se reflejan aquí como mesas en estado **reservada**.

## Funcionalidades

| Módulo   | Qué hace                                                         | Roles                    |
|----------|------------------------------------------------------------------|--------------------------|
| Inicio   | Resumen de mesas, pedidos activos y ventas                       | admin, mesero, cocina    |
| Mesas    | Ver, cambiar estado (libre, ocupada, reservada), crear, eliminar | admin (todo), mesero (estado) |
| Menú     | Crear y eliminar platos, marcar como agotado                     | admin                    |
| Pedidos  | Crear pedidos por mesa y seguir su estado hasta la entrega       | admin, mesero, cocina    |
| Usuarios | Crear y eliminar usuarios del personal con su rol                | admin                    |

Flujo de un pedido: `pendiente → en preparación → listo → entregado` (cocina avanza hasta *listo* y el mesero lo marca como *entregado*).

## Usuarios de prueba

| Usuario | Contraseña  | Rol    |
|---------|-------------|--------|
| admin   | Admin123!   | admin  |
| mesero  | Mesero123!  | mesero |
| cocina  | Cocina123!  | cocina |

## Controles de seguridad implementados

- Contraseñas guardadas como **hash SHA-256 con sal**, nunca en texto plano.
- Política de contraseñas: mínimo 8 caracteres, con mayúscula, minúscula, número y símbolo.
- **Bloqueo de cuenta** por 2 minutos tras 5 intentos fallidos.
- Mensaje de error genérico en el login (no revela si el usuario existe).
- **Sesión con expiración** tras 30 minutos de inactividad.
- **Control de acceso por roles** (mínimo privilegio).
- Validación de entradas y renderizado sin `innerHTML` (protección contra XSS).
- **Content-Security-Policy** y cabeceras de seguridad (`vercel.json`): X-Frame-Options, HSTS, nosniff, Referrer-Policy y Permissions-Policy.

## Alcance de esta versión (Sprint 1)

Este es un prototipo **frontend**: los datos se guardan en el navegador (`localStorage`). Según la planificación:

- **Sprint 2:** backend en Node.js (Express) + PostgreSQL, contraseñas con bcrypt, JWT y **2FA con app Authenticator (TOTP)**.
- **Sprint 3:** API REST de integración con ReservaYa (HTTPS + JWT + API key).
- **Sprint 4:** pruebas de penetración con OWASP ZAP y despliegue final.

## Ejecutar en local

No necesita instalar nada. Abre `index.html` en el navegador o, si prefieres un servidor local:

```bash
npx serve .
```

## Desplegar

1. Sube esta carpeta a un repositorio de GitHub.
2. En [vercel.com](https://vercel.com), elige **Add New → Project** e importa el repositorio.
3. Framework Preset: **Other**. Sin comando de build. Haz clic en **Deploy**.

También funciona en GitHub Pages (Settings → Pages → rama `main`, carpeta `/root`), aunque ahí no se aplican las cabeceras de `vercel.json`.
