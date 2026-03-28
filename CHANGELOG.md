# Changelog

## v0.1 - 28 de marzo de 2026

Primera versión pública de process-cloak.

### Plataformas soportadas

- **Linux**: script bash con menús whiptail. Método de directorio espejo con
  symlinks a librerías y hardlink/copia del binario con nombre falso. Probado
  en Ubuntu 25.10 con Firefox (deb), Chrome, VLC y VirtualBox.

- **Windows**: script PowerShell con menús interactivos. Método de copia del
  .exe con nombre falso. Probado en Windows 11 con Notepad++ y procesos del
  sistema. Detección automática de apps UWP (Microsoft Store).

### Funcionalidades

- Escaneo automático de procesos activos contra base de datos de 164 aplicaciones
- Camuflaje con nombres que parecen servicios reales del sistema operativo
- Catálogo de 17 categorías para lanzar aplicaciones camufladas desde cero
- Restauración automática al ejecutar de nuevo el script
- Verificación de exposición (qué vería un escáner en este momento)
- Detección de snaps en Linux (no camuflables, aviso al usuario)
- Detección de apps UWP en Windows (no camuflables, aviso al usuario)
- Pool de 50 nombres falsos realistas (25 Linux + 25 Windows)
- Estado persistente en cloak-state.json para restauración entre sesiones

### Base de datos de aplicaciones (apps-db.json)

17 categorías con 164 programas: procesadores de texto, lectores de PDF,
hojas de cálculo, clientes de correo, navegadores web, herramientas de
conversación, cámaras virtuales, exploradores de archivos, reproductores
multimedia, diapositivas, screenshots/grabadores de pantalla, control
remoto, pentesting, editores de código, máquinas virtuales, clientes de
bases de datos y ofimática open source.

### macOS (no incluido)

Se investigó y prototipó una versión para macOS pero no se incluye en
esta versión por las restricciones de seguridad del sistema:

- Hardened Runtime impide ejecutar copias de binarios firmados (SIGKILL)
- Las apps del App Store están protegidas por sandbox
- Solo funciona con un subconjunto de aplicaciones (Chrome, Brave, Telegram)
- Firefox, WhatsApp y otras apps protegidas no se pueden camuflar

Una implementación fiable requeriría ingeniería inversa de los mecanismos
de code signing de cada aplicación.
