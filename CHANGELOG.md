# Changelog

## v0.1.1 - 22 de julio de 2026

Correcciones de seguridad y robustez tras auditoría de código.

### Linux (process-cloak.sh)

- Preserva los argumentos y el directorio de trabajo originales al camuflar
  y al restaurar (antes se perdían)
- Verifica /proc/PID/comm antes de matar cualquier proceso (camuflar,
  restaurar y limpieza de estado): un PID reutilizado ya no puede provocar
  la muerte de un proceso inocente
- Si el lanzamiento del clon falla, relanza la aplicación original
- Eliminado el fallback `sudo ln` (pedía contraseña a mitad de operación);
  hardlink con fallback a copia simple
- El método espejo solo enlaza el directorio del binario si tiene 300
  entradas o menos (evita espejar todo /usr/bin)
- Corregida la detección del nuevo PID en el modo catálogo (pgrep con
  nombre truncado a 15 caracteres y ruta correcta)
- Escritura atómica del estado (temp + rename) y recuperación ante JSON
  corrupto (copia .corrupt.<timestamp>)
- Aviso de que las apps se cerrarán y relanzarán antes de camuflar
- check_deps verifica también file, xxd, shuf y pgrep

### Windows (process-cloak.ps1)

- Los argumentos del proceso se capturan antes de matarlo (antes se
  consultaban después del kill y siempre se perdían)
- Si el kill del original falla, se aborta el camuflaje sin lanzar la copia
  (evita instancias duplicadas)
- Si el lanzamiento del clon falla tras matar el original, se relanza el
  original con sus argumentos
- La copia se lanza con el WorkingDirectory del exe original
- En restauración se verifica que el PID sigue siendo el proceso camuflado
  (comparando la ruta de imagen) antes de matar; un PID reutilizado ya no
  mata procesos inocentes
- Si el kill falla al restaurar, se conserva la entrada de estado y no se
  relanza el original
- Eliminado el fallback `where.exe` (podía ejecutar binarios plantados en
  el PATH)
- Validación de nombres falsos (regex) antes de usarlos en rutas
- Escritura atómica del estado y copia de seguridad ante JSON corrupto
- Protección contra excepción al consultar HasExited con UseShellExecute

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
