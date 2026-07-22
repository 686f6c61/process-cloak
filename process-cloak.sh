#!/usr/bin/env bash
#
# process-cloak.sh - Camuflaje de procesos para Linux
# Herramienta defensiva de ciberseguridad v0.1
#
# Cambia el nombre de los procesos en ejecución para dificultar
# su identificación por software de escaneo de procesos.
#
# Uso: chmod +x process-cloak.sh && ./process-cloak.sh
# Dependencias: jq, whiptail
#

# ============================================================
#  Configuración
# ============================================================

VERSION="0.1"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CLOAK_DIR="$HOME/.process-cloak"
BIN_DIR="$CLOAK_DIR/bin"
STATE_FILE="$CLOAK_DIR/cloak-state.json"
APPS_DB="$SCRIPT_DIR/apps-db.json"
FAKE_NAMES_DB="$SCRIPT_DIR/fake-names.json"

# Procesos del sistema que nunca se deben tocar
BLACKLIST="explorer.exe|Finder|systemd|init|bash|zsh|sh|login|sshd|gdm|lightdm|Xorg|Xwayland|gnome-shell|kwin|plasmashell|pipewire|pulseaudio|dbus-daemon"

# ============================================================
#  Funciones auxiliares
# ============================================================

check_deps() {
    local missing=()
    command -v jq &>/dev/null    || missing+=("jq")
    command -v whiptail &>/dev/null || missing+=("whiptail")
    command -v file &>/dev/null  || missing+=("file")
    command -v xxd &>/dev/null   || missing+=("xxd")
    command -v shuf &>/dev/null  || missing+=("shuf")
    command -v pgrep &>/dev/null || missing+=("pgrep")

    if [ ${#missing[@]} -gt 0 ]; then
        echo "[!] Faltan dependencias: ${missing[*]}"
        echo "    Instalar con: sudo apt install ${missing[*]}"
        exit 1
    fi
    [ ! -f "$APPS_DB" ]       && echo "[!] No se encuentra $APPS_DB"       && exit 1
    [ ! -f "$FAKE_NAMES_DB" ] && echo "[!] No se encuentra $FAKE_NAMES_DB" && exit 1
}

init_dirs() {
    mkdir -p "$BIN_DIR"
    if [ -f "$STATE_FILE" ] && ! jq empty "$STATE_FILE" 2>/dev/null; then
        # Estado corrupto: guardarlo aparte y recrearlo vacío
        mv "$STATE_FILE" "$STATE_FILE.corrupt.$(date +%s)"
        echo '[]' > "$STATE_FILE"
    fi
    [ ! -f "$STATE_FILE" ] && echo '[]' > "$STATE_FILE"
}

# Guardar estado de forma atómica (temp + mv dentro de $CLOAK_DIR)
save_state() {
    local tmp
    tmp=$(mktemp "$CLOAK_DIR/.cloak-state.XXXXXX") || return 1
    cat > "$tmp"
    mv "$tmp" "$STATE_FILE"
}

# Limpiar entradas de estado cuyos procesos ya no existen
cleanup_stale() {
    local count
    count=$(jq 'length' "$STATE_FILE" 2>/dev/null || echo 0)
    [ "$count" -eq 0 ] && return

    local stale=()
    for i in $(seq 0 $((count - 1))); do
        local pid fake
        pid=$(jq -r ".[$i].new_pid" "$STATE_FILE")
        fake=$(jq -r ".[$i].fake_name" "$STATE_FILE")
        local short_fake="${fake:0:15}"
        local is_stale=0
        if ! kill -0 "$pid" 2>/dev/null; then
            # El proceso ya no existe
            is_stale=1
        elif [ "$(cat /proc/$pid/comm 2>/dev/null)" != "$short_fake" ]; then
            # PID vivo pero reutilizado por otro proceso
            is_stale=1
        fi
        if [ "$is_stale" -eq 1 ]; then
            stale+=("$i")
            rm -rf "$CLOAK_DIR/lib/$fake" 2>/dev/null
            rm -f "$BIN_DIR/$fake" 2>/dev/null
        fi
    done

    # Borrar de mayor a menor para no desplazar índices
    for i in $(printf '%s\n' "${stale[@]}" | sort -rn); do
        local tmp
        tmp=$(jq "del(.[$i])" "$STATE_FILE")
        echo "$tmp" | save_state
    done
}

# Mapa de aliases: nombre_en_json -> binarios reales posibles
# El nombre en el JSON (campo linux) es lo que aparece en ps (comm),
# pero el binario real puede tener otro nombre en el sistema de ficheros.
declare -A BIN_ALIASES=(
    ["chrome"]="google-chrome google-chrome-stable chromium chromium-browser"
    ["brave"]="brave-browser brave-browser-stable"
    ["gedit"]="gnome-text-editor gedit"
    ["firefox"]="firefox-esr firefox"
    ["firefox-esr"]="firefox firefox-esr"
    ["code"]="code code-oss"
    ["telegram-deskto"]="telegram-desktop"
    ["teams"]="teams-for-linux teams"
    ["discord"]="Discord discord"
    ["spotify"]="spotify"
    ["vlc"]="vlc"
    ["obs"]="obs obs-studio"
    ["soffice.bin"]="soffice libreoffice"
    ["soffice"]="soffice libreoffice"
)

# Buscar el binario real de un proceso
# Primero intenta which con el nombre directo, luego con aliases
find_binary() {
    local proc_name="$1"

    # Intento 1: nombre directo
    local path
    path=$(which "$proc_name" 2>/dev/null)
    [ -n "$path" ] && echo "$path" && return 0

    # Intento 2: aliases conocidos
    local aliases="${BIN_ALIASES[$proc_name]:-}"
    if [ -n "$aliases" ]; then
        for alias in $aliases; do
            path=$(which "$alias" 2>/dev/null)
            [ -n "$path" ] && echo "$path" && return 0
        done
    fi

    # Intento 3: buscar en rutas comunes
    local common_paths=(
        "/usr/bin"
        "/usr/local/bin"
        "/snap/bin"
        "/usr/lib/$proc_name/$proc_name"
        "/opt/$proc_name/$proc_name"
    )
    for dir in "${common_paths[@]}"; do
        [ -x "$dir/$proc_name" ] && echo "$dir/$proc_name" && return 0
    done

    return 1
}

# Buscar un binario ELF no-snap para un proceso dado.
# Prioridad: ELF .deb/apt > ELF en /opt > snap (último recurso).
# Devuelve la ruta del ELF o vacío si solo hay snap.
resolve_real_binary() {
    local pid="$1"
    local comm="$2"
    local base_name="${comm%%.*}"

    # Paso 1: buscar ELF .deb en rutas del sistema (SIEMPRE, aunque el proceso sea snap)
    local deb_candidates=(
        "/usr/lib/$comm/$comm"
        "/usr/lib/$base_name/$base_name"
        "/usr/lib/$base_name/${base_name}-bin"
        "/opt/$comm/$comm"
    )
    # Añadir rutas específicas solo si coinciden con el proceso
    case "$comm" in
        chrome)           deb_candidates+=("/opt/google/chrome/chrome") ;;
        VirtualBox)       deb_candidates+=("/usr/lib/virtualbox/VirtualBox") ;;
        thunderbird)      deb_candidates+=("/usr/lib/thunderbird/thunderbird") ;;
        brave)            deb_candidates+=("/opt/brave.com/brave/brave") ;;
        code)             deb_candidates+=("/usr/share/code/code") ;;
        telegram-deskto)  deb_candidates+=("/opt/telegram-desktop/telegram-desktop" "/usr/bin/telegram-desktop") ;;
    esac
    for candidate in "${deb_candidates[@]}"; do
        if [ -f "$candidate" ] && file "$candidate" 2>/dev/null | grep -q "ELF"; then
            # Verificar que NO es snap
            if ! echo "$candidate" | grep -q "/snap/"; then
                echo "$candidate"
                return 0
            fi
        fi
    done

    # Paso 2: resolver desde which/aliases (puede ser un wrapper .sh)
    local bin_path
    bin_path=$(find_binary "$comm")
    if [ -n "$bin_path" ]; then
        bin_path=$(readlink -f "$bin_path" 2>/dev/null || echo "$bin_path")

        # Si es un script, buscar ELF en el mismo directorio
        if file "$bin_path" 2>/dev/null | grep -qi "script\|text"; then
            local script_dir
            script_dir=$(dirname "$bin_path")
            local search_names=("$base_name" "${base_name}-bin" "$comm")
            for name in "${search_names[@]}"; do
                if [ -f "$script_dir/$name" ] && file "$script_dir/$name" 2>/dev/null | grep -q "ELF"; then
                    if ! echo "$script_dir/$name" | grep -q "/snap/"; then
                        echo "$script_dir/$name"
                        return 0
                    fi
                fi
            done
        elif file "$bin_path" 2>/dev/null | grep -q "ELF"; then
            # Es ELF directamente, descartar snap y el propio binario de snap
            if ! echo "$bin_path" | grep -q "/snap/" && [ "$bin_path" != "/usr/bin/snap" ]; then
                echo "$bin_path"
                return 0
            fi
        fi
    fi

    # Paso 3: si hay proceso corriendo, usar /proc/PID/exe
    if [ -n "$pid" ] && [ -d "/proc/$pid" ]; then
        local exe
        exe=$(readlink -f "/proc/$pid/exe" 2>/dev/null)
        if [ -n "$exe" ] && [ -f "$exe" ] && file "$exe" 2>/dev/null | grep -q "ELF"; then
            if ! echo "$exe" | grep -q "/snap/"; then
                echo "$exe"
                return 0
            fi
            # Es snap: devolver vacío (se marcará como no camuflable)
            return 1
        fi
    fi

    return 1
}

# Determinar si un binario es copiable (ELF) o necesita wrapper (script/snap)
is_copyable_binary() {
    local bin_path="$1"
    # Es copiable si es ELF y no está dentro de /snap/ (los snaps necesitan su entorno)
    if file "$bin_path" 2>/dev/null | grep -q "ELF"; then
        if echo "$bin_path" | grep -q "/snap/"; then
            return 1  # Snap ELF: no copiar, necesita entorno snap
        fi
        return 0  # ELF normal: se puede copiar
    fi
    return 1  # Script: no copiar
}

# Generar nombre falso realista a partir de fake-names.json
generate_fake_name() {
    local suffix
    suffix=$(head -c 4 /dev/urandom | xxd -p | cut -c1-4)
    local prefix
    prefix=$(jq -r '.linux.prefixes[]' "$FAKE_NAMES_DB" | shuf -n 1)
    echo "${prefix}_${suffix}"
}

# Número de procesos camuflados activos
active_cloak_count() {
    jq 'length' "$STATE_FILE" 2>/dev/null || echo 0
}

# ============================================================
#  Whiptail helpers
# ============================================================

wt_msg() {
    whiptail --title "$1" --msgbox "$2" 22 76
}

wt_yesno() {
    whiptail --title "$1" --yesno "$2" 15 76
    return $?
}

wt_menu() {
    local title="$1"; shift
    local text="$1";  shift
    whiptail --title "$title" --menu "$text" --notags 22 78 12 "$@" 3>&1 1>&2 2>&3
}

wt_checklist() {
    local title="$1"; shift
    local text="$1";  shift
    whiptail --title "$title" --checklist "$text" --notags 22 78 12 "$@" 3>&1 1>&2 2>&3
}

# ============================================================
#  Escaneo de procesos
# ============================================================

# Escanea procesos activos y cruza con apps-db.json
# Genera un fichero temporal con formato TSV:
#   PID \t COMM \t PROGRAM \t CATEGORY \t BIN_PATH
#
# Optimizado: primero obtiene lista única de comm, luego cruza con grep
# en lugar de doble bucle (rendimiento O(n) en vez de O(n*m))
scan_processes() {
    local outfile="$1"
    > "$outfile"

    # Nombres de proceso únicos activos
    local ps_comms
    ps_comms=$(mktemp)
    ps -eo comm= | sort -u > "$ps_comms"

    # Entradas Linux del catálogo: PROC_NAME \t PROGRAM \t CATEGORY
    local db_tmp
    db_tmp=$(mktemp)
    jq -r '
        .[] |
        .categoryName as $c |
        .programs[] |
        .programName as $p |
        .linux[] |
        "\(.)\t\($p)\t\($c)"
    ' "$APPS_DB" > "$db_tmp"

    # Cruzar: por cada entrada del catálogo, buscar coincidencia en procesos activos
    while IFS=$'\t' read -r proc_name prog_name cat_name; do
        [ -z "$proc_name" ] && continue

        # Truncar a 15 chars (límite de /proc/PID/comm)
        local local_name="${proc_name:0:15}"

        # Buscar coincidencia case-insensitive en la lista de procesos
        local match
        match=$(grep -ix "$local_name" "$ps_comms" | head -1)
        [ -z "$match" ] && continue

        # Comprobar blacklist
        echo "$match" | grep -qiE "^($BLACKLIST)$" && continue

        # Evitar duplicados por nombre
        grep -q "$match" "$outfile" 2>/dev/null && continue

        # Obtener PID y ruta del binario
        local pid
        pid=$(ps -eo pid=,comm= | awk -v c="$match" '$2 == c {print $1; exit}')
        local bin_path=""
        [ -n "$pid" ] && [ -d "/proc/$pid" ] && bin_path=$(readlink -f "/proc/$pid/exe" 2>/dev/null)

        # Detectar si es snap (afecta al método de camuflaje)
        local is_snap="no"
        [ -n "$bin_path" ] && echo "$bin_path" | grep -q "/snap/" && is_snap="snap"

        printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$pid" "$match" "$prog_name" "$cat_name" "$bin_path" "$is_snap" >> "$outfile"
    done < "$db_tmp"

    rm -f "$ps_comms" "$db_tmp"
}

# ============================================================
#  Camuflar un proceso
# ============================================================

cloak_process() {
    local pid="$1"
    local comm="$2"
    local bin_path="$3"
    local fake_name="$4"
    local program="$5"
    local category="$6"

    # Resolver el binario real (solo devuelve ELF no-snap)
    bin_path=$(resolve_real_binary "$pid" "$comm")
    if [ -z "$bin_path" ] || [ ! -f "$bin_path" ]; then
        return 2  # No se encontró ELF no-snap (probablemente solo snap)
    fi

    # Verificar que el PID sigue siendo el proceso esperado (evitar PID reuse)
    if [ "$(cat /proc/$pid/comm 2>/dev/null)" != "${comm:0:15}" ]; then
        return 1
    fi

    # Capturar argv y cwd originales ANTES de matar el proceso
    local orig_args=()
    mapfile -d '' orig_args < "/proc/$pid/cmdline" 2>/dev/null
    local orig_cwd
    orig_cwd=$(readlink "/proc/$pid/cwd" 2>/dev/null)

    local cloak_bin=""
    local method="mirror"

    # Método espejo: crear directorio con symlinks a libs + hardlink/copia del binario
    local bin_dir
    bin_dir=$(dirname "$bin_path")
    local fake_dir="$CLOAK_DIR/lib/$fake_name"
    mkdir -p "$fake_dir"

    local real_bin_name
    real_bin_name=$(basename "$bin_path")

    # El binario: hardlink (si mismo FS) o copia
    if ! ln "$bin_path" "$fake_dir/$fake_name" 2>/dev/null; then
        cp "$bin_path" "$fake_dir/$fake_name" 2>/dev/null
    fi
    chmod +x "$fake_dir/$fake_name" 2>/dev/null

    # Symlinks del resto del directorio solo si tiene 300 entradas o menos
    # (evita crear espejos de directorios enormes como /usr/bin)
    local entry_count
    entry_count=$(ls -A1 "$bin_dir" 2>/dev/null | wc -l)
    if [ "$entry_count" -le 300 ]; then
        for f in "$bin_dir"/*; do
            local base
            base=$(basename "$f")
            [ "$base" = "$real_bin_name" ] && continue
            ln -sf "$f" "$fake_dir/$base" 2>/dev/null
        done
    fi

    cloak_bin="$fake_dir/$fake_name"

    if [ ! -x "$cloak_bin" ]; then
        rm -rf "$fake_dir" 2>/dev/null
        return 1
    fi

    # Matar proceso original
    kill "$pid" 2>/dev/null
    sleep 1
    kill -0 "$pid" 2>/dev/null && kill -9 "$pid" 2>/dev/null && sleep 1

    # Lanzar versión camuflada con los argumentos y cwd originales
    if [ ${#orig_args[@]} -gt 0 ] && [ -n "$orig_cwd" ] && [ -r "$orig_cwd" ]; then
        ( cd "$orig_cwd" 2>/dev/null && exec nohup "$cloak_bin" "${orig_args[@]:1}" &>/dev/null ) &
    elif [ ${#orig_args[@]} -gt 0 ]; then
        nohup "$cloak_bin" "${orig_args[@]:1}" &>/dev/null &
    else
        nohup "$cloak_bin" &>/dev/null &
    fi
    local launch_pid=$!
    sleep 2

    # Buscar PID real (algunos procesos hacen fork y cambian de PID)
    # comm truncado a 15 chars para pgrep
    local new_pid
    local short_fake="${fake_name:0:15}"
    new_pid=$(pgrep -x "$short_fake" 2>/dev/null | head -1)
    [ -z "$new_pid" ] && new_pid=$(pgrep -f "$fake_dir/$fake_name" 2>/dev/null | grep -v "$$" | head -1)
    [ -z "$new_pid" ] && new_pid="$launch_pid"

    # Verificar que está vivo
    if ! kill -0 "$new_pid" 2>/dev/null; then
        # Relanzar el binario original para no dejar al usuario sin su app
        if [ ${#orig_args[@]} -gt 0 ] && [ -n "$orig_cwd" ] && [ -r "$orig_cwd" ]; then
            ( cd "$orig_cwd" 2>/dev/null && exec nohup "$bin_path" "${orig_args[@]:1}" &>/dev/null ) &
        elif [ ${#orig_args[@]} -gt 0 ]; then
            nohup "$bin_path" "${orig_args[@]:1}" &>/dev/null &
        else
            nohup "$bin_path" &>/dev/null &
        fi
        rm -rf "$fake_dir" 2>/dev/null
        return 1
    fi

    # Guardar estado (incluye los argumentos originales para la restauración)
    local ts
    ts=$(date '+%Y-%m-%d %H:%M:%S')
    local args_json="[]"
    if [ ${#orig_args[@]} -gt 1 ]; then
        args_json=$(printf '%s\n' "${orig_args[@]:1}" | jq -R . | jq -cs .)
    fi
    local state
    state=$(cat "$STATE_FILE")
    state=$(echo "$state" | jq \
        --arg oc "$comm" \
        --arg fn "$fake_name" \
        --argjson op "$pid" \
        --argjson np "$new_pid" \
        --arg bp "$bin_path" \
        --arg mt "$method" \
        --arg pr "$program" \
        --arg ca "$category" \
        --arg ts "$ts" \
        --argjson ar "$args_json" \
        '. + [{
            original_comm: $oc,
            fake_name: $fn,
            original_pid: $op,
            new_pid: $np,
            bin_path: $bp,
            method: $mt,
            program: $pr,
            category: $ca,
            timestamp: $ts,
            args: $ar
        }]')
    echo "$state" | save_state
    return 0
}

# ============================================================
#  Restaurar un proceso
# ============================================================

restore_process() {
    local index="$1"

    local entry
    entry=$(jq ".[$index]" "$STATE_FILE")
    local new_pid fake_name bin_path orig_comm
    new_pid=$(echo "$entry"   | jq -r '.new_pid')
    fake_name=$(echo "$entry" | jq -r '.fake_name')
    bin_path=$(echo "$entry"  | jq -r '.bin_path')
    orig_comm=$(echo "$entry" | jq -r '.original_comm')

    # Matar proceso camuflado (solo si el PID no fue reutilizado por otro proceso)
    if kill -0 "$new_pid" 2>/dev/null && [ "$(cat /proc/$new_pid/comm 2>/dev/null)" = "${fake_name:0:15}" ]; then
        kill "$new_pid" 2>/dev/null
        sleep 1
        kill -0 "$new_pid" 2>/dev/null && kill -9 "$new_pid" 2>/dev/null && sleep 1
    fi

    # Borrar directorio espejo y/o binario camuflado
    rm -rf "$CLOAK_DIR/lib/$fake_name" 2>/dev/null
    rm -f "$BIN_DIR/$fake_name" 2>/dev/null

    # Relanzar con nombre original y sus argumentos (si se guardaron)
    if [ -f "$bin_path" ]; then
        local -a rest_args=()
        mapfile -t rest_args < <(echo "$entry" | jq -r '.args[]? // empty' 2>/dev/null)
        nohup "$bin_path" "${rest_args[@]}" &>/dev/null &
        disown 2>/dev/null
    fi

    # Borrar del estado
    local state
    state=$(jq "del(.[$index])" "$STATE_FILE")
    echo "$state" | save_state
    return 0
}

# ============================================================
#  Menú: escanear y camuflar (Modo A)
# ============================================================

menu_scan_cloak() {
    local scan_file
    scan_file=$(mktemp)
    scan_processes "$scan_file"

    local total
    total=$(wc -l < "$scan_file" | tr -d ' ')

    if [ "$total" -eq 0 ]; then
        if wt_yesno "process-cloak v$VERSION" \
            "No se han detectado procesos conocidos expuestos.\nTodo limpio.\n\n¿Deseas lanzar una aplicación camuflada\ndesde el catálogo?"; then
            rm -f "$scan_file"
            menu_catalog
            return
        fi
        rm -f "$scan_file"
        return
    fi

    # Construir mensaje de alerta
    local snaps=0 normals=0
    while IFS=$'\t' read -r pid comm prog cat bin_path is_snap; do
        [ "$is_snap" = "snap" ] && ((snaps++)) || ((normals++))
    done < "$scan_file"

    local msg="Se han detectado $total procesos que un escáner podría identificar:\n\n"
    while IFS=$'\t' read -r pid comm prog cat bin_path is_snap; do
        local tag=""
        [ "$is_snap" = "snap" ] && tag=" [snap]"
        msg+="  PID $pid  $comm  ($cat)$tag\n"
    done < "$scan_file"

    if [ "$snaps" -gt 0 ]; then
        msg+="\nNota: los procesos [snap] no se pueden camuflar.\n"
        msg+="Instala la versión .deb para poder camuflarlos.\n"
    fi
    msg+="\nAviso: las apps seleccionadas se cerrarán y se relanzarán.\n"
    msg+="Guarda tu trabajo antes de continuar.\n"
    msg+="\n¿Qué deseas hacer?"

    local choice
    choice=$(wt_menu "process-cloak v$VERSION - Alerta" "$msg" \
        "all"    "Camuflar TODOS los procesos detectados" \
        "select" "Elegir cuáles camuflar" \
        "cancel" "No hacer nada, volver al menú")

    if [ $? -ne 0 ] || [ "$choice" = "cancel" ]; then
        rm -f "$scan_file"
        return
    fi

    if [ "$choice" = "all" ]; then
        do_cloak_all "$scan_file"
    elif [ "$choice" = "select" ]; then
        do_cloak_select "$scan_file"
    fi

    rm -f "$scan_file"
}

do_cloak_all() {
    local scan_file="$1"
    local results="" ok=0 fail=0

    while IFS=$'\t' read -r pid comm prog cat bin_path is_snap; do
        local fake
        fake=$(generate_fake_name)
        cloak_process "$pid" "$comm" "$bin_path" "$fake" "$prog" "$cat"
        local ret=$?
        if [ $ret -eq 0 ]; then
            results+="  $comm -> $fake  [OK]\n"
            ((ok++))
        elif [ $ret -eq 2 ]; then
            results+="  $comm  [SNAP - no camuflable]\n"
            ((fail++))
        else
            results+="  $comm  [ERROR]\n"
            ((fail++))
        fi
    done < "$scan_file"

    local msg="Resultado del camuflaje:\n\n$results\n"
    msg+="Correctos: $ok | Errores: $fail\n\n"
    msg+="Cuando termines, vuelve a ejecutar este script\npara restaurar los nombres originales."
    wt_msg "process-cloak v$VERSION - Resultado" "$msg"
}

do_cloak_select() {
    local scan_file="$1"

    # Construir checklist
    local items=()
    local idx=0
    while IFS=$'\t' read -r pid comm prog cat bin_path is_snap; do
        local tag=""
        [ "$is_snap" = "snap" ] && tag=" [snap:parcial]"
        items+=("$idx" "$comm - $cat (PID $pid)$tag" "ON")
        ((idx++))
    done < "$scan_file"

    local selected
    selected=$(wt_checklist "process-cloak v$VERSION" \
        "Selecciona los procesos a camuflar:" "${items[@]}")
    [ $? -ne 0 ] && return

    local results="" ok=0 fail=0

    for sel in $selected; do
        sel=$(echo "$sel" | tr -d '"')

        # Leer línea correspondiente del fichero
        local line
        line=$(sed -n "$((sel + 1))p" "$scan_file")
        local pid comm prog cat bin_path is_snap
        IFS=$'\t' read -r pid comm prog cat bin_path is_snap <<< "$line"

        local fake
        fake=$(generate_fake_name)
        cloak_process "$pid" "$comm" "$bin_path" "$fake" "$prog" "$cat"
        local ret=$?
        if [ $ret -eq 0 ]; then
            results+="  $comm -> $fake  [OK]\n"
            ((ok++))
        elif [ $ret -eq 2 ]; then
            results+="  $comm  [SNAP - no camuflable]\n"
            ((fail++))
        else
            results+="  $comm  [ERROR]\n"
            ((fail++))
        fi
    done

    local msg="Resultado del camuflaje:\n\n$results\n"
    msg+="Correctos: $ok | Errores: $fail\n\n"
    msg+="Cuando termines, vuelve a ejecutar este script\npara restaurar los nombres originales."
    wt_msg "process-cloak v$VERSION - Resultado" "$msg"
}

# ============================================================
#  Menú: restaurar (Modo A)
# ============================================================

menu_restore() {
    local count
    count=$(active_cloak_count)

    if [ "$count" -eq 0 ]; then
        wt_msg "process-cloak v$VERSION" "No hay procesos camuflados en este momento."
        return
    fi

    local msg="Se encontraron $count procesos camuflados:\n\n"
    for i in $(seq 0 $((count - 1))); do
        local orig fake pid
        orig=$(jq -r ".[$i].original_comm" "$STATE_FILE")
        fake=$(jq -r ".[$i].fake_name" "$STATE_FILE")
        pid=$(jq -r ".[$i].new_pid" "$STATE_FILE")
        local running="activo"
        kill -0 "$pid" 2>/dev/null || running="parado"
        msg+="  $orig -> $fake (PID $pid) [$running]\n"
    done
    msg+="\n¿Qué deseas hacer?"

    local choice
    choice=$(wt_menu "process-cloak v$VERSION - Restaurar" "$msg" \
        "all"    "Restaurar TODOS al nombre original" \
        "select" "Elegir cuáles restaurar" \
        "keep"   "Mantener camuflaje y volver")

    if [ $? -ne 0 ] || [ "$choice" = "keep" ]; then
        return
    fi

    if [ "$choice" = "all" ]; then
        do_restore_all
    elif [ "$choice" = "select" ]; then
        do_restore_select
    fi
}

do_restore_all() {
    local count
    count=$(active_cloak_count)
    local results=""

    # Restaurar de mayor a menor índice
    for i in $(seq $((count - 1)) -1 0); do
        local orig fake
        orig=$(jq -r ".[$i].original_comm" "$STATE_FILE")
        fake=$(jq -r ".[$i].fake_name" "$STATE_FILE")
        if restore_process "$i"; then
            results+="  $fake -> $orig  [OK]\n"
        else
            results+="  $fake -> $orig  [ERROR]\n"
        fi
    done

    wt_msg "process-cloak v$VERSION - Restaurados" \
        "Resultado:\n\n$results\nTodos los procesos restaurados."
}

do_restore_select() {
    local count
    count=$(active_cloak_count)
    local items=()

    for i in $(seq 0 $((count - 1))); do
        local orig fake
        orig=$(jq -r ".[$i].original_comm" "$STATE_FILE")
        fake=$(jq -r ".[$i].fake_name" "$STATE_FILE")
        items+=("$i" "$orig (ahora: $fake)" "ON")
    done

    local selected
    selected=$(wt_checklist "process-cloak v$VERSION" \
        "Selecciona los procesos a restaurar:" "${items[@]}")
    [ $? -ne 0 ] && return

    # Ordenar de mayor a menor
    local sorted
    sorted=$(echo "$selected" | tr ' ' '\n' | tr -d '"' | sort -rn)

    local results=""
    for idx in $sorted; do
        local orig fake
        orig=$(jq -r ".[$idx].original_comm" "$STATE_FILE")
        fake=$(jq -r ".[$idx].fake_name" "$STATE_FILE")
        if restore_process "$idx"; then
            results+="  $fake -> $orig  [OK]\n"
        else
            results+="  $fake -> $orig  [ERROR]\n"
        fi
    done

    wt_msg "process-cloak v$VERSION - Restaurados" "Resultado:\n\n$results"
}

# ============================================================
#  Menú: lanzar desde catálogo (Modo B)
# ============================================================

menu_catalog() {
    # Categorías con al menos una app Linux
    local cat_items=()
    while IFS=$'\t' read -r cid cname ccount; do
        [ -z "$cid" ] && continue
        cat_items+=("$cid" "$cname ($ccount apps)")
    done < <(jq -r '
        .[] |
        select((.programs | map(select(.linux | length > 0)) | length) > 0) |
        "\(.idCategory)\t\(.categoryName)\t\(.programs | map(select(.linux | length > 0)) | length)"
    ' "$APPS_DB")

    if [ ${#cat_items[@]} -eq 0 ]; then
        wt_msg "process-cloak v$VERSION" "No hay aplicaciones Linux disponibles en el catálogo."
        return
    fi

    local cat_id
    cat_id=$(wt_menu "process-cloak v$VERSION - Catálogo" \
        "Selecciona una categoría:" "${cat_items[@]}")
    [ $? -ne 0 ] && return

    # Apps de la categoría seleccionada
    # Para cada programa, probar TODOS los nombres linux[] y usar el primero disponible
    local app_items=()
    while IFS=$'\t' read -r all_procs prog_name; do
        [ -z "$all_procs" ] && continue
        # all_procs tiene los nombres separados por |
        local found_proc="" installed=""
        IFS='|' read -ra proc_list <<< "$all_procs"
        for p in "${proc_list[@]}"; do
            if resolve_real_binary "" "$p" &>/dev/null; then
                found_proc="$p"
                installed=" [instalado]"
                break
            elif find_binary "$p" &>/dev/null; then
                found_proc="$p"
                installed=" [solo snap]"
            fi
        done
        [ -z "$found_proc" ] && found_proc="${proc_list[0]}"
        app_items+=("$found_proc" "$prog_name ($found_proc)$installed")
    done < <(jq -r --argjson cid "$cat_id" '
        .[] | select(.idCategory == $cid) |
        .programs[] | select(.linux | length > 0) |
        "\(.linux | join("|"))\t\(.programName)"
    ' "$APPS_DB")

    local sel_proc
    sel_proc=$(wt_menu "process-cloak v$VERSION - Aplicaciones" \
        "Selecciona la aplicación a lanzar camuflada:" "${app_items[@]}")
    [ $? -ne 0 ] && menu_catalog && return

    # Buscar binario (con aliases)
    local bin_path
    bin_path=$(find_binary "$sel_proc")

    if [ -z "$bin_path" ]; then
        wt_msg "process-cloak v$VERSION" \
            "No se encontró el binario '$sel_proc' en el sistema.\n\n¿Está instalado?"
        return
    fi

    # Obtener nombres para el estado
    local prog_name cat_name
    prog_name=$(jq -r --argjson cid "$cat_id" --arg proc "$sel_proc" '
        .[] | select(.idCategory == $cid) |
        .programs[] | select(.linux[] == $proc) | .programName
    ' "$APPS_DB" | head -1)
    cat_name=$(jq -r --argjson cid "$cat_id" '
        .[] | select(.idCategory == $cid) | .categoryName
    ' "$APPS_DB")

    local fake_name
    fake_name=$(generate_fake_name)

    if ! wt_yesno "process-cloak v$VERSION - Lanzar camuflado" \
        "Aplicación:      $prog_name\nBinario real:    $bin_path\nSe lanzará como: $fake_name\n\n¿Lanzar ahora?"; then
        return
    fi

    # Resolver binario real (solo ELF no-snap)
    bin_path=$(resolve_real_binary "" "$sel_proc")
    if [ -z "$bin_path" ] || [ ! -f "$bin_path" ]; then
        wt_msg "process-cloak v$VERSION" \
            "$prog_name solo está disponible como snap en este sistema.\n\nLos procesos snap no se pueden camuflar\nporque ejecutan dentro de un sandbox aislado.\n\nSolución: instala la versión .deb del programa\ny vuelve a ejecutar este script."
        return
    fi

    # Método espejo: directorio con symlinks + hardlink/copia del binario
    local bin_dir
    bin_dir=$(dirname "$bin_path")
    local fake_dir="$CLOAK_DIR/lib/$fake_name"
    mkdir -p "$fake_dir"

    local real_bin_name
    real_bin_name=$(basename "$bin_path")

    # El binario: hardlink (si mismo FS) o copia
    if ! ln "$bin_path" "$fake_dir/$fake_name" 2>/dev/null; then
        cp "$bin_path" "$fake_dir/$fake_name" 2>/dev/null
    fi
    chmod +x "$fake_dir/$fake_name" 2>/dev/null

    # Symlinks del resto del directorio solo si tiene 300 entradas o menos
    # (evita crear espejos de directorios enormes como /usr/bin)
    local entry_count
    entry_count=$(ls -A1 "$bin_dir" 2>/dev/null | wc -l)
    if [ "$entry_count" -le 300 ]; then
        for f in "$bin_dir"/*; do
            local base
            base=$(basename "$f")
            [ "$base" = "$real_bin_name" ] && continue
            ln -sf "$f" "$fake_dir/$base" 2>/dev/null
        done
    fi

    local cloak_bin="$fake_dir/$fake_name"
    local method="mirror"

    if [ ! -x "$cloak_bin" ]; then
        rm -rf "$fake_dir" 2>/dev/null
        wt_msg "process-cloak v$VERSION" \
            "Error: no se pudo preparar el camuflaje para $prog_name."
        return
    fi

    # Lanzar
    nohup "$cloak_bin" &>/dev/null &
    local launch_pid=$!
    sleep 2

    local new_pid
    new_pid=$(pgrep -x "${fake_name:0:15}" 2>/dev/null | head -1)
    [ -z "$new_pid" ] && new_pid=$(pgrep -f "$CLOAK_DIR/lib/$fake_name/$fake_name" 2>/dev/null | head -1)
    [ -z "$new_pid" ] && new_pid="$launch_pid"

    if kill -0 "$new_pid" 2>/dev/null; then
        # Guardar estado
        local ts
        ts=$(date '+%Y-%m-%d %H:%M:%S')
        local state
        state=$(cat "$STATE_FILE")
        state=$(echo "$state" | jq \
            --arg oc "$sel_proc" \
            --arg fn "$fake_name" \
            --argjson op 0 \
            --argjson np "$new_pid" \
            --arg bp "$bin_path" \
            --arg mt "$method" \
            --arg pr "$prog_name" \
            --arg ca "$cat_name" \
            --arg ts "$ts" \
            '. + [{
                original_comm: $oc,
                fake_name: $fn,
                original_pid: $op,
                new_pid: $np,
                bin_path: $bp,
                method: $mt,
                program: $pr,
                category: $ca,
                timestamp: $ts
            }]')
        echo "$state" | save_state

        wt_msg "process-cloak v$VERSION" \
            "$prog_name lanzado como $fake_name\nPID: $new_pid\n\nPara restaurar, ejecuta de nuevo este script."
    else
        rm -rf "$fake_dir" 2>/dev/null
        wt_msg "process-cloak v$VERSION" \
            "Error: no se pudo lanzar $prog_name camuflado.\nEl programa podría necesitar dependencias adicionales\no no tiene versión .deb instalada."
    fi
}

# ============================================================
#  Menú: ver estado
# ============================================================

menu_status() {
    local count
    count=$(active_cloak_count)

    if [ "$count" -eq 0 ]; then
        wt_msg "process-cloak v$VERSION - Estado" "No hay procesos camuflados en este momento."
        return
    fi

    local msg="Procesos camuflados activos: $count\n\n"

    for i in $(seq 0 $((count - 1))); do
        local orig fake pid method ts
        orig=$(jq -r ".[$i].original_comm" "$STATE_FILE")
        fake=$(jq -r ".[$i].fake_name" "$STATE_FILE")
        pid=$(jq -r ".[$i].new_pid" "$STATE_FILE")
        method=$(jq -r ".[$i].method" "$STATE_FILE")
        ts=$(jq -r ".[$i].timestamp" "$STATE_FILE")

        local status="activo"
        kill -0 "$pid" 2>/dev/null || status="PARADO"

        msg+="  $orig -> $fake\n"
        msg+="    PID: $pid | Método: $method | Estado: $status\n"
        msg+="    Desde: $ts\n\n"
    done

    wt_msg "process-cloak v$VERSION - Estado" "$msg"
}

# ============================================================
#  Menú: verificar exposición
# ============================================================

menu_verify() {
    local scan_file
    scan_file=$(mktemp)
    scan_processes "$scan_file"

    local exposed
    exposed=$(wc -l < "$scan_file" | tr -d ' ')
    local cloaked
    cloaked=$(active_cloak_count)

    local msg="Resultado del análisis de exposición:\n\n"

    if [ "$exposed" -eq 0 ] && [ "$cloaked" -eq 0 ]; then
        msg+="No se ha detectado ningún proceso conocido.\n\n"
        msg+="Un escáner NO encontraría nada en este equipo."
    else
        if [ "$exposed" -gt 0 ]; then
            msg+="[!] EXPUESTOS ($exposed) - un escáner los detectaría:\n\n"
            while IFS=$'\t' read -r pid comm prog cat bin_path is_snap; do
                local tag=""
                [ "$is_snap" = "snap" ] && tag=" [snap]"
                msg+="    $comm (PID $pid) - $cat$tag\n"
            done < "$scan_file"
            msg+="\n"
        fi

        if [ "$cloaked" -gt 0 ]; then
            msg+="[OK] CAMUFLADOS ($cloaked) - un escáner NO los vería:\n\n"
            for i in $(seq 0 $((cloaked - 1))); do
                local orig fake
                orig=$(jq -r ".[$i].original_comm" "$STATE_FILE")
                fake=$(jq -r ".[$i].fake_name" "$STATE_FILE")
                msg+="    $orig (aparece como $fake)\n"
            done
            msg+="\n"
        fi

        if [ "$exposed" -eq 0 ] && [ "$cloaked" -gt 0 ]; then
            msg+="Todos los procesos conocidos están camuflados.\nUn escáner NO detectaría nada."
        fi
    fi

    wt_msg "process-cloak v$VERSION - Verificación" "$msg"
    rm -f "$scan_file"
}

# ============================================================
#  Menú principal
# ============================================================

main_menu() {
    while true; do
        local active
        active=$(active_cloak_count)
        local subtitle=""
        [ "$active" -gt 0 ] && subtitle=" [$active camuflados]"

        local choice
        choice=$(wt_menu "process-cloak v$VERSION$subtitle" \
            "Herramienta defensiva de camuflaje de procesos.\nSelecciona una opción:" \
            "scan"    "Escanear y camuflar procesos expuestos" \
            "restore" "Restaurar procesos camuflados" \
            "catalog" "Lanzar aplicación camuflada (catálogo)" \
            "status"  "Ver estado actual" \
            "verify"  "Verificar exposición (qué ve un escáner)" \
            "exit"    "Salir")

        [ $? -ne 0 ] && break

        case "$choice" in
            scan)    menu_scan_cloak ;;
            restore) menu_restore ;;
            catalog) menu_catalog ;;
            status)  menu_status ;;
            verify)  menu_verify ;;
            exit)    break ;;
        esac
    done
}

# ============================================================
#  Punto de entrada
# ============================================================

check_deps
init_dirs
cleanup_stale
main_menu
