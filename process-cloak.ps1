# =============================================================================
# process-cloak.ps1 - Camuflaje de procesos para Windows
# Herramienta defensiva de ciberseguridad v0.1
#
# Cambia el nombre de los procesos en ejecucion para dificultar
# su identificacion por software de escaneo de procesos.
#
# Metodo: copia el .exe con un nombre falso y lo relanza.
# En el Administrador de tareas, tasklist, wmic, etc., aparece
# el nombre falso en lugar del original.
#
# Uso: powershell -ExecutionPolicy Bypass -File process-cloak.ps1
# =============================================================================

$ErrorActionPreference = "Stop"

# ============================================================
#  Configuracion
# ============================================================

$VERSION = "0.1"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$CloakDir = Join-Path $env:USERPROFILE ".process-cloak"
$StateFile = Join-Path $CloakDir "cloak-state.json"
$AppsDB = Join-Path $ScriptDir "apps-db.json"
$FakeNamesDB = Join-Path $ScriptDir "fake-names.json"

# Procesos del sistema que nunca se deben tocar
$Blacklist = @(
    "explorer", "System", "Idle", "svchost", "csrss", "wininit",
    "winlogon", "lsass", "services", "smss", "dwm", "conhost",
    "cmd", "powershell", "pwsh", "taskmgr", "RuntimeBroker",
    "dllhost", "SearchIndexer", "WmiPrvSE", "spoolsv", "sihost",
    "taskhostw", "ctfmon", "fontdrvhost", "SecurityHealthSystray",
    "smartscreen", "CompPkgSrv", "TextInputHost", "MsMpEng",
    "NisSrv", "WUDFHost", "dasHost", "lsaiso", "Registry"
)

# ============================================================
#  Funciones auxiliares
# ============================================================

function Test-Dependencies {
    if (-not (Test-Path $AppsDB)) {
        Write-Host "[!] No se encuentra $AppsDB" -ForegroundColor Red
        exit 1
    }
    if (-not (Test-Path $FakeNamesDB)) {
        Write-Host "[!] No se encuentra $FakeNamesDB" -ForegroundColor Red
        exit 1
    }
}

function Initialize-Directories {
    if (-not (Test-Path $CloakDir)) {
        New-Item -ItemType Directory -Path $CloakDir -Force | Out-Null
    }
    if (-not (Test-Path $StateFile)) {
        "[]" | Set-Content -Path $StateFile -Encoding UTF8
    }
}

function Get-StateData {
    $raw = Get-Content $StateFile -Raw -Encoding UTF8
    if ([string]::IsNullOrWhiteSpace($raw)) { return @() }
    try {
        $data = $raw | ConvertFrom-Json -ErrorAction Stop
    } catch {
        # JSON corrupto: conservar copia para diagnostico en vez de
        # devolver un estado vacio que huerfanice los procesos camuflados
        $corruptFile = "$StateFile.corrupt.$(Get-Date -Format 'yyyyMMddHHmmss')"
        try {
            Move-Item -Path $StateFile -Destination $corruptFile -Force
            Write-Host "[!] El archivo de estado estaba corrupto; se guardo como $corruptFile" -ForegroundColor Red
        } catch {}
        return @()
    }
    if ($null -eq $data) { return @() }
    # ConvertFrom-Json devuelve un solo objeto si hay 1 entrada; forzar array
    if ($data -isnot [array]) { return @($data) }
    return $data
}

function Save-StateData {
    param([array]$State)
    if ($State.Count -eq 0) {
        $json = "[]"
    } else {
        $json = $State | ConvertTo-Json -Depth 10
    }
    # Escritura atomica: escribir en un temp del mismo directorio y mover
    $tmpFile = "$StateFile.tmp"
    $json | Set-Content -Path $tmpFile -Encoding UTF8
    Move-Item -Path $tmpFile -Destination $StateFile -Force
}

function Get-ActiveCloakCount {
    return (Get-StateData).Count
}

# Limpiar entradas de estado cuyos procesos ya no existen
function Remove-StaleEntries {
    $state = Get-StateData
    if ($state.Count -eq 0) { return }

    $alive = @()
    foreach ($entry in $state) {
        $procId = $entry.new_pid
        $stillRunning = $false
        try {
            $proc = Get-Process -Id $procId -ErrorAction SilentlyContinue
            if ($null -ne $proc) { $stillRunning = $true }
        } catch {}

        if ($stillRunning) {
            $alive += $entry
        } else {
            # Limpiar el archivo copiado (solo si el nombre es seguro para rutas)
            if (Test-FakeName $entry.fake_name) {
                $fakePath = Join-Path $CloakDir "$($entry.fake_name).exe"
                if (Test-Path $fakePath) {
                    Remove-Item $fakePath -Force -ErrorAction SilentlyContinue
                }
            }
        }
    }
    Save-StateData -State $alive
}

# Validar que un nombre falso sea seguro para usar en rutas (anti path traversal)
function Test-FakeName {
    param([string]$Name)
    return (-not [string]::IsNullOrEmpty($Name)) -and ($Name -match '^[A-Za-z0-9_.\-]+$')
}

# Generar nombre falso realista a partir de fake-names.json
function New-FakeName {
    $fakeDb = Get-Content $FakeNamesDB -Raw | ConvertFrom-Json
    $prefixes = $fakeDb.win32.prefixes
    # Reintentar hasta obtener un nombre valido para usar en rutas
    for ($i = 0; $i -lt 10; $i++) {
        $prefix = $prefixes | Get-Random
        $suffix = -join ((1..4) | ForEach-Object { '{0:x}' -f (Get-Random -Maximum 16) })
        $name = "${prefix}_${suffix}"
        if (Test-FakeName $name) { return $name }
    }
    throw "No se pudo generar un nombre falso valido"
}

# ============================================================
#  Interfaz - Menus numerados (estilo vm-spoofer)
# ============================================================

function Show-Banner {
    Clear-Host
    Write-Host "================================================" -ForegroundColor Cyan
    Write-Host "  process-cloak v$VERSION - Camuflaje de procesos" -ForegroundColor Cyan
    Write-Host "================================================" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  Herramienta defensiva de ciberseguridad."
    Write-Host "  Cambia los nombres de proceso visibles para"
    Write-Host "  dificultar la deteccion por escaneo de procesos."
    Write-Host ""
}

function Show-Menu {
    param(
        [string]$Title,
        [string]$Prompt,
        [array]$Options  # Array de @{ Key; Label }
    )
    Write-Host ""
    Write-Host "--- $Title ---" -ForegroundColor Yellow
    if (-not [string]::IsNullOrEmpty($Prompt)) {
        Write-Host $Prompt
    }
    Write-Host ""
    for ($i = 0; $i -lt $Options.Count; $i++) {
        Write-Host "  [$($i+1)] $($Options[$i].Label)"
    }
    Write-Host ""
    do {
        $choice = Read-Host "Elige una opcion (1-$($Options.Count))"
        try { $idx = [int]$choice - 1 } catch { $idx = -1 }
    } while ($idx -lt 0 -or $idx -ge $Options.Count)
    return $Options[$idx]
}

function Show-Message {
    param(
        [string]$Title,
        [string]$Message,
        [string]$Color = "White"
    )
    Write-Host ""
    Write-Host "--- $Title ---" -ForegroundColor Yellow
    Write-Host $Message -ForegroundColor $Color
    Write-Host ""
    Read-Host "Pulsa Enter para continuar"
}

function Read-YesNo {
    param([string]$Prompt)
    Write-Host ""
    Write-Host $Prompt -ForegroundColor Yellow
    do {
        $resp = (Read-Host "(s/n)").ToLower()
    } while ($resp -ne "s" -and $resp -ne "n")
    return ($resp -eq "s")
}

# ============================================================
#  Resolucion de rutas de ejecutables
# ============================================================

# Dado un nombre de proceso (sin .exe), buscar la ruta real del .exe
# Prioridades: proceso en ejecucion > rutas conocidas > busqueda en disco
function Find-ExePath {
    param(
        [string]$ProcessName,
        [string]$ExeFileName = ""
    )

    # Si tenemos el nombre del .exe del catalogo, usarlo
    if ([string]::IsNullOrEmpty($ExeFileName)) {
        $ExeFileName = "$ProcessName.exe"
    }
    $baseName = [System.IO.Path]::GetFileNameWithoutExtension($ExeFileName)

    # Intento 1: obtener ruta desde un proceso en ejecucion
    # Descartar rutas UWP (WindowsApps) porque no se pueden copiar
    try {
        $procs = Get-Process -Name $baseName -ErrorAction SilentlyContinue
        if ($null -ne $procs) {
            $p = if ($procs -is [array]) { $procs[0] } else { $procs }
            if ($null -ne $p.Path -and (Test-Path $p.Path)) {
                if ($p.Path -notlike "*\WindowsApps\*") {
                    return $p.Path
                }
            }
        }
    } catch {}

    # Intento 2: buscar en rutas comunes (excluir WindowsApps)
    $searchPaths = @(
        "$env:SystemRoot\System32",
        "$env:SystemRoot\SysWOW64",
        "$env:SystemRoot",
        "$env:ProgramFiles",
        "${env:ProgramFiles(x86)}",
        "$env:LOCALAPPDATA",
        "$env:APPDATA"
    )

    foreach ($base in $searchPaths) {
        if (-not (Test-Path $base)) { continue }

        # Busqueda directa: base\ExeFileName
        $direct = Join-Path $base $ExeFileName
        if (Test-Path $direct) { return $direct }

        # Busqueda en un nivel de subdirectorio
        try {
            $found = Get-ChildItem -Path $base -Filter $ExeFileName -Recurse -Depth 3 -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($null -ne $found) { return $found.FullName }
        } catch {}
    }

    return $null
}

# ============================================================
#  Escaneo de procesos
# ============================================================

# Construir un indice de nombres win32 del catalogo
# Devuelve: array de @{ ExeName; BaseName; ProgramName; CategoryName }
function Get-AppsIndex {
    $db = Get-Content $AppsDB -Raw | ConvertFrom-Json
    $index = @()
    foreach ($cat in $db) {
        foreach ($prog in $cat.programs) {
            if ($null -eq $prog.win32 -or $prog.win32.Count -eq 0) { continue }
            foreach ($exeName in $prog.win32) {
                $baseName = [System.IO.Path]::GetFileNameWithoutExtension($exeName)
                $index += @{
                    ExeName      = $exeName
                    BaseName     = $baseName
                    ProgramName  = $prog.programName
                    CategoryName = $cat.categoryName
                    CategoryId   = $cat.idCategory
                }
            }
        }
    }
    return $index
}

# Escanea procesos activos y cruza con apps-db.json
# Devuelve array de @{ PID; ProcessName; ExePath; ProgramName; CategoryName }
function Scan-Processes {
    $appsIndex = Get-AppsIndex

    # Obtener procesos unicos con nombre
    $runningProcs = Get-Process | Where-Object { $_.Name -ne "" } | Sort-Object Name -Unique

    $detected = @()
    $seenNames = @{}

    foreach ($entry in $appsIndex) {
        $baseName = $entry.BaseName

        # Evitar duplicados por nombre de proceso
        if ($seenNames.ContainsKey($baseName.ToLower())) { continue }

        # Comparar case-insensitive con procesos activos
        $match = $runningProcs | Where-Object { $_.Name -ieq $baseName } | Select-Object -First 1
        if ($null -eq $match) { continue }

        # Comprobar blacklist
        $isBlacklisted = $false
        foreach ($bl in $Blacklist) {
            if ($match.Name -ieq $bl) { $isBlacklisted = $true; break }
        }
        if ($isBlacklisted) { continue }

        $seenNames[$baseName.ToLower()] = $true

        $exePath = $null
        try {
            if ($null -ne $match.Path -and (Test-Path $match.Path)) {
                $exePath = $match.Path
            }
        } catch {}

        # Detectar si es UWP (ruta en WindowsApps)
        $isUWP = $false
        if ($null -ne $exePath -and $exePath -like "*\WindowsApps\*") {
            $isUWP = $true
        } elseif ($null -eq $exePath) {
            # Sin ruta accesible: probablemente UWP
            try {
                $uwp = Get-AppxPackage -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "*$($match.Name)*" }
                if ($null -ne $uwp) { $isUWP = $true }
            } catch {}
        }

        $detected += @{
            PID          = $match.Id
            ProcessName  = $match.Name
            ExeName      = $entry.ExeName
            ExePath      = $exePath
            ProgramName  = $entry.ProgramName
            CategoryName = $entry.CategoryName
            IsUWP        = $isUWP
        }
    }

    return $detected
}

# ============================================================
#  Camuflar un proceso
# ============================================================

function Invoke-CloakProcess {
    param(
        [int]$ProcessId,
        [string]$ProcessName,
        [string]$ExePath,
        [string]$ExeName,
        [string]$FakeName,
        [string]$ProgramName,
        [string]$CategoryName,
        [switch]$KillOriginal
    )

    # Validar el nombre falso antes de usarlo en rutas (anti path traversal)
    if (-not (Test-FakeName $FakeName)) {
        return @{ Success = $false; Error = "BAD_NAME"; Message = "Nombre falso invalido: $FakeName" }
    }

    # Resolver ruta del .exe si no la tenemos
    if ([string]::IsNullOrEmpty($ExePath) -or -not (Test-Path $ExePath)) {
        $ExePath = Find-ExePath -ProcessName $ProcessName -ExeFileName $ExeName
    }
    if ([string]::IsNullOrEmpty($ExePath) -or -not (Test-Path $ExePath)) {
        return @{ Success = $false; Error = "NO_EXE"; Message = "No se encontro el ejecutable de $ProgramName" }
    }

    # Copiar el .exe con nombre falso
    $fakeExe = Join-Path $CloakDir "$FakeName.exe"
    try {
        Copy-Item -Path $ExePath -Destination $fakeExe -Force
    } catch {
        $errMsg = "No se pudo copiar el ejecutable"
        if ($ExePath -like "*\WindowsApps\*") {
            $errMsg = @"
Esta aplicacion esta instalada desde Microsoft Store (UWP).
Las apps UWP ejecutan en un sandbox protegido por Windows
y su ejecutable no se puede copiar ni renombrar.

Solucion: descarga e instala la version .exe clasica
desde la web oficial del programa.
"@
        } else {
            $errMsg += ": $($_.Exception.Message)"
        }
        return @{ Success = $false; Error = "COPY_FAIL"; Message = $errMsg }
    }

    # Obtener argumentos de linea de comandos del proceso original (si esta en ejecucion)
    # ANTES de matarlo: despues de Stop-Process ya no se podria consultar
    $CmdArgs = @()
    if ($KillOriginal -and $ProcessId -gt 0) {
        try {
            $wmiProc = Get-CimInstance Win32_Process -Filter "ProcessId = $ProcessId" -ErrorAction SilentlyContinue
            if ($null -ne $wmiProc -and $null -ne $wmiProc.CommandLine) {
                # Extraer argumentos despues del nombre del exe
                $cmdLine = $wmiProc.CommandLine
                # Intentar separar el ejecutable de los argumentos
                if ($cmdLine -match '^"[^"]*"\s+(.+)$') {
                    $CmdArgs = @($Matches[1])
                } elseif ($cmdLine -match '^\S+\s+(.+)$') {
                    $CmdArgs = @($Matches[1])
                }
            }
        } catch {}
    }

    # Matar proceso original si se solicita
    $originalKilled = $false
    if ($KillOriginal) {
        try {
            Stop-Process -Id $ProcessId -Force -ErrorAction Stop
            Start-Sleep -Seconds 1
            $originalKilled = $true
        } catch {
            # Si no se pudo matar, abortar: borrar la copia y NO lanzarla (evita duplicados)
            Remove-Item $fakeExe -Force -ErrorAction SilentlyContinue
            return @{ Success = $false; Error = "KILL_FAIL"; Message = "No se pudo detener el proceso original: $($_.Exception.Message)" }
        }
    }

    # Relanzar el exe original si el camuflaje falla despues de haberlo matado
    $relaunchOriginal = {
        if ($originalKilled -and -not [string]::IsNullOrEmpty($ExePath) -and (Test-Path $ExePath)) {
            try {
                $relInfo = New-Object System.Diagnostics.ProcessStartInfo
                $relInfo.FileName = $ExePath
                if ($CmdArgs.Count -gt 0) {
                    $relInfo.Arguments = $CmdArgs -join " "
                }
                $relInfo.WorkingDirectory = Split-Path -Parent $ExePath
                $relInfo.UseShellExecute = $true
                [System.Diagnostics.Process]::Start($relInfo) | Out-Null
            } catch {}
        }
    }

    # Lanzar version camuflada
    try {
        $processInfo = New-Object System.Diagnostics.ProcessStartInfo
        $processInfo.FileName = $fakeExe
        if ($CmdArgs.Count -gt 0) {
            $processInfo.Arguments = $CmdArgs -join " "
        }
        $processInfo.WorkingDirectory = Split-Path -Parent $ExePath
        $processInfo.UseShellExecute = $true
        $processInfo.WindowStyle = [System.Diagnostics.ProcessWindowStyle]::Normal
        $newProc = [System.Diagnostics.Process]::Start($processInfo)
        Start-Sleep -Seconds 2
    } catch {
        Remove-Item $fakeExe -Force -ErrorAction SilentlyContinue
        & $relaunchOriginal
        return @{ Success = $false; Error = "LAUNCH_FAIL"; Message = "No se pudo lanzar el proceso camuflado: $_" }
    }

    # Buscar el PID real (algunos procesos hacen fork)
    $newPid = $null
    if ($null -ne $newProc) {
        # Con UseShellExecute el objeto puede no tener handle y HasExited
        # lanza InvalidOperationException: protegerlo para no morir a mitad
        try {
            if (-not $newProc.HasExited) { $newPid = $newProc.Id }
        } catch {}
    }

    # Si el proceso hijo ya murio, buscar por nombre
    if ($null -eq $newPid) {
        Start-Sleep -Seconds 1
        try {
            $found = Get-Process -Name $FakeName -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($null -ne $found) { $newPid = $found.Id }
        } catch {}
    }

    if ($null -eq $newPid) {
        Remove-Item $fakeExe -Force -ErrorAction SilentlyContinue
        # Detectar si es una app UWP (Microsoft Store) que redirige al ejecutarse
        $isUWP = $false
        try {
            $uwpApps = Get-AppxPackage -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "*$ProcessName*" }
            if ($null -ne $uwpApps) { $isUWP = $true }
        } catch {}
        if ($isUWP) {
            $uwpMsg = @"
$ProgramName es una aplicacion de Microsoft Store (UWP).

Por que no se puede camuflar:
  Las apps UWP ejecutan dentro de un sandbox de Windows que
  protege sus archivos. Al copiar el .exe e intentar lanzarlo,
  Windows redirige la ejecucion a la version de la Store y el
  proceso sigue apareciendo con su nombre original.

Solucion:
  Descarga e instala la version .exe clasica del programa
  desde su web oficial. Las versiones .exe si se pueden
  copiar, renombrar y ejecutar con un nombre diferente.
"@
            return @{ Success = $false; Error = "UWP_APP"; Message = $uwpMsg }
        }
        return @{ Success = $false; Error = "NO_PID"; Message = "El proceso camuflado no parece estar en ejecucion" }
    }

    # Verificar que esta vivo
    try {
        $check = Get-Process -Id $newPid -ErrorAction SilentlyContinue
        if ($null -eq $check) {
            Remove-Item $fakeExe -Force -ErrorAction SilentlyContinue
            & $relaunchOriginal
            return @{ Success = $false; Error = "DEAD"; Message = "El proceso camuflado se cerro inmediatamente" }
        }
    } catch {
        Remove-Item $fakeExe -Force -ErrorAction SilentlyContinue
        & $relaunchOriginal
        return @{ Success = $false; Error = "DEAD"; Message = "El proceso camuflado se cerro inmediatamente" }
    }

    # Guardar estado
    $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $state = Get-StateData
    $newEntry = [PSCustomObject]@{
        original_comm = $ProcessName
        fake_name     = $FakeName
        original_pid  = $ProcessId
        new_pid       = $newPid
        bin_path      = $ExePath
        exe_name      = $ExeName
        method        = "copy"
        program       = $ProgramName
        category      = $CategoryName
        timestamp     = $ts
    }
    $state = @($state) + @($newEntry)
    Save-StateData -State $state

    return @{ Success = $true; NewPID = $newPid; FakeName = $FakeName }
}

# ============================================================
#  Restaurar un proceso
# ============================================================

function Invoke-RestoreProcess {
    param([int]$Index)

    $state = Get-StateData
    if ($Index -lt 0 -or $Index -ge $state.Count) {
        return $false
    }

    $entry = $state[$Index]
    $newPid = $entry.new_pid
    $fakeName = $entry.fake_name
    $binPath = $entry.bin_path

    # Validar el nombre falso antes de usarlo en rutas (anti path traversal)
    if (-not (Test-FakeName $fakeName)) {
        Write-Host "  [!] Nombre falso invalido en el estado: '$fakeName'" -ForegroundColor Red
        return $false
    }

    $fakeExe = Join-Path $CloakDir "$fakeName.exe"

    # Matar proceso camuflado, verificando antes que el PID sigue siendo
    # la copia camuflada (evita matar un proceso inocente si Windows
    # reutilizo el PID)
    $proc = Get-Process -Id $newPid -ErrorAction SilentlyContinue
    if ($null -ne $proc) {
        $isCloakedCopy = $false
        try {
            if ($proc.Path -eq $fakeExe) { $isCloakedCopy = $true }
        } catch {}
        if ($isCloakedCopy) {
            try {
                Stop-Process -Id $newPid -Force -ErrorAction Stop
                Start-Sleep -Seconds 1
            } catch {
                # Si no se puede matar, conservar la entrada de estado y
                # NO relanzar el original (evita duplicados)
                Write-Host "  [!] No se pudo detener el proceso camuflado (PID $newPid): $($_.Exception.Message)" -ForegroundColor Red
                return $false
            }
        }
        # Si el PID no corresponde a la copia, no matar nada
    }

    # Borrar la copia
    if (Test-Path $fakeExe) {
        # Esperar un momento para que se libere el archivo
        Start-Sleep -Milliseconds 500
        Remove-Item $fakeExe -Force -ErrorAction SilentlyContinue
    }

    # Relanzar con nombre original
    if (-not [string]::IsNullOrEmpty($binPath) -and (Test-Path $binPath)) {
        try {
            Start-Process -FilePath $binPath -WindowStyle Normal
        } catch {
            Write-Host "  [!] No se pudo relanzar $($entry.original_comm): $_" -ForegroundColor Red
        }
    }

    # Borrar del estado
    $newState = @()
    for ($i = 0; $i -lt $state.Count; $i++) {
        if ($i -ne $Index) { $newState += $state[$i] }
    }
    Save-StateData -State $newState

    return $true
}

# ============================================================
#  Menu: escanear y camuflar (Modo A)
# ============================================================

function Show-ScanCloakMenu {
    Show-Banner
    Write-Host "  Escaneando procesos..." -ForegroundColor Gray

    $detected = Scan-Processes

    if ($detected.Count -eq 0) {
        Write-Host ""
        Write-Host "  No se han detectado procesos conocidos expuestos." -ForegroundColor Green
        Write-Host "  Todo limpio." -ForegroundColor Green
        Write-Host ""
        $goToCatalog = Read-YesNo "  No hay nada que camuflar. Quieres lanzar una aplicacion camuflada desde el catalogo?"
        if ($goToCatalog) {
            Show-CatalogMenu
        }
        return
    }

    # Mostrar procesos detectados
    Write-Host ""
    Write-Host "  [!] Se han detectado $($detected.Count) procesos que un escaner podria identificar:" -ForegroundColor Red
    Write-Host ""
    $hasUWP = $false
    for ($i = 0; $i -lt $detected.Count; $i++) {
        $d = $detected[$i]
        $uwpTag = ""
        if ($d.IsUWP) {
            $uwpTag = " [UWP - no camuflable]"
            $hasUWP = $true
        }
        Write-Host "    [$($i+1)] PID $($d.PID)  $($d.ProcessName)  ($($d.CategoryName))$uwpTag"
    }
    if ($hasUWP) {
        Write-Host ""
        Write-Host "  Nota: las apps [UWP] estan instaladas desde Microsoft Store." -ForegroundColor Yellow
        Write-Host "  Ejecutan en un sandbox protegido y no se pueden camuflar." -ForegroundColor Yellow
        Write-Host "  Instala la version .exe clasica desde la web del programa." -ForegroundColor Yellow
    }
    Write-Host ""

    $menuOpts = @(
        @{ Key = "all";    Label = "Camuflar TODOS los procesos detectados" },
        @{ Key = "select"; Label = "Elegir cuales camuflar" },
        @{ Key = "cancel"; Label = "No hacer nada, volver al menu" }
    )
    $choice = Show-Menu -Title "Que deseas hacer?" -Prompt "" -Options $menuOpts

    switch ($choice.Key) {
        "all" {
            Invoke-CloakAll -Detected $detected
        }
        "select" {
            Invoke-CloakSelect -Detected $detected
        }
        "cancel" { return }
    }
}

function Invoke-CloakAll {
    param([array]$Detected)

    $ok = 0; $fail = 0
    $results = @()

    foreach ($d in $Detected) {
        $fakeName = New-FakeName
        Write-Host "  Camuflando $($d.ProcessName) -> $fakeName ..." -ForegroundColor Gray -NoNewline

        $result = Invoke-CloakProcess `
            -ProcessId $d.PID `
            -ProcessName $d.ProcessName `
            -ExePath $d.ExePath `
            -ExeName $d.ExeName `
            -FakeName $fakeName `
            -ProgramName $d.ProgramName `
            -CategoryName $d.CategoryName `
            -KillOriginal

        if ($result.Success) {
            Write-Host " [OK]" -ForegroundColor Green
            $results += "  $($d.ProcessName) -> $fakeName  [OK]"
            $ok++
        } else {
            Write-Host " [ERROR]" -ForegroundColor Red
            $results += "  $($d.ProcessName)  [ERROR: $($result.Message)]"
            $fail++
        }
    }

    Write-Host ""
    Write-Host "--- Resultado del camuflaje ---" -ForegroundColor Yellow
    foreach ($r in $results) { Write-Host $r }
    Write-Host ""
    Write-Host "  Correctos: $ok | Errores: $fail"
    Write-Host ""
    Write-Host "  Cuando termines, vuelve a ejecutar este script"
    Write-Host "  para restaurar los nombres originales."
    Read-Host "Pulsa Enter para continuar"
}

function Invoke-CloakSelect {
    param([array]$Detected)

    Write-Host ""
    Write-Host "--- Seleccionar procesos a camuflar ---" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  Introduce los numeros separados por coma (ej: 1,3,5)"
    Write-Host "  o 'todos' para camuflar todos:"
    Write-Host ""
    for ($i = 0; $i -lt $Detected.Count; $i++) {
        $d = $Detected[$i]
        Write-Host "    [$($i+1)] $($d.ProcessName) - $($d.CategoryName) (PID $($d.PID))"
    }
    Write-Host ""
    $userInput = Read-Host "Seleccion"

    $indices = @()
    if ($userInput.Trim().ToLower() -eq "todos") {
        $indices = 0..($Detected.Count - 1)
    } else {
        $parts = $userInput -split ","
        foreach ($part in $parts) {
            $part = $part.Trim()
            try {
                $idx = [int]$part - 1
                if ($idx -ge 0 -and $idx -lt $Detected.Count) {
                    $indices += $idx
                }
            } catch {}
        }
    }

    if ($indices.Count -eq 0) {
        Write-Host "  No se selecciono ningun proceso valido." -ForegroundColor Red
        Read-Host "Pulsa Enter para continuar"
        return
    }

    $ok = 0; $fail = 0
    $results = @()

    foreach ($idx in $indices) {
        $d = $Detected[$idx]
        $fakeName = New-FakeName
        Write-Host "  Camuflando $($d.ProcessName) -> $fakeName ..." -ForegroundColor Gray -NoNewline

        $result = Invoke-CloakProcess `
            -ProcessId $d.PID `
            -ProcessName $d.ProcessName `
            -ExePath $d.ExePath `
            -ExeName $d.ExeName `
            -FakeName $fakeName `
            -ProgramName $d.ProgramName `
            -CategoryName $d.CategoryName `
            -KillOriginal

        if ($result.Success) {
            Write-Host " [OK]" -ForegroundColor Green
            $results += "  $($d.ProcessName) -> $fakeName  [OK]"
            $ok++
        } else {
            Write-Host " [ERROR]" -ForegroundColor Red
            $results += "  $($d.ProcessName)  [ERROR: $($result.Message)]"
            $fail++
        }
    }

    Write-Host ""
    Write-Host "--- Resultado del camuflaje ---" -ForegroundColor Yellow
    foreach ($r in $results) { Write-Host $r }
    Write-Host ""
    Write-Host "  Correctos: $ok | Errores: $fail"
    Read-Host "Pulsa Enter para continuar"
}

# ============================================================
#  Menu: restaurar
# ============================================================

function Show-RestoreMenu {
    Show-Banner
    $state = Get-StateData

    if ($state.Count -eq 0) {
        Show-Message -Title "Restaurar" -Message "  No hay procesos camuflados en este momento."
        return
    }

    Write-Host "  Se encontraron $($state.Count) procesos camuflados:" -ForegroundColor Cyan
    Write-Host ""
    for ($i = 0; $i -lt $state.Count; $i++) {
        $entry = $state[$i]
        $running = "activo"
        try {
            $proc = Get-Process -Id $entry.new_pid -ErrorAction SilentlyContinue
            if ($null -eq $proc) { $running = "PARADO" }
        } catch { $running = "PARADO" }

        $color = if ($running -eq "activo") { "Green" } else { "Red" }
        Write-Host "    [$($i+1)] $($entry.original_comm) -> $($entry.fake_name) (PID $($entry.new_pid)) " -NoNewline
        Write-Host "[$running]" -ForegroundColor $color
    }
    Write-Host ""

    $menuOpts = @(
        @{ Key = "all";    Label = "Restaurar TODOS al nombre original" },
        @{ Key = "select"; Label = "Elegir cuales restaurar" },
        @{ Key = "keep";   Label = "Mantener camuflaje y volver" }
    )
    $choice = Show-Menu -Title "Que deseas hacer?" -Prompt "" -Options $menuOpts

    switch ($choice.Key) {
        "all"    { Invoke-RestoreAll }
        "select" { Invoke-RestoreSelect }
        "keep"   { return }
    }
}

function Invoke-RestoreAll {
    $state = Get-StateData
    $results = @()

    # Restaurar de mayor a menor indice para no desplazar indices
    for ($i = $state.Count - 1; $i -ge 0; $i--) {
        $entry = $state[$i]
        Write-Host "  Restaurando $($entry.fake_name) -> $($entry.original_comm) ..." -ForegroundColor Gray -NoNewline
        if (Invoke-RestoreProcess -Index $i) {
            Write-Host " [OK]" -ForegroundColor Green
            $results += "  $($entry.fake_name) -> $($entry.original_comm)  [OK]"
        } else {
            Write-Host " [ERROR]" -ForegroundColor Red
            $results += "  $($entry.fake_name) -> $($entry.original_comm)  [ERROR]"
        }
    }

    Write-Host ""
    Write-Host "--- Resultado ---" -ForegroundColor Yellow
    foreach ($r in $results) { Write-Host $r }
    Write-Host ""
    Write-Host "  Todos los procesos restaurados."
    Read-Host "Pulsa Enter para continuar"
}

function Invoke-RestoreSelect {
    $state = Get-StateData

    Write-Host ""
    Write-Host "--- Seleccionar procesos a restaurar ---" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  Introduce los numeros separados por coma (ej: 1,3,5)"
    Write-Host "  o 'todos' para restaurar todos:"
    Write-Host ""
    for ($i = 0; $i -lt $state.Count; $i++) {
        $entry = $state[$i]
        Write-Host "    [$($i+1)] $($entry.original_comm) (ahora: $($entry.fake_name))"
    }
    Write-Host ""
    $userInput = Read-Host "Seleccion"

    $indices = @()
    if ($userInput.Trim().ToLower() -eq "todos") {
        $indices = 0..($state.Count - 1)
    } else {
        $parts = $userInput -split ","
        foreach ($part in $parts) {
            $part = $part.Trim()
            try {
                $idx = [int]$part - 1
                if ($idx -ge 0 -and $idx -lt $state.Count) {
                    $indices += $idx
                }
            } catch {}
        }
    }

    if ($indices.Count -eq 0) {
        Write-Host "  No se selecciono ningun proceso valido." -ForegroundColor Red
        Read-Host "Pulsa Enter para continuar"
        return
    }

    # Ordenar de mayor a menor para no desplazar indices
    $indices = $indices | Sort-Object -Descending

    $results = @()
    foreach ($idx in $indices) {
        $entry = $state[$idx]
        Write-Host "  Restaurando $($entry.fake_name) -> $($entry.original_comm) ..." -ForegroundColor Gray -NoNewline
        if (Invoke-RestoreProcess -Index $idx) {
            Write-Host " [OK]" -ForegroundColor Green
            $results += "  $($entry.fake_name) -> $($entry.original_comm)  [OK]"
        } else {
            Write-Host " [ERROR]" -ForegroundColor Red
            $results += "  $($entry.fake_name) -> $($entry.original_comm)  [ERROR]"
        }
        # Releer estado porque cambia al restaurar
        $state = Get-StateData
    }

    Write-Host ""
    Write-Host "--- Resultado ---" -ForegroundColor Yellow
    foreach ($r in $results) { Write-Host $r }
    Read-Host "Pulsa Enter para continuar"
}

# ============================================================
#  Menu: lanzar desde catalogo (Modo B)
# ============================================================

function Show-CatalogMenu {
    Show-Banner
    $db = Get-Content $AppsDB -Raw | ConvertFrom-Json

    # Categorias con al menos una app win32
    $categories = @()
    foreach ($cat in $db) {
        $win32Count = ($cat.programs | Where-Object { $null -ne $_.win32 -and $_.win32.Count -gt 0 }).Count
        if ($win32Count -gt 0) {
            $categories += @{
                Key   = "$($cat.idCategory)"
                Label = "$($cat.categoryName) ($win32Count apps)"
                Id    = $cat.idCategory
            }
        }
    }

    if ($categories.Count -eq 0) {
        Show-Message -Title "Catalogo" -Message "  No hay aplicaciones Windows disponibles en el catalogo."
        return
    }

    # Agregar opcion de volver
    $categories += @{ Key = "back"; Label = "Volver al menu principal"; Id = -1 }

    $catChoice = Show-Menu -Title "Catalogo - Selecciona una categoria" -Prompt "" -Options $categories
    if ($catChoice.Key -eq "back") { return }
    $catId = $catChoice.Id

    # Apps de la categoria seleccionada
    $selectedCat = $db | Where-Object { $_.idCategory -eq $catId }
    $apps = @()
    foreach ($prog in $selectedCat.programs) {
        if ($null -eq $prog.win32 -or $prog.win32.Count -eq 0) { continue }

        # Intentar detectar si esta instalada
        $installed = ""
        $firstExe = $prog.win32[0]
        $baseName = [System.IO.Path]::GetFileNameWithoutExtension($firstExe)
        $exePath = Find-ExePath -ProcessName $baseName -ExeFileName $firstExe
        if ($null -ne $exePath) { $installed = " [instalada]" }

        $apps += @{
            Key         = $baseName
            Label       = "$($prog.programName) ($firstExe)$installed"
            ProgramName = $prog.programName
            ExeNames    = $prog.win32
            CategoryName = $selectedCat.categoryName
            CategoryId  = $catId
        }
    }

    if ($apps.Count -eq 0) {
        Show-Message -Title "Catalogo" -Message "  No hay aplicaciones Windows en esta categoria."
        return
    }

    # Agregar opcion de volver
    $apps += @{ Key = "back"; Label = "Volver a categorias"; ProgramName = ""; ExeNames = @(); CategoryName = ""; CategoryId = -1 }

    $appChoice = Show-Menu -Title "Aplicaciones" -Prompt "Selecciona la aplicacion a lanzar camuflada:" -Options $apps
    if ($appChoice.Key -eq "back") {
        Show-CatalogMenu
        return
    }

    # Buscar el ejecutable probando todos los nombres posibles
    $exePath = $null
    $usedExeName = ""
    foreach ($exeName in $appChoice.ExeNames) {
        $baseName = [System.IO.Path]::GetFileNameWithoutExtension($exeName)
        $exePath = Find-ExePath -ProcessName $baseName -ExeFileName $exeName
        if ($null -ne $exePath) {
            $usedExeName = $exeName
            break
        }
    }

    if ($null -eq $exePath) {
        Show-Message -Title "Catalogo" -Message "  No se encontro el ejecutable de '$($appChoice.ProgramName)' en el sistema.`n  Esta instalada la aplicacion?" -Color "Red"
        return
    }

    $fakeName = New-FakeName

    Write-Host ""
    Write-Host "--- Lanzar camuflado ---" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  Aplicacion:      $($appChoice.ProgramName)"
    Write-Host "  Ejecutable real: $exePath"
    Write-Host "  Se lanzara como: $fakeName.exe"
    Write-Host ""

    $confirm = Read-YesNo "  Lanzar ahora?"
    if (-not $confirm) { return }

    Write-Host ""
    Write-Host "  Lanzando..." -ForegroundColor Gray

    $result = Invoke-CloakProcess `
        -ProcessId 0 `
        -ProcessName ([System.IO.Path]::GetFileNameWithoutExtension($usedExeName)) `
        -ExePath $exePath `
        -ExeName $usedExeName `
        -FakeName $fakeName `
        -ProgramName $appChoice.ProgramName `
        -CategoryName $appChoice.CategoryName

    if ($result.Success) {
        Show-Message -Title "Lanzamiento correcto" -Message "  $($appChoice.ProgramName) lanzado como $($result.FakeName).exe`n  PID: $($result.NewPID)`n`n  Para restaurar, ejecuta de nuevo este script." -Color "Green"
    } else {
        Show-Message -Title "Error" -Message "  No se pudo lanzar $($appChoice.ProgramName) camuflado.`n  $($result.Message)" -Color "Red"
    }
}

# ============================================================
#  Menu: ver estado
# ============================================================

function Show-StatusMenu {
    Show-Banner
    $state = Get-StateData

    if ($state.Count -eq 0) {
        Show-Message -Title "Estado" -Message "  No hay procesos camuflados en este momento."
        return
    }

    Write-Host "  Procesos camuflados activos: $($state.Count)" -ForegroundColor Cyan
    Write-Host ""

    foreach ($entry in $state) {
        $running = "activo"
        $color = "Green"
        try {
            $proc = Get-Process -Id $entry.new_pid -ErrorAction SilentlyContinue
            if ($null -eq $proc) { $running = "PARADO"; $color = "Red" }
        } catch { $running = "PARADO"; $color = "Red" }

        Write-Host "    $($entry.original_comm) -> $($entry.fake_name)" -ForegroundColor White
        Write-Host "      PID: $($entry.new_pid) | Metodo: $($entry.method) | Estado: " -NoNewline
        Write-Host "$running" -ForegroundColor $color
        Write-Host "      Desde: $($entry.timestamp)"
        Write-Host "      Ruta original: $($entry.bin_path)"
        Write-Host ""
    }

    Read-Host "Pulsa Enter para continuar"
}

# ============================================================
#  Menu: verificar exposicion
# ============================================================

function Show-VerifyMenu {
    Show-Banner
    Write-Host "  Analizando exposicion..." -ForegroundColor Gray

    $detected = Scan-Processes
    $cloaked = Get-StateData

    Write-Host ""
    Write-Host "--- Resultado del analisis de exposicion ---" -ForegroundColor Yellow
    Write-Host ""

    if ($detected.Count -eq 0 -and $cloaked.Count -eq 0) {
        Write-Host "  No se ha detectado ningun proceso conocido." -ForegroundColor Green
        Write-Host ""
        Write-Host "  Un escaner NO encontraria nada en este equipo." -ForegroundColor Green
    } else {
        if ($detected.Count -gt 0) {
            Write-Host "  [!] EXPUESTOS ($($detected.Count)) - un escaner los detectaria:" -ForegroundColor Red
            Write-Host ""
            foreach ($d in $detected) {
                Write-Host "      $($d.ProcessName) (PID $($d.PID)) - $($d.CategoryName)" -ForegroundColor Red
            }
            Write-Host ""
        }

        if ($cloaked.Count -gt 0) {
            Write-Host "  [OK] CAMUFLADOS ($($cloaked.Count)) - un escaner NO los veria:" -ForegroundColor Green
            Write-Host ""
            foreach ($entry in $cloaked) {
                $running = ""
                try {
                    $proc = Get-Process -Id $entry.new_pid -ErrorAction SilentlyContinue
                    if ($null -eq $proc) { $running = " [proceso parado]" }
                } catch { $running = " [proceso parado]" }
                Write-Host "      $($entry.original_comm) (aparece como $($entry.fake_name))$running" -ForegroundColor Green
            }
            Write-Host ""
        }

        if ($detected.Count -eq 0 -and $cloaked.Count -gt 0) {
            Write-Host "  Todos los procesos conocidos estan camuflados." -ForegroundColor Green
            Write-Host "  Un escaner NO detectaria nada." -ForegroundColor Green
        }
    }

    Write-Host ""
    Read-Host "Pulsa Enter para continuar"
}

# ============================================================
#  Menu principal
# ============================================================

function Show-MainMenu {
    while ($true) {
        Show-Banner

        $active = Get-ActiveCloakCount
        if ($active -gt 0) {
            Write-Host "  [$active procesos camuflados]" -ForegroundColor Green
            Write-Host ""
        }

        $menuOpts = @(
            @{ Key = "scan";    Label = "Escanear y camuflar procesos expuestos" },
            @{ Key = "restore"; Label = "Restaurar procesos camuflados" },
            @{ Key = "catalog"; Label = "Lanzar aplicacion camuflada (catalogo)" },
            @{ Key = "status";  Label = "Ver estado actual" },
            @{ Key = "verify";  Label = "Verificar exposicion (que ve un escaner)" },
            @{ Key = "exit";    Label = "Salir" }
        )

        $choice = Show-Menu -Title "Menu principal" -Prompt "Selecciona una opcion:" -Options $menuOpts

        switch ($choice.Key) {
            "scan"    { Show-ScanCloakMenu }
            "restore" { Show-RestoreMenu }
            "catalog" { Show-CatalogMenu }
            "status"  { Show-StatusMenu }
            "verify"  { Show-VerifyMenu }
            "exit"    { return }
        }
    }
}

# ============================================================
#  Punto de entrada
# ============================================================

Test-Dependencies
Initialize-Directories
Remove-StaleEntries
Show-MainMenu
