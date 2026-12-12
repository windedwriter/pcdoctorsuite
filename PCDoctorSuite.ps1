#Requires -Version 5.1
<#
.SYNOPSIS
    PCDoctor Suite - diagnóstico de rendimiento, diagnóstico de red y optimizador para Windows, en un solo script.

.DESCRIPTION
    Sin parámetros abre un menú con todas las herramientas:
      1) Analizar rendimiento de la PC (CPU, RAM, disco, inicio, eventos de hardware)
      2) Monitor en vivo tipo "top"
      3) Diagnosticar red e Internet (adaptador, Wi-Fi, latencia por tramos, DNS, velocidad, bufferbloat)
      4) Optimizador: aplica correcciones basadas en los análisis, con punto de restauración y opción de deshacer

    Los análisis guardan su resultado en %LOCALAPPDATA%\PCDoctor (ultimo_reporte.json y ultimo_red.json)
    y el optimizador los lee para proponer qué corregir. Cada cambio del optimizador se registra en
    %LOCALAPPDATA%\PCDoctor\cambios_*.json y se puede revertir.

.PARAMETER Mode
    Menu (default), Report, Monitor, Net u Optimize para ir directo a una herramienta.
.PARAMETER Seconds
    Duración de la medición del análisis de rendimiento (default 6).
.PARAMETER Top
    Filas por tabla (default 10).
.PARAMETER Interval
    Segundos entre refrescos del monitor (default 2).
.PARAMETER PlanMbps
    Velocidad contratada para comparar en el diagnóstico de red. Si no se indica, se pregunta.
.PARAMETER NoSpeedTest
    Omite la prueba de velocidad del diagnóstico de red.
.PARAMETER Export
    Guarda cada reporte en un .txt en el Escritorio.
.PARAMETER NoElevate
    No pedir permisos de administrador al abrir el menú o el optimizador.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\PCDoctorSuite.ps1
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\PCDoctorSuite.ps1 -Mode Report -Seconds 20 -Export
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\PCDoctorSuite.ps1 -Mode Net -PlanMbps 200
#>
[CmdletBinding()]
param(
    [ValidateSet('Menu', 'Report', 'Monitor', 'Net', 'Optimize')][string]$Mode = 'Menu',
    [ValidateRange(2, 120)][int]$Seconds = 6,
    [ValidateRange(3, 50)] [int]$Top = 10,
    [ValidateRange(1, 60)] [int]$Interval = 2,
    [int]$PlanMbps = 0,
    [switch]$NoSpeedTest,
    [switch]$Export,
    [switch]$NoElevate
)

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference    = 'SilentlyContinue'

if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) {
    Write-Host 'PCDoctor solo funciona en Windows.' -ForegroundColor Red
    exit 1
}

$script:IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
                   [Security.Principal.WindowsBuiltInRole]::Administrator)

# El menú y el optimizador necesitan administrador para aplicar cambios; los análisis no.
if (-not $script:IsAdmin -and -not $NoElevate -and $Mode -in 'Menu', 'Optimize') {
    Write-Host 'Abriendo una ventana con permisos de administrador...' -ForegroundColor Yellow
    $exe = (Get-Process -Id $PID).Path
    $argv = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-Mode', $Mode)
    if ($Export) { $argv += '-Export' }
    try {
        Start-Process -FilePath $exe -Verb RunAs -ArgumentList $argv -ErrorAction Stop
        exit
    } catch {
        Write-Host 'Sin permisos de administrador: los análisis funcionan, pero el optimizador no podrá aplicar cambios.' -ForegroundColor Yellow
        Start-Sleep -Seconds 2
    }
}

$script:ExportOn      = [bool]$Export
$script:FromOptimizer = $false


###############################################################################
#  PARTE 1: ANÁLISIS DE RENDIMIENTO Y MONITOR
###############################################################################

$script:Cores    = [Environment]::ProcessorCount
$script:Findings = New-Object System.Collections.Generic.List[object]
$script:Log      = $null   # StringBuilder cuando se usa -Export

# Reemplaza Write-Host dentro de este script: escribe en consola con color y,
# si -Export está activo, guarda el texto línea por línea (Start-Transcript en
# PowerShell 5.1 parte cada segmento -NoNewline en una línea distinta).
function Write-Host {
    param([Parameter(Position = 0)][object]$Object = '', [switch]$NoNewline, $ForegroundColor, $BackgroundColor)
    $p = @{ Object = $Object; NoNewline = $NoNewline }
    if ($ForegroundColor) { $p.ForegroundColor = $ForegroundColor }
    if ($BackgroundColor) { $p.BackgroundColor = $BackgroundColor }
    Microsoft.PowerShell.Utility\Write-Host @p
    if ($null -ne $script:Log) {
        [void]$script:Log.Append("$Object")
        if (-not $NoNewline) { [void]$script:Log.AppendLine() }
    }
}

# ─────────────────────────────────────────────────────────────────────────────
#  Conocimiento: qué es cada proceso y qué hacer
# ─────────────────────────────────────────────────────────────────────────────
$script:ProcHints = @{
    'msmpeng'                 = 'Windows Defender analizando archivos. Si dura mucho, excluye carpetas pesadas (node_modules, VMs, repos, juegos) en Seguridad de Windows > Exclusiones.'
    'mpdefendercoreservice'   = 'Servicio de Windows Defender. Mismo consejo: exclusiones para carpetas de desarrollo.'
    'nissrv'                  = 'Inspección de red de Windows Defender.'
    'tiworker'                = 'Windows Update instalando o limpiando componentes. Es temporal: deja que termine y reinicia.'
    'trustedinstaller'        = 'Instalador de módulos de Windows (actualizaciones). Temporal.'
    'mousocoreworker'         = 'Windows Update buscando/descargando actualizaciones. Temporal.'
    'usocoreworker'           = 'Windows Update. Temporal.'
    'wuauclt'                 = 'Windows Update. Temporal.'
    'searchindexer'           = 'Indexador de búsqueda. Si es constante, reduce las ubicaciones en "Opciones de indización".'
    'searchprotocolhost'      = 'Parte del indexador de búsqueda.'
    'searchfilterhost'        = 'Parte del indexador de búsqueda.'
    'searchapp'               = 'Búsqueda de la barra de tareas.'
    'searchhost'              = 'Búsqueda de la barra de tareas.'
    'compattelrunner'         = 'Telemetría de compatibilidad de Microsoft. Corre de vez en cuando; se puede desactivar en el Programador de tareas (Application Experience).'
    'memory compression'      = 'Windows está comprimiendo RAM porque se queda sin memoria física. Cierra apps o agrega RAM.'
    'system'                  = 'Kernel y drivers. Uso alto y sostenido suele ser un driver defectuoso (red, audio, almacenamiento): actualiza drivers.'
    'dwm'                     = 'Compositor de ventanas. Uso alto: driver de GPU desactualizado, muchas ventanas animadas o monitores de alta frecuencia.'
    'audiodg'                 = 'Motor de audio. Uso alto: desactiva las "mejoras de audio" o actualiza el driver de sonido.'
    'wmiprvse'                = 'Proveedor WMI. Parte de este uso es este mismo análisis; si sigue alto después, otro programa consulta WMI en bucle.'
    'svchost'                 = 'Contenedor de servicios de Windows. Más abajo se detalla qué servicios hay dentro.'
    'chrome'                  = 'Navegador: cada pestaña/extensión es un proceso. Abre su administrador de tareas (Shift+Esc) para ver cuál consume.'
    'msedge'                  = 'Navegador: cada pestaña/extensión es un proceso. Shift+Esc abre su administrador de tareas. Desactiva "Startup boost" si no lo usas.'
    'firefox'                 = 'Navegador: revisa about:processes para ver qué pestaña consume.'
    'brave'                   = 'Navegador: Shift+Esc abre su administrador de tareas.'
    'opera'                   = 'Navegador: Shift+Esc abre su administrador de tareas.'
    'vmmem'                   = 'Máquina virtual de WSL2/Docker/Hyper-V. Limítala en %USERPROFILE%\.wslconfig ([wsl2] memory=4GB processors=4) y usa "wsl --shutdown" cuando no la ocupes.'
    'vmmemwsl'                = 'WSL2. Limítalo en %USERPROFILE%\.wslconfig ([wsl2] memory=4GB processors=4) y usa "wsl --shutdown" cuando no lo ocupes.'
    'com.docker.backend'      = 'Docker Desktop. Ciérralo cuando no lo uses o limita sus recursos en Settings > Resources.'
    'code'                    = 'VS Code. Revisa extensiones pesadas (Help > Open Process Explorer) y excluye node_modules en files.watcherExclude.'
    'node'                    = 'Node.js: dev servers, watchers o herramientas en segundo plano que quedaron abiertas.'
    'java'                    = 'Proceso Java (IDE, Minecraft, servidor, etc.).'
    'javaw'                   = 'Proceso Java con ventana (IDE, Minecraft, etc.).'
    'teams'                   = 'Microsoft Teams consume mucha RAM; ciérralo cuando no lo uses y quítalo del inicio.'
    'ms-teams'                = 'Microsoft Teams consume mucha RAM; ciérralo cuando no lo uses y quítalo del inicio.'
    'onedrive'                = 'OneDrive sincronizando. Pausa la sincronización si notas lentitud.'
    'discord'                 = 'Discord: desactiva la aceleración por hardware y el overlay si consume mucho.'
    'steamwebhelper'          = 'Interfaz web de Steam. Ciérralo o usa el modo pequeño de la biblioteca.'
    'explorer'                = 'Explorador de Windows. Uso alto suele venir de extensiones de shell (nube, antivirus) o carpetas con miles de archivos.'
    'runtimebroker'           = 'Gestiona permisos de apps de la Tienda. Uso alto: alguna app UWP se está portando mal.'
    'nvcontainer'             = 'Servicios de NVIDIA (GeForce Experience / overlay). Desactiva el overlay si no lo usas.'
    'nvdisplay.container'     = 'Panel/servicio de NVIDIA.'
    'lghub'                   = 'Logitech G HUB (periféricos). Suele consumir bastante en segundo plano.'
    'icue'                    = 'Corsair iCUE (RGB). Suele consumir bastante en segundo plano.'
    'armourycrate.service'    = 'ASUS Armoury Crate. Conocido por consumir recursos en segundo plano.'
    'spotify'                 = 'Spotify. Desactiva la aceleración por hardware si consume mucho.'
    'phoneexperiencehost'     = 'Vincular a tu teléfono. Desactívalo si no lo usas.'
    'widgets'                 = 'Widgets de Windows. Se pueden desactivar en la configuración de la barra de tareas.'
}

$script:ServiceHints = @{
    'SysMain'   = 'Precarga apps en RAM. En discos HDD puede saturar el disco; en SSD no suele importar.'
    'WSearch'   = 'Indexado de búsqueda de Windows.'
    'wuauserv'  = 'Windows Update.'
    'UsoSvc'    = 'Orquestador de Windows Update.'
    'BITS'      = 'Transferencias en segundo plano (normalmente actualizaciones).'
    'DiagTrack' = 'Telemetría de Microsoft.'
    'Winmgmt'   = 'WMI (parte puede ser este análisis).'
    'DoSvc'     = 'Optimización de distribución: comparte actualizaciones por red.'
    'Dnscache'  = 'Caché DNS (actividad de red).'
}

# ─────────────────────────────────────────────────────────────────────────────
#  Utilidades de salida
# ─────────────────────────────────────────────────────────────────────────────
function Add-Finding {
    param([ValidateSet('CRIT', 'WARN', 'INFO')][string]$Level, [string]$Title, [string]$Advice,
          [string]$Id = 'OTHER', [hashtable]$Data = @{})
    $order = @{ CRIT = 0; WARN = 1; INFO = 2 }[$Level]
    $script:Findings.Add([pscustomobject]@{ Level = $Level; Order = $order; Id = $Id; Title = $Title; Advice = $Advice; Data = $Data })
}

function Format-Size([double]$Bytes) {
    if ($Bytes -ge 1TB) { return '{0:N1} TB' -f ($Bytes / 1TB) }
    if ($Bytes -ge 1GB) { return '{0:N1} GB' -f ($Bytes / 1GB) }
    if ($Bytes -ge 1MB) { return '{0:N0} MB' -f ($Bytes / 1MB) }
    if ($Bytes -ge 1KB) { return '{0:N0} KB' -f ($Bytes / 1KB) }
    return '{0:N0} B' -f $Bytes
}

function Limit-Text([string]$Text, [int]$Max) {
    if (-not $Text) { return '' }
    if ($Text.Length -le $Max) { return $Text }
    return $Text.Substring(0, $Max - 1) + [char]0x2026
}

function Get-LevelColor([double]$Value, [double]$Warn, [double]$Crit) {
    if ($Value -ge $Crit) { return 'Red' }
    if ($Value -ge $Warn) { return 'Yellow' }
    return 'Green'
}

function Write-Section([string]$Title) {
    Write-Host ''
    Write-Host " $Title " -ForegroundColor Black -BackgroundColor Cyan
}

function Write-KV([string]$Key, [string]$Value, [string]$Color = 'White') {
    Write-Host ('  {0,-11}' -f $Key) -NoNewline -ForegroundColor Gray
    Write-Host $Value -ForegroundColor $Color
}

function Write-Bar {
    param([string]$Label, [object]$Pct, [string]$Extra = '', [double]$Warn = 60, [double]$Crit = 85)
    Write-Host ('  {0,-15}' -f $Label) -NoNewline -ForegroundColor Gray
    if ($null -eq $Pct) { Write-Host 'no disponible' -ForegroundColor DarkGray; return }
    $p = [math]::Max(0, [math]::Min(100, [double]$Pct))
    $w = 30
    $fill = [int][math]::Round($p / 100 * $w)
    Write-Host (([string][char]0x2588) * $fill) -NoNewline -ForegroundColor (Get-LevelColor $p $Warn $Crit)
    Write-Host (([string][char]0x2591) * ($w - $fill)) -NoNewline -ForegroundColor DarkGray
    Write-Host (' {0,5:N1}%  {1}' -f $p, $Extra)
}

function Write-PcBanner {
    Write-Host ''
    Write-Host '  ╔═══════════════════════════════════════════════╗' -ForegroundColor Cyan
    Write-Host '  ║   PCDoctor · ¿por qué va lenta mi PC?         ║' -ForegroundColor Cyan
    Write-Host '  ╚═══════════════════════════════════════════════╝' -ForegroundColor Cyan
    Write-Host ('  {0:dddd dd/MM/yyyy HH:mm}' -f (Get-Date)) -ForegroundColor DarkGray
}

# ─────────────────────────────────────────────────────────────────────────────
#  Recolección de datos
# ─────────────────────────────────────────────────────────────────────────────

# Foto de todos los procesos con contadores acumulados (CPU en unidades de 100 ns, E/S en bytes).
function Get-ProcSnapshot {
    $map = @{}
    $procs = Get-CimInstance -ClassName Win32_Process -Property ProcessId, Name, KernelModeTime, UserModeTime,
                                                             ReadTransferCount, WriteTransferCount, WorkingSetSize, ExecutablePath
    foreach ($p in $procs) { $map[[int]$p.ProcessId] = $p }
    [pscustomobject]@{ Ticks = [DateTime]::UtcNow.Ticks; Procs = $map }
}

# "Memoria" tal como la muestra el Administrador de tareas (working set privado).
function Get-PrivateWorkingSet {
    $h = @{}
    $data = Get-CimInstance -ClassName Win32_PerfRawData_PerfProc_Process -Property IDProcess, Name, WorkingSetPrivate
    foreach ($d in $data) {
        if ($d.Name -ne '_Total' -and $d.Name -ne 'Idle') { $h[[int]$d.IDProcess] = [double]$d.WorkingSetPrivate }
    }
    return $h
}

# Contadores crudos del sistema (independientes del idioma de Windows).
function Get-SysRaw {
    [pscustomobject]@{
        Cpu  = Get-CimInstance -ClassName Win32_PerfRawData_PerfOS_Processor -Filter "Name='_Total'"
        Disk = Get-CimInstance -ClassName Win32_PerfRawData_PerfDisk_PhysicalDisk -Filter "Name='_Total'"
        Mem  = Get-CimInstance -ClassName Win32_PerfRawData_PerfOS_Memory
    }
}

function Get-SysRates($A, $B) {
    $r = [pscustomobject]@{ CpuPct = $null; DiskBusyPct = $null; DiskBps = $null; PagesPerSec = $null }

    if ($A.Cpu -and $B.Cpu) {
        $dt = [double]$B.Cpu.Timestamp_Sys100NS - [double]$A.Cpu.Timestamp_Sys100NS
        if ($dt -gt 0) {
            $idle = ([double]$B.Cpu.PercentProcessorTime - [double]$A.Cpu.PercentProcessorTime) / $dt
            $r.CpuPct = [math]::Max(0, [math]::Min(100, 100 * (1 - $idle)))
        }
    }
    if ($A.Disk -and $B.Disk) {
        $base = $B.Disk.PSObject.Properties['PercentIdleTime_Base']
        if ($base -and $null -ne $base.Value) {
            $dt = [double]$B.Disk.PercentIdleTime_Base - [double]$A.Disk.PercentIdleTime_Base
        } else {
            $dt = [double]$B.Disk.Timestamp_Sys100NS - [double]$A.Disk.Timestamp_Sys100NS
        }
        if ($dt -gt 0) {
            $idle = ([double]$B.Disk.PercentIdleTime - [double]$A.Disk.PercentIdleTime) / $dt
            $r.DiskBusyPct = [math]::Max(0, [math]::Min(100, 100 * (1 - $idle)))
        }
        $freq = [double]$B.Disk.Frequency_PerfTime
        $dp = [double]$B.Disk.Timestamp_PerfTime - [double]$A.Disk.Timestamp_PerfTime
        if ($freq -gt 0 -and $dp -gt 0) {
            $r.DiskBps = [math]::Max(0, ([double]$B.Disk.DiskBytesPersec - [double]$A.Disk.DiskBytesPersec) / ($dp / $freq))
        }
    }
    if ($A.Mem -and $B.Mem) {
        $freq = [double]$B.Mem.Frequency_PerfTime
        $dp = [double]$B.Mem.Timestamp_PerfTime - [double]$A.Mem.Timestamp_PerfTime
        if ($freq -gt 0 -and $dp -gt 0) {
            $r.PagesPerSec = [math]::Max(0, ([double]$B.Mem.PagesPersec - [double]$A.Mem.PagesPersec) / ($dp / $freq))
        }
    }
    return $r
}

# Uso por proceso entre dos fotos. CPU% normalizado: 100% = todos los núcleos al máximo.
function Get-ProcRates($A, $B, $PrivWS) {
    $dt = [double]($B.Ticks - $A.Ticks)
    if ($dt -le 0) { $dt = 1 }
    $sec = $dt / 1e7
    foreach ($id in @($B.Procs.Keys)) {
        if ($id -eq 0 -or $id -eq $PID) { continue }
        $p1 = $B.Procs[$id]
        $p0 = $A.Procs[$id]
        $cpu1 = [double]$p1.KernelModeTime + [double]$p1.UserModeTime
        $io1  = [double]$p1.ReadTransferCount + [double]$p1.WriteTransferCount
        if ($p0 -and $p0.Name -eq $p1.Name) {
            $cpu0 = [double]$p0.KernelModeTime + [double]$p0.UserModeTime
            $io0  = [double]$p0.ReadTransferCount + [double]$p0.WriteTransferCount
        } else { $cpu0 = 0; $io0 = 0 }

        $ram = if ($PrivWS -and $PrivWS.ContainsKey($id)) { $PrivWS[$id] } else { [double]$p1.WorkingSetSize }
        [pscustomobject]@{
            Id   = $id
            Name = ($p1.Name -replace '\.exe$', '')
            Cpu  = [math]::Max(0, ($cpu1 - $cpu0) / $dt / $script:Cores * 100)
            IOps = [math]::Max(0, ($io1 - $io0) / $sec)
            Ram  = $ram
            Path = $p1.ExecutablePath
        }
    }
}

function Group-Apps($Rows) {
    $Rows | Group-Object -Property Name | ForEach-Object {
        $g = $_.Group
        [pscustomobject]@{
            Name  = $_.Name
            Count = $_.Count
            Cpu   = [double]($g | Measure-Object -Property Cpu  -Sum).Sum
            Ram   = [double]($g | Measure-Object -Property Ram  -Sum).Sum
            IOps  = [double]($g | Measure-Object -Property IOps -Sum).Sum
            Path  = ($g | Where-Object { $_.Path } | Select-Object -First 1).Path
        }
    }
}

function Get-PowerPlan {
    $out = (powercfg /getactivescheme 2>$null) -join ' '
    $plan = [pscustomobject]@{ Guid = $null; Name = $null }
    if ($out -match '([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})') { $plan.Guid = $Matches[1].ToLower() }
    if ($out -match '\(([^)]+)\)\s*\*?\s*$') { $plan.Name = $Matches[1] }
    return $plan
}

function Get-DisabledStartupNames {
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $roots = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved',
             'HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved'
    foreach ($r in $roots) {
        foreach ($sub in 'Run', 'Run32', 'StartupFolder') {
            $key = Get-Item -Path "$r\$sub" -ErrorAction SilentlyContinue
            if (-not $key) { continue }
            foreach ($n in $key.GetValueNames()) {
                $v = $key.GetValue($n)
                if ($v -is [byte[]] -and $v.Length -gt 0 -and ($v[0] % 2) -eq 1) { [void]$set.Add($n) }
            }
        }
    }
    return , $set
}

# ─────────────────────────────────────────────────────────────────────────────
#  Tablas
# ─────────────────────────────────────────────────────────────────────────────
function Get-RowColor($Row, [string]$Mode, [double]$TotalRam) {
    switch ($Mode) {
        'Cpu' { return Get-LevelColor $Row.Cpu 10 25 }
        'Ram' { return Get-LevelColor ($Row.Ram / $TotalRam * 100) 10 25 }
        'IO'  { return Get-LevelColor ($Row.IOps / 1MB) 5 50 }
    }
    return 'White'
}

function Write-AppTable($Apps, [string]$Mode, [int]$N, [double]$TotalRam, [switch]$ShowPath) {
    $sortProp = @{ Cpu = 'Cpu'; Ram = 'Ram'; IO = 'IOps' }[$Mode]
    Write-Host ('  {0,-32} {1,5} {2,7} {3,10} {4,11}' -f 'Aplicación', 'Proc.', 'CPU %', 'RAM', 'E/S por s') -ForegroundColor DarkCyan
    $sel = $Apps | Sort-Object -Property $sortProp -Descending | Select-Object -First $N
    foreach ($a in $sel) {
        $line = '  {0,-32} {1,5} {2,7:N1} {3,10} {4,11}' -f (Limit-Text $a.Name 32), $a.Count, $a.Cpu, (Format-Size $a.Ram), (Format-Size $a.IOps)
        Write-Host $line -ForegroundColor (Get-RowColor $a $Mode $TotalRam)
        if ($ShowPath -and $a.Path -and $a.Cpu -ge 1) {
            Write-Host ('      {0}' -f (Limit-Text $a.Path 90)) -ForegroundColor DarkGray
        }
    }
}

# ─────────────────────────────────────────────────────────────────────────────
#  Modo reporte
# ─────────────────────────────────────────────────────────────────────────────
function Invoke-Report {
    $script:Findings.Clear()
    Write-PcBanner

    # ── Sistema ────────────────────────────────────────────────────────────
    Write-Section 'SISTEMA'
    $os      = Get-CimInstance Win32_OperatingSystem
    $cs      = Get-CimInstance Win32_ComputerSystem
    $cpu     = Get-CimInstance Win32_Processor | Select-Object -First 1
    $gpus    = @(Get-CimInstance Win32_VideoController)
    $dimms   = @(Get-CimInstance Win32_PhysicalMemory)
    $slots   = (Get-CimInstance Win32_PhysicalMemoryArray | Measure-Object -Property MemoryDevices -Sum).Sum
    $battery = Get-CimInstance Win32_Battery | Select-Object -First 1
    $plan    = Get-PowerPlan
    $totalRam = [double]$os.TotalVisibleMemorySize * 1KB
    $uptime   = (Get-Date) - $os.LastBootUpTime

    Write-KV 'Equipo'  ('{0}  ({1} {2})' -f $env:COMPUTERNAME, $cs.Manufacturer, $cs.Model)
    Write-KV 'Windows' ('{0}  build {1}' -f $os.Caption, $os.BuildNumber)
    Write-KV 'CPU'     ('{0}  ({1} núcleos / {2} hilos)' -f "$($cpu.Name)".Trim(), $cpu.NumberOfCores, $cpu.NumberOfLogicalProcessors)

    $speed = ($dimms | ForEach-Object { if ($_.ConfiguredClockSpeed) { $_.ConfiguredClockSpeed } else { $_.Speed } } |
              Where-Object { $_ } | Select-Object -First 1)
    $ramText = '{0}  en {1} módulo(s)' -f (Format-Size $totalRam), $dimms.Count
    if ($slots) { $ramText += " de $slots ranuras" }
    if ($speed) { $ramText += "  @ $speed MHz" }
    Write-KV 'RAM' $ramText

    # RAM a velocidad JEDEC base = perfil XMP/DOCP/EXPO apagado en el BIOS (muy común).
    $memType = ($dimms | Select-Object -First 1).SMBIOSMemoryType
    if ($speed) {
        if ($memType -eq 26 -and $speed -le 2400) {
            Add-Finding WARN ("La RAM DDR4 corre a {0} MHz (velocidad base)" -f $speed) 'Casi seguro el perfil XMP/DOCP está apagado. Actívalo en el BIOS (en ASUS: Ai Tweaker > Ai Overclock Tuner > D.O.C.P.) para que corra a la velocidad de la etiqueta (3200/3600). En Ryzen esto mejora bastante el rendimiento porque el Infinity Fabric va ligado a la RAM.' -Id RAM_XMP
        } elseif ($memType -eq 34 -and $speed -le 4800) {
            Add-Finding WARN ("La RAM DDR5 corre a {0} MHz (velocidad base)" -f $speed) 'Probablemente el perfil XMP/EXPO está apagado. Actívalo en el BIOS para que corra a la velocidad de la etiqueta.' -Id RAM_XMP
        }
    }

    foreach ($g in $gpus) {
        $gColor = if ($g.Name -match 'Basic Display|Básico') { 'Yellow' } else { 'White' }
        Write-KV 'GPU' $g.Name $gColor
        if ($g.Name -match 'Basic Display|Básico') {
            Add-Finding WARN 'La tarjeta de video usa el driver genérico de Microsoft' 'Instala el driver oficial de tu GPU (NVIDIA/AMD/Intel o el del fabricante de la laptop). Sin él, la interfaz y los videos van lentos.' -Id GPU_DRIVER
        }
    }
    $dedicated = $gpus | Where-Object { $_.Name -match 'NVIDIA|Radeon RX|Intel\(R\) Arc' } | Select-Object -First 1
    $hags = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers' -Name HwSchMode).HwSchMode
    if ($dedicated -and $hags -ne 2) {
        Add-Finding INFO 'Programación de GPU acelerada por hardware desactivada' ('Tu {0} la admite: reduce latencia y es necesaria para Frame Generation en juegos.' -f $dedicated.Name) -Id GPU_HAGS
    }

    $upColor = if ($uptime.TotalDays -ge 7) { 'Yellow' } else { 'White' }
    Write-KV 'Encendido' ('{0} d {1} h {2} min  (último arranque: {3:dd/MM HH:mm})' -f $uptime.Days, $uptime.Hours, $uptime.Minutes, $os.LastBootUpTime) $upColor

    $planText = if ($plan.Name) { $plan.Name } else { 'desconocido' }
    if ($battery) {
        $onBattery = ($battery.BatteryStatus -eq 1)
        $planText += '  |  Batería {0}%{1}' -f $battery.EstimatedChargeRemaining, $(if ($onBattery) { ' (desconectada)' } else { ' (cargador conectado)' })
        if ($onBattery) {
            Add-Finding INFO 'La laptop está funcionando con batería' 'Con batería Windows reduce el rendimiento del CPU. Conecta el cargador para comparar.' -Id ON_BATTERY
        }
    }
    Write-KV 'Energía' $planText

    if (-not $script:IsAdmin) {
        Write-Host '  (Sin permisos de administrador: algunos procesos del sistema y la temperatura no serán visibles)' -ForegroundColor DarkGray
    }

    # ── Medición ───────────────────────────────────────────────────────────
    Write-Host ''
    Write-Host "  Midiendo actividad durante $Seconds s (úsalo mientras la PC está lenta)" -NoNewline -ForegroundColor Cyan
    $snapA = Get-ProcSnapshot
    $sysA  = Get-SysRaw
    for ($i = 0; $i -lt $Seconds; $i++) { Start-Sleep -Seconds 1; Write-Host '.' -NoNewline -ForegroundColor Cyan }
    $snapB = Get-ProcSnapshot
    $sysB  = Get-SysRaw
    $procInfo = Get-CimInstance Win32_PerfFormattedData_Counters_ProcessorInformation -Filter "Name='_Total'"
    $privWS = Get-PrivateWorkingSet
    Write-Host ' listo' -ForegroundColor Green

    $rows = @(Get-ProcRates $snapA $snapB $privWS)
    $apps = @(Group-Apps $rows)
    $sys  = Get-SysRates $sysA $sysB

    # ── Recursos ───────────────────────────────────────────────────────────
    Write-Section 'USO DE RECURSOS (promedio de la medición)'
    $os2 = Get-CimInstance Win32_OperatingSystem
    $ramUsed = $totalRam - [double]$os2.FreePhysicalMemory * 1KB
    $ramPct  = $ramUsed / $totalRam * 100
    $commitLimit = [double]$os2.TotalVirtualMemorySize * 1KB
    $commitUsed  = $commitLimit - [double]$os2.FreeVirtualMemory * 1KB
    $commitPct   = if ($commitLimit -gt 0) { $commitUsed / $commitLimit * 100 } else { $null }

    Write-Bar 'CPU' $sys.CpuPct ("$($script:Cores) hilos") 65 85
    Write-Bar 'RAM' $ramPct ('{0} de {1}' -f (Format-Size $ramUsed), (Format-Size $totalRam)) 80 90
    Write-Bar 'Mem. virtual' $commitPct ('{0} de {1} (RAM + paginación)' -f (Format-Size $commitUsed), (Format-Size $commitLimit)) 80 90
    $diskExtra = if ($null -ne $sys.DiskBps) { '{0}/s transferidos' -f (Format-Size $sys.DiskBps) } else { '' }
    Write-Bar 'Disco ocupado' $sys.DiskBusyPct $diskExtra 70 90
    if ($null -ne $sys.PagesPerSec) {
        $pgColor = Get-LevelColor $sys.PagesPerSec 1000 3000
        Write-Host ('  {0,-15}' -f 'Paginación') -NoNewline -ForegroundColor Gray
        Write-Host ('{0:N0} páginas/s' -f $sys.PagesPerSec) -NoNewline -ForegroundColor $pgColor
        Write-Host '  (alto y sostenido = falta RAM)' -ForegroundColor DarkGray
    }
    $freqPct = $null
    if ($procInfo -and $procInfo.PercentofMaximumFrequency) {
        $freqPct = [double]$procInfo.PercentofMaximumFrequency
        Write-Host ('  {0,-15}' -f 'Frecuencia CPU') -NoNewline -ForegroundColor Gray
        Write-Host ('{0} MHz  ({1}% de la máxima permitida)' -f $procInfo.ProcessorFrequency, $freqPct) -ForegroundColor (Get-LevelColor (100 - $freqPct) 20 40)
    }

    # Hallazgos de recursos
    $topCpuApp = $apps | Sort-Object Cpu -Descending | Select-Object -First 1
    $topRamApp = $apps | Sort-Object Ram -Descending | Select-Object -First 1
    if ($null -ne $sys.CpuPct) {
        if ($sys.CpuPct -ge 85) {
            Add-Finding CRIT ('CPU saturada ({0:N0}% en promedio)' -f $sys.CpuPct) ('El mayor consumidor es "{0}" con {1:N1}%. Cierra o investiga ese programa.' -f $topCpuApp.Name, $topCpuApp.Cpu) -Id CPU_HIGH -Data @{ App = $topCpuApp.Name }
        } elseif ($sys.CpuPct -ge 65) {
            Add-Finding WARN ('CPU muy ocupada ({0:N0}% en promedio)' -f $sys.CpuPct) ('El mayor consumidor es "{0}" con {1:N1}%.' -f $topCpuApp.Name, $topCpuApp.Cpu) -Id CPU_HIGH -Data @{ App = $topCpuApp.Name }
        }
    }
    $smallRam = $totalRam -le 8.5GB
    if ($ramPct -ge 90) {
        $adv = 'Windows está usando el disco como RAM y todo se vuelve lento. "{0}" usa {1}.' -f $topRamApp.Name, (Format-Size $topRamApp.Ram)
        if ($smallRam) { $adv += ' Con {0} de RAM, ampliar a 16 GB es la mejora más notable.' -f (Format-Size $totalRam) }
        Add-Finding CRIT ('RAM casi llena ({0:N0}%)' -f $ramPct) $adv -Id RAM_HIGH -Data @{ App = $topRamApp.Name }
    } elseif ($ramPct -ge 80) {
        $adv = '"{0}" es lo que más usa ({1}).' -f $topRamApp.Name, (Format-Size $topRamApp.Ram)
        if ($smallRam) { $adv += ' Con {0} de RAM vas justo; 16 GB es lo recomendable hoy.' -f (Format-Size $totalRam) }
        Add-Finding WARN ('RAM alta ({0:N0}%)' -f $ramPct) $adv -Id RAM_HIGH -Data @{ App = $topRamApp.Name }
    }
    if ($null -ne $commitPct -and $commitPct -ge 90) {
        Add-Finding CRIT ('Memoria virtual casi agotada ({0:N0}%)' -f $commitPct) 'Los programas pueden cerrarse o congelarse. Cierra apps, y deja que Windows administre el tamaño del archivo de paginación.' -Id COMMIT_HIGH
    }
    if ($null -ne $sys.PagesPerSec -and $sys.PagesPerSec -ge 1500 -and $ramPct -ge 75) {
        Add-Finding WARN ('Mucha paginación ({0:N0} páginas/s)' -f $sys.PagesPerSec) 'La RAM no alcanza y Windows está leyendo del disco constantemente. Cierra apps pesadas o agrega RAM.' -Id PAGING
    }
    if ($null -ne $sys.DiskBusyPct) {
        if ($sys.DiskBusyPct -ge 90) {
            Add-Finding CRIT ('Disco saturado ({0:N0}% del tiempo ocupado)' -f $sys.DiskBusyPct) 'El disco es el cuello de botella. Revisa la tabla de E/S abajo para ver quién lo usa.' -Id DISK_BUSY
        } elseif ($sys.DiskBusyPct -ge 70) {
            Add-Finding WARN ('Disco muy ocupado ({0:N0}%)' -f $sys.DiskBusyPct) 'Revisa la tabla de E/S abajo para ver quién lo usa.' -Id DISK_BUSY
        }
    }
    if ($null -ne $freqPct -and $freqPct -lt 80 -and $null -ne $sys.CpuPct -and $sys.CpuPct -ge 30) {
        Add-Finding WARN ('El CPU está limitado al {0}% de su frecuencia máxima' -f $freqPct) 'Causas típicas: sobrecalentamiento (limpia polvo / cambia pasta térmica), plan de energía de ahorro, batería o cargador de poca potencia.' -Id CPU_THROTTLE
    }
    if ($plan.Guid -eq 'a1841308-3544-414c-b0f6-ed3a1c3ee87e') {
        Add-Finding WARN 'Plan de energía "Economizador"' 'Limita el CPU a propósito. Cámbialo a "Equilibrado" o "Alto rendimiento" en Opciones de energía (powercfg.cpl).' -Id POWER_SAVER
    }
    if ($uptime.TotalDays -ge 7) {
        Add-Finding WARN ('La PC lleva {0:N0} días sin reiniciar' -f [math]::Floor($uptime.TotalDays)) 'Reinicia (no "Apagar"): libera memoria con fugas y termina actualizaciones pendientes.' -Id UPTIME
    }
    $fastBoot = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -Name HiberbootEnabled).HiberbootEnabled
    if ($fastBoot -eq 1 -and $uptime.TotalDays -ge 3) {
        Add-Finding INFO 'El "Inicio rápido" está activado' 'Con inicio rápido, "Apagar" no reinicia Windows por completo; por eso el tiempo encendido es alto. Usa "Reiniciar" cuando la notes lenta.' -Id FAST_STARTUP
    }

    # ── Tablas de procesos ─────────────────────────────────────────────────
    Write-Section ('MÁS CPU  (agrupado por aplicación; 100% = todos los núcleos)')
    Write-AppTable $apps 'Cpu' $Top $totalRam -ShowPath

    Write-Section 'MÁS RAM  (memoria privada, como el Administrador de tareas)'
    Write-AppTable $apps 'Ram' $Top $totalRam

    $ioApps = @($apps | Where-Object { $_.IOps -ge 256KB })
    if ($ioApps.Count -gt 0) {
        Write-Section 'MÁS ENTRADA/SALIDA  (disco + red + dispositivos)'
        Write-AppTable $ioApps 'IO' ([math]::Min($Top, 8)) $totalRam
    }

    # Hallazgos por aplicación
    foreach ($a in $apps) {
        $hint = $script:ProcHints[$a.Name]
        if ($a.Cpu -ge 50) {
            Add-Finding CRIT ('"{0}" consume {1:N0}% del CPU total' -f $a.Name, $a.Cpu) $(if ($hint) { $hint } else { 'Si no lo reconoces o no lo estás usando, ciérralo e investiga su ruta.' }) -Id APP_CPU -Data @{ App = $a.Name; Path = $a.Path }
        } elseif ($a.Cpu -ge 20) {
            Add-Finding WARN ('"{0}" consume {1:N0}% del CPU total' -f $a.Name, $a.Cpu) $(if ($hint) { $hint } else { 'Si no lo estás usando, ciérralo.' }) -Id APP_CPU -Data @{ App = $a.Name; Path = $a.Path }
        }
        if ($a.Ram / $totalRam -ge 0.25) {
            Add-Finding WARN ('"{0}" ocupa {1} de RAM ({2:N0}% del total)' -f $a.Name, (Format-Size $a.Ram), ($a.Ram / $totalRam * 100)) $(if ($hint) { $hint } else { 'Ciérralo si no lo usas.' }) -Id APP_RAM -Data @{ App = $a.Name; Path = $a.Path }
        }
        if ($a.IOps -ge 50MB) {
            Add-Finding INFO ('"{0}" mueve {1}/s de datos' -f $a.Name, (Format-Size $a.IOps)) $(if ($hint) { $hint } else { 'Si es una copia o descarga, es normal que el disco se sienta lento mientras termina.' }) -Id APP_IO -Data @{ App = $a.Name; Path = $a.Path }
        }
    }
    foreach ($r in $rows) {
        if ($r.Cpu -ge 5 -and $r.Path -and $r.Path -match '\\(Temp|AppData\\Local\\Temp|Users\\Public|ProgramData)\\[^\\]+\.exe$') {
            Add-Finding WARN ('"{0}" (PID {1}) consume CPU desde una carpeta inusual' -f $r.Name, $r.Id) ('Ruta: {0}. Los mineros y malware suelen ejecutarse desde ahí; analízalo con Defender o súbelo a VirusTotal.' -f $r.Path) -Id SUSPICIOUS_PROC -Data @{ App = $r.Name; ProcId = $r.Id; Path = $r.Path }
        }
    }

    # ── ¿Qué son estos procesos? ───────────────────────────────────────────
    $interesting = @()
    $interesting += $apps | Sort-Object Cpu  -Descending | Select-Object -First 6 | Where-Object { $_.Cpu -ge 1 }
    $interesting += $apps | Sort-Object Ram  -Descending | Select-Object -First 5
    $interesting += $ioApps | Sort-Object IOps -Descending | Select-Object -First 3
    $names = $interesting | ForEach-Object { $_.Name } | Where-Object { $script:ProcHints.ContainsKey($_) } | Select-Object -Unique
    if ($names) {
        Write-Section '¿QUÉ SON ESTOS PROCESOS?'
        foreach ($n in $names) {
            Write-Host ('  {0}: ' -f $n) -NoNewline -ForegroundColor White
            Write-Host $script:ProcHints[$n] -ForegroundColor Gray
        }
    }

    # ── svchost por dentro ─────────────────────────────────────────────────
    $hosts = @($rows | Where-Object { $_.Name -eq 'svchost' -and $_.Cpu -ge 1 } | Sort-Object Cpu -Descending | Select-Object -First 5)
    if ($hosts.Count -gt 0) {
        Write-Section 'SERVICIOS DENTRO DE SVCHOST QUE CONSUMEN CPU'
        $svcs = @(Get-CimInstance Win32_Service -Filter "State='Running'" -Property Name, DisplayName, ProcessId)
        foreach ($h in $hosts) {
            $inside = @($svcs | Where-Object { $_.ProcessId -eq $h.Id })
            Write-Host ('  PID {0,-6} {1,5:N1}% CPU' -f $h.Id, $h.Cpu) -ForegroundColor (Get-LevelColor $h.Cpu 10 25)
            foreach ($s in $inside) {
                $sh = $script:ServiceHints[$s.Name]
                Write-Host ('      {0} ({1})' -f $s.DisplayName, $s.Name) -NoNewline
                if ($sh) { Write-Host "  - $sh" -ForegroundColor DarkGray } else { Write-Host '' }
            }
        }
    }

    # ── Discos ─────────────────────────────────────────────────────────────
    Write-Section 'DISCOS'
    $vols = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3')
    foreach ($v in $vols) {
        if (-not $v.Size) { continue }
        $usedPct = (1 - [double]$v.FreeSpace / [double]$v.Size) * 100
        $label = '{0} {1}' -f $v.DeviceID, (Limit-Text $v.VolumeName 10)
        Write-Bar $label $usedPct ('{0} libres de {1}' -f (Format-Size $v.FreeSpace), (Format-Size $v.Size)) 80 90
        $freePct = 100 - $usedPct
        $isSys = ($v.DeviceID -eq $env:SystemDrive)
        if ($isSys -and ($freePct -lt 10 -or [double]$v.FreeSpace -lt 15GB)) {
            Add-Finding CRIT ('Poco espacio en {0} ({1} libres)' -f $v.DeviceID, (Format-Size $v.FreeSpace)) 'Windows necesita espacio para paginación y actualizaciones. Usa "Liberador de espacio" (cleanmgr), vacía Descargas y desinstala lo que no uses.' -Id DISK_SPACE -Data @{ Drive = $v.DeviceID }
        } elseif ($freePct -lt 15) {
            Add-Finding WARN ('{0} está al {1:N0}% de capacidad' -f $v.DeviceID, $usedPct) 'Libera espacio: un disco casi lleno se vuelve más lento.' -Id DISK_SPACE -Data @{ Drive = $v.DeviceID }
        }
    }

    $pds = @(Get-PhysicalDisk | Sort-Object DeviceId)
    $sysDiskNum = (Get-Partition -DriveLetter $env:SystemDrive.TrimEnd(':') | Select-Object -First 1).DiskNumber
    foreach ($d in $pds) {
        $media = "$($d.MediaType)"
        if ($media -eq 'Unspecified' -and "$($d.BusType)" -eq 'NVMe') { $media = 'SSD' }
        $health = "$($d.HealthStatus)"
        $hColor = if ($health -eq 'Healthy') { 'Green' } elseif ($health) { 'Red' } else { 'Gray' }
        $isSysDisk = ($null -ne $sysDiskNum -and "$($d.DeviceId)" -eq "$sysDiskNum")
        Write-Host ('  Disco {0}: {1}  [{2}, {3}, {4}]{5}' -f $d.DeviceId, (Limit-Text $d.FriendlyName 34), $media, $d.BusType, (Format-Size $d.Size), $(if ($isSysDisk) { '  <- Windows' } else { '' })) -NoNewline
        Write-Host ('  salud: {0}' -f $(if ($health) { $health } else { 'n/d' })) -ForegroundColor $hColor
        if ($health -and $health -ne 'Healthy') {
            Add-Finding CRIT ('El disco "{0}" reporta salud: {1}' -f $d.FriendlyName, $health) 'Haz respaldo YA. Revisa el estado SMART con CrystalDiskInfo y planea reemplazarlo.' -Id DISK_HEALTH
        }
        if ($isSysDisk -and $media -eq 'HDD') {
            Add-Finding WARN 'Windows está instalado en un disco duro mecánico (HDD)' 'Es la causa de lentitud más común en PCs de más de 3 años. Clonar a un SSD (SATA o NVMe) es la mejora más grande que puedes hacer.' -Id DISK_HDD
        }
    }
    if ($pds.Count -eq 0) { Write-Host '  (No se pudo leer la información física de los discos)' -ForegroundColor DarkGray }

    # ── Programas de inicio ────────────────────────────────────────────────
    Write-Section 'PROGRAMAS QUE ARRANCAN CON WINDOWS'
    $disabled = Get-DisabledStartupNames
    $startup = @(Get-CimInstance Win32_StartupCommand | Where-Object {
        -not ($disabled.Contains("$($_.Name)") -or $disabled.Contains("$($_.Name).lnk") -or $disabled.Contains("$($_.Command)"))
    } | Sort-Object Name -Unique)
    if ($startup.Count -eq 0) {
        Write-Host '  Ninguno detectado.' -ForegroundColor Green
    } else {
        foreach ($s in ($startup | Select-Object -First 20)) {
            Write-Host ('  - {0,-34}' -f (Limit-Text $s.Name 34)) -NoNewline
            Write-Host (Limit-Text $s.Command 70) -ForegroundColor DarkGray
        }
        if ($startup.Count -gt 20) { Write-Host ('  ... y {0} más' -f ($startup.Count - 20)) -ForegroundColor DarkGray }
        $suColor = Get-LevelColor $startup.Count 8 15
        Write-Host ('  Total activos: {0}' -f $startup.Count) -ForegroundColor $suColor
        if ($startup.Count -ge 8) {
            Add-Finding WARN ('{0} programas arrancan con Windows' -f $startup.Count) 'Desactiva los que no necesitas en Administrador de tareas (Ctrl+Shift+Esc) > Aplicaciones de arranque. El arranque y la RAM lo agradecen.' -Id STARTUP_MANY
        }
    }

    # ── Temperatura ────────────────────────────────────────────────────────
    Write-Section 'TEMPERATURA'
    $temps = @()
    if ($script:IsAdmin) { $temps = @(Get-CimInstance -Namespace 'root/wmi' -ClassName MSAcpi_ThermalZoneTemperature) }
    if ($temps.Count -gt 0) {
        foreach ($t in $temps) {
            $c = [double]$t.CurrentTemperature / 10 - 273.15
            Write-Host ('  {0,-40}' -f (Limit-Text ($t.InstanceName -replace '^.*\\', '') 40)) -NoNewline
            Write-Host ('{0:N0} °C' -f $c) -ForegroundColor (Get-LevelColor $c 75 90)
            if ($c -ge 90) {
                Add-Finding WARN ('Temperatura alta: {0:N0} °C' -f $c) 'El CPU baja su velocidad para no quemarse. Limpia ventiladores, cambia la pasta térmica y no tapes las rejillas.' -Id TEMP_HIGH
            }
        }
        Write-Host '  (Sensor ACPI de la placa; puede no ser exacto. Para lecturas reales: HWiNFO o LibreHardwareMonitor)' -ForegroundColor DarkGray
    } else {
        $why = if ($script:IsAdmin) { 'el equipo no expone sensores por ACPI' } else { 'requiere ejecutar como administrador' }
        Write-Host "  No disponible ($why). Usa HWiNFO o LibreHardwareMonitor para verla." -ForegroundColor DarkGray
    }

    # ── Eventos de hardware ────────────────────────────────────────────────
    Write-Section 'EVENTOS DE HARDWARE (últimos 7 días)'
    $since = (Get-Date).AddDays(-7)
    $providers = 'disk', 'Ntfs', 'stornvme', 'storahci', 'iaStorAC', 'iaStorA', 'iaStorAVC',
                 'Microsoft-Windows-WHEA-Logger', 'Microsoft-Windows-Kernel-Processor-Power',
                 'Microsoft-Windows-Resource-Exhaustion-Detector'
    # Get-WinEvent lanza error terminante si el proveedor no existe en este equipo
    # o si no hay eventos, por eso cada consulta va en su propio try/catch.
    $events = foreach ($p in $providers) {
        try {
            Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = $p; Level = 1, 2, 3; StartTime = $since } -MaxEvents 200 -ErrorAction Stop
        } catch { }
    }
    $events = @($events | Where-Object { $_ })
    if ($events.Count -eq 0) {
        Write-Host '  Sin errores de disco, hardware, temperatura ni memoria. Bien.' -ForegroundColor Green
    } else {
        $groups = $events | Group-Object ProviderName, Id | Sort-Object Count -Descending
        foreach ($g in $groups) {
            $last = $g.Group | Sort-Object TimeCreated -Descending | Select-Object -First 1
            $msg = ("$($last.Message)" -split "`r?`n")[0]
            Write-Host ('  {0,4}x  {1} (ID {2})  último: {3:dd/MM HH:mm}' -f $g.Count, $last.ProviderName, $last.Id, $last.TimeCreated) -ForegroundColor Yellow
            if ($msg) { Write-Host ('         {0}' -f (Limit-Text $msg 100)) -ForegroundColor DarkGray }
        }
        $diskEv = @($events | Where-Object { $_.ProviderName -in 'disk', 'Ntfs', 'stornvme', 'storahci', 'iaStorAC', 'iaStorA', 'iaStorAVC' })
        if ($diskEv.Count -gt 0) {
            Add-Finding CRIT ('{0} errores/avisos de disco en 7 días' -f $diskEv.Count) 'Puede ser un disco fallando o un cable SATA flojo: causa congelamientos. Respalda tus datos, revisa SMART con CrystalDiskInfo y corre "chkdsk C: /scan".' -Id DISK_ERRORS
        }
        if (@($events | Where-Object { $_.ProviderName -eq 'Microsoft-Windows-Kernel-Processor-Power' -and $_.Id -eq 37 }).Count -gt 0) {
            Add-Finding WARN 'El firmware ha limitado la velocidad del CPU' 'Windows registró que el BIOS/firmware bajó la frecuencia: casi siempre es temperatura o alimentación. Limpia el equipo y revisa el cargador/fuente.' -Id CPU_FW_THROTTLE
        }
        if (@($events | Where-Object { $_.ProviderName -eq 'Microsoft-Windows-Resource-Exhaustion-Detector' }).Count -gt 0) {
            Add-Finding WARN 'Windows se quedó sin memoria virtual recientemente' 'El mensaje del evento indica qué programas consumían más. Cierra apps o agrega RAM.' -Id MEM_EXHAUSTED
        }
        if (@($events | Where-Object { $_.ProviderName -eq 'Microsoft-Windows-WHEA-Logger' }).Count -gt 0) {
            Add-Finding WARN 'Errores de hardware (WHEA) registrados' 'Pueden causar tirones o pantallazos. Revisa overclock/XMP, actualiza BIOS y drivers de chipset.' -Id WHEA
        }
    }

    # ── Diagnóstico ────────────────────────────────────────────────────────
    # ── Reporte en JSON para el optimizador ────────────────────────────────────────────────────────────
    try {
        $dir = Join-Path $env:LOCALAPPDATA 'PCDoctor'
        if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        $pick = { param($list) @($list | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Count = $_.Count; Cpu = [math]::Round($_.Cpu, 1); RamMB = [math]::Round($_.Ram / 1MB); IOKBs = [math]::Round($_.IOps / 1KB); Path = $_.Path } }) }
        $report = [pscustomobject]@{
            Version     = 1
            Time        = (Get-Date).ToString('s')
            Computer    = $env:COMPUTERNAME
            Seconds     = $Seconds
            CpuPct      = $sys.CpuPct
            RamPct      = [math]::Round($ramPct, 1)
            RamTotalGB  = [math]::Round($totalRam / 1GB, 1)
            RamSpeedMHz = $speed
            DiskBusyPct = $sys.DiskBusyPct
            UptimeDays  = [math]::Round($uptime.TotalDays, 1)
            PowerPlan   = $plan.Guid
            StartupCount = $startup.Count
            TopCpu      = & $pick ($apps | Sort-Object Cpu -Descending | Select-Object -First 10)
            TopRam      = & $pick ($apps | Sort-Object Ram -Descending | Select-Object -First 10)
            Findings    = @($script:Findings | Sort-Object Order | Select-Object Level, Id, Title, Advice, Data)
        }
        $json = ConvertTo-Json -InputObject $report -Depth 6
        [IO.File]::WriteAllText((Join-Path $dir 'ultimo_reporte.json'), $json, (New-Object System.Text.UTF8Encoding $false))
    } catch {
        Write-Host "  (No se pudo guardar el reporte JSON: $($_.Exception.Message))" -ForegroundColor DarkGray
    }

    Write-Section 'DIAGNÓSTICO'
    $sorted = @($script:Findings | Sort-Object Order)
    if ($sorted.Count -eq 0) {
        Write-Host '  No se detectó un cuello de botella claro durante la medición.' -ForegroundColor Green
        Write-Host '  Si la lentitud es intermitente, deja corriendo "-Monitor" y obsérvalo justo cuando ocurra.' -ForegroundColor Gray
    } else {
        $labels = @{ CRIT = @('[CRÍTICO] ', 'Red'); WARN = @('[ATENCIÓN]', 'Yellow'); INFO = @('[INFO]    ', 'Cyan') }
        foreach ($f in $sorted) {
            $l = $labels[$f.Level]
            Write-Host ('  {0} ' -f $l[0]) -NoNewline -ForegroundColor $l[1]
            Write-Host $f.Title -ForegroundColor White
            Write-Host ('              -> {0}' -f $f.Advice) -ForegroundColor Gray
        }
        $crit = @($sorted | Where-Object Level -eq 'CRIT').Count
        $warn = @($sorted | Where-Object Level -eq 'WARN').Count
        Write-Host ''
        $tail = if ($crit -gt 0) { ' Atiende primero los críticos.' } elseif ($warn -gt 0) { ' Nada urgente: son mejoras recomendadas.' } else { ' Todo en orden.' }
        Write-Host ('  Resumen: {0} crítico(s), {1} advertencia(s).{2}' -f $crit, $warn, $tail) -ForegroundColor White
        if (-not $FromOptimizer) {
            Write-Host '  Para aplicar las correcciones usa 4) Optimizador en el menú principal.' -ForegroundColor Cyan
        }
    }
    Write-Host ''
}

# ─────────────────────────────────────────────────────────────────────────────
#  Modo monitor en vivo
# ─────────────────────────────────────────────────────────────────────────────
function Wait-OrKey([int]$Seconds) {
    # Espera, pero vuelve antes si se presiona Q o Esc.
    $end = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $end) {
        try {
            if ([Console]::KeyAvailable) {
                $k = [Console]::ReadKey($true)
                if ($k.Key -eq 'Q' -or $k.Key -eq 'Escape') { return $true }
            }
        } catch { }
        Start-Sleep -Milliseconds 100
    }
    return $false
}

function Invoke-Monitor {
    $totalRam = [double](Get-CimInstance Win32_OperatingSystem).TotalVisibleMemorySize * 1KB
    Write-Host 'Iniciando monitor...' -ForegroundColor Cyan
    $prev = Get-ProcSnapshot
    $prevSys = Get-SysRaw
    try { [Console]::CursorVisible = $false } catch {}
    try {
        while ($true) {
            if (Wait-OrKey $Interval) { return }
            $cur = Get-ProcSnapshot
            $curSys = Get-SysRaw
            $pws = Get-PrivateWorkingSet
            $rows = @(Get-ProcRates $prev $cur $pws)
            $sys = Get-SysRates $prevSys $curSys
            $os = Get-CimInstance Win32_OperatingSystem -Property FreePhysicalMemory
            $ramUsed = $totalRam - [double]$os.FreePhysicalMemory * 1KB

            Clear-Host
            Write-Host (' PCDoctor · monitor en vivo   {0:HH:mm:ss}   cada {1}s   Q para volver ' -f (Get-Date), $Interval) -ForegroundColor Black -BackgroundColor Cyan
            Write-Host ''
            Write-Bar 'CPU' $sys.CpuPct ("$($script:Cores) hilos") 65 85
            Write-Bar 'RAM' ($ramUsed / $totalRam * 100) ('{0} de {1}' -f (Format-Size $ramUsed), (Format-Size $totalRam)) 80 90
            $dx = if ($null -ne $sys.DiskBps) { '{0}/s' -f (Format-Size $sys.DiskBps) } else { '' }
            Write-Bar 'Disco ocupado' $sys.DiskBusyPct $dx 70 90
            Write-Host ''
            Write-Host ('  {0,7}  {1,-30} {2,7} {3,10} {4,11}' -f 'PID', 'Proceso', 'CPU %', 'RAM', 'E/S por s') -ForegroundColor DarkCyan
            foreach ($r in ($rows | Sort-Object Cpu -Descending | Select-Object -First $Top)) {
                Write-Host ('  {0,7}  {1,-30} {2,7:N1} {3,10} {4,11}' -f $r.Id, (Limit-Text $r.Name 30), $r.Cpu, (Format-Size $r.Ram), (Format-Size $r.IOps)) -ForegroundColor (Get-LevelColor $r.Cpu 10 25)
            }
            Write-Host ''
            Write-Host '  Más RAM (agrupado por aplicación):' -ForegroundColor DarkCyan
            foreach ($a in (Group-Apps $rows | Sort-Object Ram -Descending | Select-Object -First 5)) {
                Write-Host ('    {0,-30} {1,10}  ({2} proc.)' -f (Limit-Text $a.Name 30), (Format-Size $a.Ram), $a.Count) -ForegroundColor (Get-LevelColor ($a.Ram / $totalRam * 100) 10 25)
            }
            Write-Host ''
            Write-Host '  Para cerrar un proceso:  Stop-Process -Id <PID>' -ForegroundColor DarkGray

            $prev = $cur
            $prevSys = $curSys
        }
    } finally {
        try { [Console]::CursorVisible = $true } catch {}
    }
}


###############################################################################
#  PARTE 2: DIAGNÓSTICO DE RED E INTERNET
###############################################################################

$script:DownEstimated = $false

# ─────────────────────────────────────────────────────────────────────────────
#  Salida
# ─────────────────────────────────────────────────────────────────────────────


function Write-NetKV([string]$Key, [string]$Value, [string]$Color = 'White') {
    Write-Host ('  {0,-17}' -f $Key) -NoNewline -ForegroundColor Gray
    Write-Host $Value -ForegroundColor $Color
}
function Format-Mbps($v) { if ($null -eq $v) { 'n/d' } elseif ($v -ge 1000) { '{0:N2} Gbps' -f ($v / 1000) } else { '{0:N1} Mbps' -f $v } }
function Format-Ms($v)   { if ($null -eq $v) { '  n/d' } else { '{0,5:N0}' -f $v } }
function ConvertTo-Number([string]$s) {
    $d = 0.0
    if ([double]::TryParse(($s -replace ',', '.' -replace '[^\d\.]', ''), [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$d)) { return $d }
    return $null
}

# ─────────────────────────────────────────────────────────────────────────────
#  Pruebas
# ─────────────────────────────────────────────────────────────────────────────
function Test-Latency([string]$Target, [int]$Count = 25, [int]$Timeout = 1000) {
    $ping  = New-Object System.Net.NetworkInformation.Ping
    $times = New-Object System.Collections.Generic.List[double]
    $lost  = 0
    for ($i = 0; $i -lt $Count; $i++) {
        try {
            $r = $ping.Send($Target, $Timeout)
            if ($r.Status -eq 'Success') { $times.Add([double]$r.RoundtripTime) } else { $lost++ }
        } catch { $lost++ }
        Start-Sleep -Milliseconds 120
    }
    $jitter = $null
    if ($times.Count -ge 2) {
        $diffs = for ($i = 1; $i -lt $times.Count; $i++) { [math]::Abs($times[$i] - $times[$i - 1]) }
        $jitter = ($diffs | Measure-Object -Average).Average
    }
    $m = if ($times.Count) { $times | Measure-Object -Average -Minimum -Maximum } else { $null }
    [pscustomobject]@{
        Target  = $Target
        Sent    = $Count
        Lost    = $lost
        LossPct = [math]::Round($lost / $Count * 100, 1)
        Min     = $(if ($m) { $m.Minimum } else { $null })
        Avg     = $(if ($m) { [math]::Round($m.Average, 1) } else { $null })
        Max     = $(if ($m) { $m.Maximum } else { $null })
        Jitter  = $(if ($null -ne $jitter) { [math]::Round($jitter, 1) } else { $null })
    }
}

function Test-Dns([string]$Server, [string[]]$Names) {
    $times = New-Object System.Collections.Generic.List[double]
    $fail = 0
    foreach ($n in $Names) {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        try {
            $null = Resolve-DnsName -Name $n -Server $Server -Type A -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop
            $sw.Stop(); $times.Add($sw.Elapsed.TotalMilliseconds)
        } catch { $fail++ }
    }
    [pscustomobject]@{
        Server = $Server
        Avg    = $(if ($times.Count) { [math]::Round(($times | Measure-Object -Average).Average, 0) } else { $null })
        Max    = $(if ($times.Count) { [math]::Round(($times | Measure-Object -Maximum).Maximum, 0) } else { $null })
        Fail   = $fail
        Count  = $Names.Count
    }
}

function Invoke-SpeedRun {
    param([ValidateSet('down', 'up')][string]$Mode, [int]$Streams, [long]$BytesEach, $Client, [string]$PingTarget)
    $tasks = New-Object System.Collections.Generic.List[object]
    $sw = [Diagnostics.Stopwatch]::StartNew()
    if ($Mode -eq 'down') {
        for ($i = 0; $i -lt $Streams; $i++) { $tasks.Add($Client.GetByteArrayAsync("https://speed.cloudflare.com/__down?bytes=$BytesEach")) }
    } else {
        $payload = New-Object byte[] $BytesEach
        (New-Object Random).NextBytes($payload)
        for ($i = 0; $i -lt $Streams; $i++) {
            $tasks.Add($Client.PostAsync('https://speed.cloudflare.com/__up', [System.Net.Http.ByteArrayContent]::new($payload)))
        }
    }
    # Latencia mientras la conexión está saturada (bufferbloat).
    $pinger = New-Object System.Net.NetworkInformation.Ping
    $lat = New-Object System.Collections.Generic.List[double]
    while (@($tasks | Where-Object { -not $_.IsCompleted }).Count -gt 0) {
        try { $r = $pinger.Send($PingTarget, 800); if ($r.Status -eq 'Success') { $lat.Add([double]$r.RoundtripTime) } } catch { }
        Start-Sleep -Milliseconds 150
    }
    $sw.Stop()

    $bytes = 0; $err = $null
    foreach ($t in $tasks) {
        if ($t.Status -eq 'RanToCompletion') {
            if ($Mode -eq 'down') { $bytes += $t.Result.Length }
            elseif ($t.Result.IsSuccessStatusCode) { $bytes += $BytesEach }
            else { $err = "HTTP $([int]$t.Result.StatusCode)" }
        } else {
            $ex = $t.Exception
            while ($ex.InnerException) { $ex = $ex.InnerException }
            $err = $ex.Message
        }
    }
    $sec = $sw.Elapsed.TotalSeconds
    [pscustomobject]@{
        Mbps    = $(if ($sec -gt 0 -and $bytes -gt 0) { $bytes * 8 / $sec / 1e6 } else { $null })
        Seconds = $sec
        Bytes   = $bytes
        Error   = $err
        Loaded  = $(if ($lat.Count) { ($lat | Measure-Object -Average).Average } else { $null })
    }
}

function Get-WifiInfo {
    $out = @(netsh wlan show interfaces 2>$null)
    if (-not $out) { return $null }
    $h = [ordered]@{}
    foreach ($line in $out) {
        if ($line -match '^\s*([^:]+?)\s*:\s*(.*)$') {
            $k = $Matches[1].Trim(); if (-not $h.Contains($k)) { $h[$k] = $Matches[2].Trim() }
        }
    }
    $pick = { param($rx) foreach ($k in $h.Keys) { if ($k -match $rx) { return $h[$k] } } return $null }
    [pscustomobject]@{
        Raw       = ($out -join "`n")
        State     = & $pick '^(State|Estado)$'
        SSID      = & $pick '^SSID$'
        BSSID     = & $pick '^(AP BSSID|BSSID)$'
        Radio     = & $pick 'Radio type|Tipo de radio'
        Band      = & $pick '^(Band|Banda)$'
        Channel   = & $pick '^(Channel|Canal)$'
        Signal    = ConvertTo-Number (& $pick '^(Signal|Se.{1,2}al|Intensidad.*)$')
        RxMbps    = ConvertTo-Number (& $pick 'Receive rate|recep')
        TxMbps    = ConvertTo-Number (& $pick 'Transmit rate|transm')
        Auth      = & $pick 'Authentication|Autenticaci'
    }
}

# ─────────────────────────────────────────────────────────────────────────────
#  Reporte
# ─────────────────────────────────────────────────────────────────────────────
function Invoke-NetReport {
    $script:Findings.Clear()
    $script:DownEstimated = $false
    Write-Host ''
    Write-Host '  ╔═══════════════════════════════════════════════╗' -ForegroundColor Cyan
    Write-Host '  ║   PCDoctor Red · ¿por qué va lento Internet?  ║' -ForegroundColor Cyan
    Write-Host '  ╚═══════════════════════════════════════════════╝' -ForegroundColor Cyan
    Write-Host ('  {0:dddd dd/MM/yyyy HH:mm}' -f (Get-Date)) -ForegroundColor DarkGray

    if ($PlanMbps -le 0 -and -not $NoSpeedTest) {
        $a = Read-Host '  ¿Cuántos Mbps de bajada tienes contratados? (Enter para omitir)'
        if ($a -match '^\d+$') { $script:PlanMbps = [int]$a } else { $script:PlanMbps = 0 }
    } else { $script:PlanMbps = $PlanMbps }
    $plan = $script:PlanMbps

    # ── Adaptador ──────────────────────────────────────────────────────────
    Write-Section 'ADAPTADOR DE RED'
    $ipcfgs   = @(Get-NetIPConfiguration)
    $physical = @(Get-NetAdapter -Physical | Where-Object Status -eq 'Up')
    $pa = $physical | Where-Object { $idx = $_.ifIndex; $ipcfgs | Where-Object { $_.InterfaceIndex -eq $idx -and $_.IPv4DefaultGateway } } | Select-Object -First 1
    if (-not $pa) { $pa = $physical | Select-Object -First 1 }
    if (-not $pa) {
        Write-Host '  No hay ningún adaptador físico conectado (cable desconectado o Wi-Fi apagado).' -ForegroundColor Red
        Add-Finding CRIT 'No hay ningún adaptador de red conectado' 'Revisa que el cable esté bien conectado o que el Wi-Fi esté encendido. Si el adaptador no aparece en el Administrador de dispositivos, reinstala su driver.' -Id NO_ADAPTER
        return
    }
    $cfg    = $ipcfgs | Where-Object { $_.InterfaceIndex -eq $pa.ifIndex } | Select-Object -First 1
    $isWifi = ("$($pa.MediaType) $($pa.PhysicalMediaType)" -match '802\.11|Wireless|Inal')
    $ipv4   = @($cfg.IPv4Address | ForEach-Object { $_.IPAddress }) | Select-Object -First 1
    $gw     = @($cfg.IPv4DefaultGateway | ForEach-Object { $_.NextHop }) | Select-Object -First 1

    $route = Find-NetRoute -RemoteIPAddress '1.1.1.1' | Where-Object { $_.InterfaceIndex } | Select-Object -First 1
    $routeAdapter = if ($route) { Get-NetAdapter -InterfaceIndex $route.InterfaceIndex } else { $null }
    $dnsIdx = if ($routeAdapter) { $routeAdapter.ifIndex } else { $pa.ifIndex }
    $dnsServers = @((Get-DnsClientServerAddress -InterfaceIndex $dnsIdx -AddressFamily IPv4).ServerAddresses | Where-Object { $_ })

    Write-NetKV 'Adaptador' ('{0}  ({1})' -f $pa.Name, $pa.InterfaceDescription)
    Write-NetKV 'Tipo' $(if ($isWifi) { 'Wi-Fi' } else { 'Ethernet (cable)' })
    Write-NetKV 'Enlace' $pa.LinkSpeed
    Write-NetKV 'MAC' $pa.MacAddress
    $drvDate = [datetime]::MinValue
    $hasDate = [datetime]::TryParse("$($pa.DriverDate)", [ref]$drvDate)
    $drvAge  = if ($hasDate) { ((Get-Date) - $drvDate).TotalDays / 365 } else { $null }
    Write-NetKV 'Driver' ('{0} {1}  ({2})' -f $pa.DriverProvider, $pa.DriverVersion, $(if ($hasDate) { $drvDate.ToString('dd/MM/yyyy') } else { 'fecha n/d' })) $(if ($drvAge -ge 3) { 'Yellow' } else { 'White' })
    Write-NetKV 'IP' ('{0}   puerta de enlace: {1}' -f $(if ($ipv4) { $ipv4 } else { 'ninguna' }), $(if ($gw) { $gw } else { 'ninguna' }))
    Write-NetKV 'DNS' $(if ($dnsServers.Count) { $dnsServers -join ', ' } else { 'ninguno' })

    if ($drvAge -ge 3) {
        Add-Finding INFO ('El driver de red tiene {0:N0} años' -f [math]::Floor($drvAge)) 'Descarga el driver más reciente del fabricante del chip (Intel, Realtek, MediaTek, Killer) o de tu placa madre. Los drivers viejos causan cortes y velocidades bajas.' -Id NET_DRIVER_OLD
    }
    if ($ipv4 -like '169.254.*') {
        Add-Finding CRIT 'Windows no obtuvo IP del router (dirección 169.254.x.x)' 'El DHCP del router no responde. Reinicia el router y ejecuta: ipconfig /release && ipconfig /renew' -Id NET_APIPA
    }
    if (-not $gw) {
        Add-Finding CRIT 'El adaptador no tiene puerta de enlace' 'No hay ruta hacia el router. Revisa la conexión o reinicia el router.' -Id NET_NO_GATEWAY
    }

    if ($routeAdapter -and $routeAdapter.ifIndex -ne $pa.ifIndex) {
        Write-Host ''
        Write-Host ('  El tráfico a Internet sale por: {0} ({1})' -f $routeAdapter.Name, $routeAdapter.InterfaceDescription) -ForegroundColor Yellow
        Add-Finding WARN ('Tu tráfico sale por una VPN o adaptador virtual: {0}' -f $routeAdapter.InterfaceDescription) 'Las pruebas de Internet, DNS y velocidad miden la VPN, no tu conexión real. Desconéctala y repite la prueba para comparar; si sin VPN va bien, el cuello de botella es el servidor VPN.' -Id NET_VPN -Data @{ Adapter = $routeAdapter.InterfaceDescription }
    }
    $others = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.ifIndex -ne $pa.ifIndex })
    if ($others.Count) {
        Write-Host ('  Otros adaptadores activos: {0}' -f (($others | ForEach-Object { $_.Name }) -join ', ')) -ForegroundColor DarkGray
    }

    # Ethernet: velocidad de enlace y duplex
    $linkMbps = [double]$pa.Speed / 1e6
    if (-not $isWifi) {
        if ($linkMbps -gt 0 -and $linkMbps -le 100) {
            Add-Finding WARN ('El cable negocia solo a {0:N0} Mbps' -f $linkMbps) 'Una tarjeta Gigabit que conecta a 100 Mbps casi siempre significa cable dañado, cable Cat5 viejo (con solo 4 hilos) o un puerto 10/100 del router. Prueba con otro cable Cat5e/Cat6 y otro puerto.' -Id NET_LINK_100 -Data @{ LinkMbps = $linkMbps }
        }
        if ($pa.FullDuplex -eq $false) {
            Add-Finding WARN 'El enlace está en half-duplex' 'Provoca colisiones y lentitud. Revisa el cable o fija "Velocidad y dúplex" en Auto Negociación en las propiedades avanzadas del adaptador.' -Id NET_HALF_DUPLEX
        }
    }

    # Ahorro de energía
    $adv = @(Get-NetAdapterAdvancedProperty -Name $pa.Name)
    $eee = $adv | Where-Object { $_.DisplayName -match 'Energy.Efficient|Green Ethernet|EEE|Ahorro de energ|Energ.a eficiente|Power Saving' -and "$($_.DisplayValue)" -match 'Enabled|Habilitad|On|Activ' } | Select-Object -First 1
    if ($eee) {
        Write-NetKV 'Ahorro energía' ('{0}: {1}' -f $eee.DisplayName, $eee.DisplayValue) 'Yellow'
        Add-Finding INFO ('"{0}" está activado en el adaptador' -f $eee.DisplayName) 'Es conocido por causar microcortes y picos de latencia. Desactívalo en Administrador de dispositivos > tu adaptador > Opciones avanzadas.' -Id NET_EEE -Data @{ Property = $eee.DisplayName; Adapter = $pa.Name }
    }
    $pm = Get-NetAdapterPowerManagement -Name $pa.Name
    if ($pm -and "$($pm.AllowComputerToTurnOffDevice)" -eq 'Enabled') {
        Write-NetKV 'Energía' 'Windows puede apagar el adaptador para ahorrar energía' 'Yellow'
        Add-Finding INFO 'Windows puede apagar el adaptador para ahorrar energía' 'Si se desconecta al volver de suspensión o tras un rato sin uso, desmarca esa opción en Administrador de dispositivos > tu adaptador > Administración de energía.' -Id NET_POWER_OFF -Data @{ Adapter = $pa.Name }
    }

    # ── Wi-Fi ──────────────────────────────────────────────────────────────
    $wifi = $null
    if ($isWifi) {
        Write-Section 'WI-FI'
        $wifi = Get-WifiInfo
        if ($wifi -and $wifi.Raw -match 'ubicaci|location') {
            Write-Host '  Windows oculta los datos del Wi-Fi porque los servicios de ubicación están desactivados.' -ForegroundColor Yellow
            Write-Host '  Actívalos en Configuración > Privacidad > Ubicación para ver señal, canal y redes vecinas.' -ForegroundColor Gray
        }
        if ($wifi) {
            Write-NetKV 'Red' $(if ($wifi.SSID) { $wifi.SSID } else { 'n/d' })
            if ($null -ne $wifi.Signal) {
                Write-NetKV 'Señal' ('{0}%' -f $wifi.Signal) (Get-LevelColor (100 - $wifi.Signal) 40 60)
            }
            Write-NetKV 'Estándar' ('{0}   banda: {1}   canal: {2}' -f $wifi.Radio, $(if ($wifi.Band) { $wifi.Band } else { 'n/d' }), $wifi.Channel)
            Write-NetKV 'Velocidad Wi-Fi' ('bajada {0}  /  subida {1}  (lo que negocia con el router)' -f (Format-Mbps $wifi.RxMbps), (Format-Mbps $wifi.TxMbps))

            if ($null -ne $wifi.Signal) {
                if ($wifi.Signal -lt 40) {
                    Add-Finding CRIT ('Señal Wi-Fi muy débil ({0}%)' -f $wifi.Signal) 'Acércate al router, quita obstáculos (paredes, metal, peceras) o usa un repetidor/mesh. Para una PC de escritorio, un cable o un adaptador PCIe con antenas externas es lo ideal.' -Id WIFI_WEAK
                } elseif ($wifi.Signal -lt 60) {
                    Add-Finding WARN ('Señal Wi-Fi regular ({0}%)' -f $wifi.Signal) 'Con menos de 60% la velocidad baja mucho y aumentan los reintentos. Mejora la ubicación del router o de la antena.' -Id WIFI_WEAK
                }
            }
            $ch = [int](ConvertTo-Number $wifi.Channel)
            $is24 = ("$($wifi.Band)" -match '2[\.,]4') -or ($ch -ge 1 -and $ch -le 14)
            if ($is24 -and "$($wifi.Radio)" -match '802\.11(ac|ax|be)') {
                Add-Finding WARN 'Estás conectado en 2.4 GHz aunque tu tarjeta soporta 5 GHz' 'La banda de 2.4 GHz es más lenta y saturada. Si tu router tiene red de 5 GHz (a veces con "_5G" en el nombre), conéctate a ella.' -Id WIFI_24GHZ
            }
            if ($null -ne $wifi.RxMbps -and $wifi.RxMbps -lt 100) {
                Add-Finding INFO ('El Wi-Fi negocia solo {0}' -f (Format-Mbps $wifi.RxMbps)) 'Esa es la velocidad máxima teórica entre tu PC y el router; en la práctica obtendrás la mitad o menos.' -Id WIFI_LOW_RATE
            }

            # Redes vecinas en el mismo canal
            $nets = @(netsh wlan show networks mode=bssid 2>$null)
            $chans = @($nets | ForEach-Object { if ($_ -match '^\s*(Channel|Canal)\s*:\s*(\d+)') { [int]$Matches[2] } })
            if ($chans.Count -gt 0 -and $ch -gt 0) {
                $same = @($chans | Where-Object { $_ -eq $ch }).Count - 1
                $overlap = if ($is24) { @($chans | Where-Object { [math]::Abs($_ - $ch) -lt 5 }).Count - 1 } else { $same }
                Write-NetKV 'Vecinos' ('{0} puntos de acceso visibles; {1} en tu canal o canales solapados' -f $chans.Count, [math]::Max(0, $overlap)) (Get-LevelColor $overlap 3 6)
                if ($is24 -and $overlap -ge 4) {
                    Add-Finding WARN ('Canal Wi-Fi saturado ({0} redes interfieren en el canal {1})' -f $overlap, $ch) 'Entra a la configuración del router y cambia el canal de 2.4 GHz a 1, 6 u 11 (el menos usado), o mejor usa 5 GHz.' -Id WIFI_CONGESTION
                }
            }
        }
    }

    # ── Tráfico en segundo plano ───────────────────────────────────────────
    Write-Section 'TRÁFICO EN SEGUNDO PLANO (3 s)'
    $s0 = Get-NetAdapterStatistics -Name $pa.Name
    Start-Sleep -Seconds 3
    $s1 = Get-NetAdapterStatistics -Name $pa.Name
    $bgRx = ([double]$s1.ReceivedBytes - [double]$s0.ReceivedBytes) * 8 / 3 / 1e6
    $bgTx = ([double]$s1.SentBytes - [double]$s0.SentBytes) * 8 / 3 / 1e6
    Write-NetKV 'Bajando' (Format-Mbps $bgRx) (Get-LevelColor $bgRx 2 10)
    Write-NetKV 'Subiendo' (Format-Mbps $bgTx) (Get-LevelColor $bgTx 1 5)
    $conns = @(Get-NetTCPConnection -State Established | Where-Object { $_.RemoteAddress -notmatch '^(127\.|::1|0\.0\.0\.0)' } |
               Group-Object OwningProcess | Sort-Object Count -Descending | Select-Object -First 6)
    if ($conns.Count) {
        Write-Host '  Programas con más conexiones abiertas:' -ForegroundColor DarkCyan
        foreach ($c in $conns) {
            $pn = (Get-Process -Id ([int]$c.Name)).ProcessName
            Write-Host ('    {0,-28} {1,4} conexiones' -f (Limit-Text $(if ($pn) { $pn } else { "PID $($c.Name)" }) 28), $c.Count)
        }
    }
    if ($bgRx -ge 2 -or $bgTx -ge 1) {
        $who = (Get-Process -Id ([int]($conns | Select-Object -First 1).Name)).ProcessName
        Add-Finding WARN ('Hay tráfico en segundo plano ({0} bajando / {1} subiendo)' -f (Format-Mbps $bgRx), (Format-Mbps $bgTx)) ('Algo está usando la conexión mientras pruebas (actualizaciones de Windows/Steam, OneDrive, torrents). El que más conexiones tiene es "{0}". Ciérralo y repite la prueba.' -f $who) -Id NET_BACKGROUND
    }

    # ── Latencia ───────────────────────────────────────────────────────────
    Write-Section 'LATENCIA Y PÉRDIDA DE PAQUETES'
    Write-Host '  Midiendo (25 pings a cada destino)...' -ForegroundColor DarkGray
    $gwTest = if ($gw) { Test-Latency $gw 25 } else { $null }
    $cfTest = Test-Latency '1.1.1.1' 25
    $ggTest = Test-Latency '8.8.8.8' 25
    Write-Host ('  {0,-24} {1,8} {2,6} {3,6} {4,6} {5,7}' -f 'Destino', 'Pérdida', 'Mín', 'Prom', 'Máx', 'Jitter') -ForegroundColor DarkCyan
    $rows = @()
    if ($gwTest) { $rows += , @("Router ($gw)", $gwTest) }
    $rows += , @('Cloudflare (1.1.1.1)', $cfTest)
    $rows += , @('Google (8.8.8.8)', $ggTest)
    foreach ($r in $rows) {
        $t = $r[1]
        $color = if ($t.LossPct -ge 5) { 'Red' } elseif ($t.LossPct -gt 0 -or ($t.Jitter -ge 20)) { 'Yellow' } else { 'Green' }
        Write-Host ('  {0,-24} {1,7:N0}% {2} {3} {4} {5}  ms' -f $r[0], $t.LossPct, (Format-Ms $t.Min), (Format-Ms $t.Avg), (Format-Ms $t.Max), (Format-Ms $t.Jitter)) -ForegroundColor $color
    }
    $inet = @($cfTest, $ggTest) | Sort-Object LossPct, Avg | Select-Object -First 1

    # ── DNS ────────────────────────────────────────────────────────────────
    Write-Section 'DNS (tiempo para resolver nombres)'
    $names = 'google.com', 'youtube.com', 'microsoft.com', 'cloudflare.com', 'github.com', 'wikipedia.org', 'amazon.com', 'whatsapp.net'
    $dnsTests = @()
    $cur = $dnsServers | Select-Object -First 1
    if ($cur) { $dnsTests += [pscustomobject]@{ Label = "Actual ($cur)"; R = (Test-Dns $cur $names); Current = $true } }
    foreach ($alt in @(@('Cloudflare', '1.1.1.1'), @('Google', '8.8.8.8'), @('Quad9', '9.9.9.9'))) {
        if ($alt[1] -ne $cur) { $dnsTests += [pscustomobject]@{ Label = "$($alt[0]) ($($alt[1]))"; R = (Test-Dns $alt[1] $names); Current = $false } }
    }
    foreach ($d in $dnsTests) {
        $avg = $d.R.Avg
        $color = if ($d.R.Fail -gt 0 -or $null -eq $avg) { 'Red' } else { Get-LevelColor $avg 60 150 }
        Write-Host ('  {0,-26} prom {1} ms   máx {2} ms   fallos {3}/{4}' -f $d.Label, (Format-Ms $avg), (Format-Ms $d.R.Max), $d.R.Fail, $d.R.Count) -ForegroundColor $color
    }
    $curDns = $dnsTests | Where-Object Current | Select-Object -First 1
    $bestAlt = $dnsTests | Where-Object { -not $_.Current -and $_.R.Fail -eq 0 -and $null -ne $_.R.Avg } | Sort-Object { $_.R.Avg } | Select-Object -First 1
    if ($curDns) {
        if ($curDns.R.Fail -ge 2) {
            Add-Finding WARN ('Tu DNS actual falla ({0} de {1} consultas)' -f $curDns.R.Fail, $curDns.R.Count) $(if ($bestAlt) { 'Cambia el DNS a {0}: páginas que "no cargan" o tardan en empezar suelen ser esto.' -f $bestAlt.Label } else { 'Revisa la configuración DNS del router.' }) -Id DNS_FAIL -Data @{ Best = "$($bestAlt.R.Server)" }
        } elseif ($bestAlt -and $curDns.R.Avg -gt 60 -and $bestAlt.R.Avg -lt $curDns.R.Avg * 0.6) {
            Add-Finding WARN ('Tu DNS es lento ({0} ms; {1} responde en {2} ms)' -f $curDns.R.Avg, $bestAlt.Label, $bestAlt.R.Avg) 'Cada página nueva tarda eso de más en empezar a cargar. Cambia el DNS del adaptador o, mejor, del router.' -Id DNS_SLOW -Data @{ Best = "$($bestAlt.R.Server)" }
        }
    }

    # ── Velocidad ──────────────────────────────────────────────────────────
    $down = $null; $up = $null; $grade = $null; $added = $null
    if (-not $NoSpeedTest) {
        Write-Section 'VELOCIDAD (servidor de Cloudflare más cercano)'
        try {
            Add-Type -AssemblyName System.Net.Http
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            [Net.ServicePointManager]::DefaultConnectionLimit = 32
            [Net.ServicePointManager]::Expect100Continue = $false
            $client = New-Object System.Net.Http.HttpClient
            $client.Timeout = [TimeSpan]::FromSeconds(90)
            [void]$client.DefaultRequestHeaders.UserAgent.TryParseAdd('PCDoctor-Red/1.0')

            Write-Host '  Bajada: prueba corta...' -NoNewline -ForegroundColor DarkGray
            $probe = Invoke-SpeedRun -Mode down -Streams 1 -BytesEach 10MB -Client $client -PingTarget '1.1.1.1'
            if ($probe.Error -or -not $probe.Mbps) { throw "No se pudo descargar: $($probe.Error)" }
            $total = [long][math]::Max(20MB, [math]::Min(400MB, $probe.Mbps * 1e6 / 8 * 8))
            $streams = if ($probe.Mbps -gt 200) { 6 } elseif ($probe.Mbps -gt 50) { 4 } else { 2 }
            $each = [long][math]::Min(100MB, [math]::Ceiling($total / $streams))
            Write-Host (' prueba completa ({0} conexiones x {1:N0} MB)...' -f $streams, ($each / 1MB)) -NoNewline -ForegroundColor DarkGray
            $down = Invoke-SpeedRun -Mode down -Streams $streams -BytesEach $each -Client $client -PingTarget '1.1.1.1'
            if ($down.Error -or -not $down.Mbps) {
                # Reintento con una sola conexión (algunos servidores/redes limitan conexiones paralelas).
                Write-Host (" falló ({0}); reintentando con 1 conexión..." -f $down.Error) -NoNewline -ForegroundColor Yellow
                Start-Sleep -Seconds 2
                $down = Invoke-SpeedRun -Mode down -Streams 1 -BytesEach ([long][math]::Min(50MB, $total)) -Client $client -PingTarget '1.1.1.1'
            }
            if ($down.Error -or -not $down.Mbps) {
                Write-Host (" falló ({0}); se usa la prueba corta como estimado" -f $down.Error) -ForegroundColor Yellow
                $down = $probe
                $script:DownEstimated = $true
            } else { Write-Host ' listo' -ForegroundColor Green }

            Write-Host '  Subida: prueba corta...' -NoNewline -ForegroundColor DarkGray
            $uprobe = Invoke-SpeedRun -Mode up -Streams 1 -BytesEach 3MB -Client $client -PingTarget '1.1.1.1'
            if (-not $uprobe.Error -and $uprobe.Mbps) {
                $utotal = [long][math]::Max(5MB, [math]::Min(100MB, $uprobe.Mbps * 1e6 / 8 * 6))
                $ustreams = if ($uprobe.Mbps -gt 50) { 4 } else { 2 }
                $ueach = [long][math]::Min(25MB, [math]::Ceiling($utotal / $ustreams))
                Write-Host ' prueba completa...' -NoNewline -ForegroundColor DarkGray
                $up = Invoke-SpeedRun -Mode up -Streams $ustreams -BytesEach $ueach -Client $client -PingTarget '1.1.1.1'
                Write-Host ' listo' -ForegroundColor Green
            } else { Write-Host " falló: $($uprobe.Error)" -ForegroundColor Red; $uprobe = [pscustomobject]@{ Bytes = 0 } }
            $client.Dispose()

            $dColor = if ($plan -gt 0) { Get-LevelColor (100 - $down.Mbps / $plan * 100) 30 50 } else { 'White' }
            Write-NetKV 'Bajada' ('{0}{1}{2}' -f (Format-Mbps $down.Mbps), $(if ($script:DownEstimated) { ' (estimado)' } else { '' }), $(if ($plan -gt 0) { '   ({0:N0}% de tus {1} Mbps contratados)' -f ($down.Mbps / $plan * 100), $plan } else { '' })) $dColor
            if ($up) { Write-NetKV 'Subida' (Format-Mbps $up.Mbps) }
            Write-Host ('  {0,-17}{1:N0} MB' -f 'Datos usados', (($probe.Bytes + $down.Bytes + $uprobe.Bytes + $(if ($up) { $up.Bytes } else { 0 })) / 1MB)) -ForegroundColor DarkGray

            # Bufferbloat: cuánto sube la latencia con la conexión llena.
            $loaded = @($down.Loaded, $(if ($up) { $up.Loaded })) | Where-Object { $null -ne $_ } | Measure-Object -Maximum
            if ($loaded.Count -and $null -ne $cfTest.Avg) {
                $added = [math]::Max(0, $loaded.Maximum - $cfTest.Avg)
                $grade = if ($added -lt 5) { 'A+' } elseif ($added -lt 30) { 'A' } elseif ($added -lt 60) { 'B' } elseif ($added -lt 200) { 'C' } elseif ($added -lt 400) { 'D' } else { 'F' }
                $gColor = if ($grade -in 'A+', 'A') { 'Green' } elseif ($grade -eq 'B') { 'Yellow' } else { 'Red' }
                Write-NetKV 'Bajo carga' ('latencia {0:N0} ms en reposo -> {1:N0} ms con la conexión llena  (+{2:N0} ms)  calificación {3}' -f $cfTest.Avg, $loaded.Maximum, $added, $grade) $gColor
                if ($grade -in 'C', 'D', 'F') {
                    Add-Finding WARN ('Bufferbloat alto (+{0:N0} ms cuando la conexión se usa, calificación {1})' -f $added, $grade) 'Por eso los juegos y videollamadas van mal cuando alguien descarga o sube algo. Activa SQM / QoS / "Smart Queue" en el router, o limita la velocidad de descargas grandes.' -Id NET_BUFFERBLOAT
                }
            }

            if ($plan -gt 0 -and $down.Mbps) {
                $ratio = $down.Mbps / $plan
                if ($ratio -lt 0.5) {
                    $why = 'Compara con una prueba por cable directo al router: si por cable sí llega, el problema es el Wi-Fi; si no, repórtalo a tu proveedor.'
                    if ($isWifi -and $wifi -and $wifi.RxMbps -and $wifi.RxMbps -lt $plan) { $why = 'Tu Wi-Fi negocia {0} con el router, menos que tu plan: el límite es el Wi-Fi, no tu proveedor. Usa 5 GHz, acércate o conecta por cable.' -f (Format-Mbps $wifi.RxMbps) }
                    elseif (-not $isWifi -and $linkMbps -gt 0 -and $linkMbps -lt $plan) { $why = 'Tu cable negocia a {0:N0} Mbps, menos que tu plan. Cambia el cable o el puerto.' -f $linkMbps }
                    $lvl = if ($ratio -lt 0.25) { 'CRIT' } else { 'WARN' }
                    Add-Finding $lvl ('Recibes {0:N0}% de la velocidad contratada ({1} de {2} Mbps)' -f ($ratio * 100), (Format-Mbps $down.Mbps), $plan) $why -Id NET_SLOW_SPEED -Data @{ Ratio = [math]::Round($ratio, 2) }
                }
            }
        } catch {
            Write-Host ''
            Write-Host "  No se pudo completar la prueba de velocidad: $($_.Exception.Message)" -ForegroundColor Red
            Write-Host '  (¿Firewall, proxy o filtro bloqueando speed.cloudflare.com?)' -ForegroundColor DarkGray
        }
    }

    # ── Errores y desconexiones ────────────────────────────────────────────
    Write-Section 'ERRORES DEL ADAPTADOR Y DESCONEXIONES (7 días)'
    $s2 = Get-NetAdapterStatistics -Name $pa.Name
    $pkts = [double]$s2.ReceivedUnicastPackets + [double]$s2.SentUnicastPackets
    $errs = [double]$s2.ReceivedPacketErrors + [double]$s2.OutboundPacketErrors
    $disc = [double]$s2.ReceivedDiscardedPackets + [double]$s2.OutboundDiscardedPackets
    $errsNow = $errs - ([double]$s0.ReceivedPacketErrors + [double]$s0.OutboundPacketErrors)
    $errRate = if ($pkts -gt 0) { $errs / $pkts * 100 } else { 0 }
    Write-NetKV 'Errores' ('{0:N0} paquetes con error desde que se conectó ({1:N3}%), {2:N0} durante esta prueba' -f $errs, $errRate, $errsNow) $(if ($errsNow -gt 0 -or $errRate -gt 0.1) { 'Red' } else { 'Green' })
    Write-NetKV 'Descartados' ('{0:N0} (suele ser tráfico ignorado; solo preocupa si es muy alto)' -f $disc) 'Gray'
    if ($errsNow -gt 10 -or $errRate -gt 0.1) {
        $adv2 = if ($isWifi) { 'En Wi-Fi suele ser interferencia o señal débil; si persiste con buena señal, actualiza o reinstala el driver.' } else { 'En cable esto es casi siempre el cable, el conector o el puerto. Cambia el cable y prueba otro puerto del router; si sigue, puede ser la tarjeta de red.' }
        Add-Finding WARN ('El adaptador registra errores de paquetes ({0:N3}%, {1:N0} nuevos durante la prueba)' -f $errRate, $errsNow) $adv2 -Id NET_PACKET_ERRORS
    }

    $since = (Get-Date).AddDays(-7)
    $wlanDisc = 0; $linkDown = 0; $dnsTimeouts = 0
    if ($isWifi) {
        try { $wlanDisc = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-WLAN-AutoConfig/Operational'; Id = 8003; StartTime = $since } -ErrorAction Stop).Count } catch { }
        Write-NetKV 'Desconexiones' ('{0} desconexiones del Wi-Fi (incluye suspensiones y apagados)' -f $wlanDisc) (Get-LevelColor $wlanDisc 15 40)
    }
    $drvProv = [IO.Path]::GetFileNameWithoutExtension("$($pa.DriverFileName)")
    if ($drvProv) {
        try {
            $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = $drvProv; StartTime = $since } -ErrorAction Stop)
            $linkDown = @($ev | Where-Object { $_.Id -eq 27 -or "$($_.Message)" -match 'disconnect|desconect' }).Count
        } catch { }
        Write-NetKV 'Caídas de enlace' ('{0} eventos de "enlace desconectado" del driver ({1})' -f $linkDown, $drvProv) (Get-LevelColor $linkDown 5 15)
    }
    try { $dnsTimeouts = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-DNS-Client'; Id = 1014; StartTime = $since } -ErrorAction Stop).Count } catch { }
    Write-NetKV 'Timeouts DNS' ('{0} nombres que no se pudieron resolver a tiempo' -f $dnsTimeouts) (Get-LevelColor $dnsTimeouts 20 100)

    if ($linkDown -ge 5) {
        Add-Finding WARN ('El enlace de red se cayó {0} veces en 7 días' -f $linkDown) 'Cortes de cable/puerto o el adaptador entrando en ahorro de energía. Revisa el cable, desactiva el ahorro de energía del adaptador y actualiza el driver.' -Id NET_LINK_DROPS
    }
    if ($isWifi -and $wlanDisc -ge 40) {
        Add-Finding WARN ('El Wi-Fi se desconectó {0} veces en 7 días' -f $wlanDisc) 'Muchas más de las que causarían las suspensiones normales. Suele ser señal débil, roaming entre puntos de acceso o el ahorro de energía del adaptador.' -Id WIFI_DROPS
    }
    if ($dnsTimeouts -ge 100) {
        Add-Finding WARN ('{0} timeouts de DNS en 7 días' -f $dnsTimeouts) 'Windows tuvo muchos problemas para resolver nombres. Cambiar a un DNS más fiable (1.1.1.1 / 8.8.8.8) suele arreglarlo.' -Id DNS_TIMEOUTS
    }

    # ── Configuración ──────────────────────────────────────────────────────
    Write-Section 'CONFIGURACIÓN DEL SISTEMA'
    $tcp = Get-NetTCPSetting -SettingName Internet
    if ($tcp) {
        $at = "$($tcp.AutoTuningLevelLocal)"
        Write-NetKV 'Ventana TCP' "ajuste automático: $at" $(if ($at -eq 'Normal') { 'Green' } else { 'Yellow' })
        if ($at -and $at -ne 'Normal') {
            Add-Finding WARN ("El ajuste automático de TCP está en '$at'") 'Limita la velocidad en descargas rápidas o con mucha latencia. Restáuralo con: netsh int tcp set global autotuninglevel=normal' -Id NET_AUTOTUNING
        }
    }
    $inetKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $proxyOn = (Get-ItemProperty -Path $inetKey -Name ProxyEnable).ProxyEnable
    $proxySrv = (Get-ItemProperty -Path $inetKey -Name ProxyServer).ProxyServer
    $pac = (Get-ItemProperty -Path $inetKey -Name AutoConfigURL).AutoConfigURL
    if ($proxyOn -eq 1 -or $pac) {
        $ptxt = if ($proxyOn -eq 1) { "proxy $proxySrv" } else { "script PAC $pac" }
        Write-NetKV 'Proxy' $ptxt 'Yellow'
        $padv = 'Todo el tráfico web pasa por ahí. Si no lo configuraste a propósito, desactívalo en Configuración > Red > Proxy.'
        if ("$proxySrv" -match '127\.0\.0\.1|localhost') { $padv = 'Apunta a tu propia PC: ¿quedó configurado para Burp/ZAP/Fiddler? Si la herramienta no está abierta, las páginas fallan o van lentas. Desactívalo en Configuración > Red > Proxy.' }
        Add-Finding WARN ("Proxy del sistema activado ($ptxt)") $padv -Id NET_PROXY -Data @{ Proxy = "$proxySrv" }
    } else {
        Write-NetKV 'Proxy' 'desactivado' 'Green'
    }
    $hostsFile = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    $hostLines = @(Get-Content -LiteralPath $hostsFile | Where-Object { $_ -match '^\s*[^#\s]' })
    $suspicious = @($hostLines | Where-Object { $_ -match '(google|microsoft|windowsupdate|bing|facebook|paypal|bank|banco|apple)\.' -and $_ -notmatch '^\s*(0\.0\.0\.0|127\.0\.0\.1)\s' })
    Write-NetKV 'Archivo hosts' ('{0} entradas activas' -f $hostLines.Count) $(if ($suspicious.Count) { 'Red' } else { 'White' })
    if ($suspicious.Count) {
        Add-Finding CRIT 'El archivo hosts redirige dominios conocidos a otras IPs' ('Entradas: {0}. Es típico de malware o de pruebas olvidadas. Revisa {1}.' -f (($suspicious | Select-Object -First 3) -join ' | '), $hostsFile) -Id NET_HOSTS
    }

    # ── ¿Dónde está el problema? ───────────────────────────────────────────
    Write-Section '¿DÓNDE ESTÁ EL PROBLEMA?'
    $wifiWeak = ($isWifi -and $wifi -and $null -ne $wifi.Signal -and $wifi.Signal -lt 60)
    $localState = 'N/D'
    if ($gwTest) {
        $gwAvgLimit = if ($isWifi) { 15 } else { 5 }
        $gwJitLimit = if ($isWifi) { 10 } else { 3 }
        if ($gwTest.LossPct -eq 100) { $localState = 'N/D' }
        elseif ($gwTest.LossPct -ge 5 -or $errsNow -gt 50) { $localState = 'MAL' }
        elseif ($gwTest.LossPct -gt 0 -or $gwTest.Avg -gt $gwAvgLimit -or $gwTest.Jitter -gt $gwJitLimit -or $wifiWeak) { $localState = 'REGULAR' }
        else { $localState = 'OK' }
        if ($gwTest.LossPct -eq 100) { Write-Host '  (El router no responde a ping; algunos lo bloquean a propósito, no siempre es un problema)' -ForegroundColor DarkGray }
    }
    $netState = if ($null -eq $inet.Avg) { 'MAL' } elseif ($inet.LossPct -ge 5 -or $inet.Avg -gt 150) { 'MAL' } elseif ($inet.LossPct -gt 0 -or $inet.Avg -gt 80 -or $inet.Jitter -gt 30) { 'REGULAR' } else { 'OK' }
    $dnsState = if (-not $curDns) { 'N/D' } elseif ($curDns.R.Fail -ge 2) { 'MAL' } elseif ($curDns.R.Avg -gt 100) { 'REGULAR' } else { 'OK' }
    $speedState = if (-not $down -or -not $down.Mbps) { 'N/D' } elseif ($plan -le 0) { 'OK' } elseif ($down.Mbps / $plan -lt 0.5) { 'MAL' } elseif ($down.Mbps / $plan -lt 0.8) { 'REGULAR' } else { 'OK' }

    $colors = @{ OK = 'Green'; REGULAR = 'Yellow'; MAL = 'Red'; 'N/D' = 'DarkGray' }
    Write-Host ''
    Write-Host '   Tu PC ' -NoNewline
    Write-Host ('──[{0}]──' -f $localState) -NoNewline -ForegroundColor $colors[$localState]
    Write-Host ' Router ' -NoNewline
    Write-Host ('──[{0}]──' -f $netState) -NoNewline -ForegroundColor $colors[$netState]
    Write-Host ' Internet'
    Write-Host '   DNS ' -NoNewline
    Write-Host "[$dnsState]" -NoNewline -ForegroundColor $colors[$dnsState]
    Write-Host '     Velocidad ' -NoNewline
    Write-Host "[$speedState]" -NoNewline -ForegroundColor $colors[$speedState]
    if ($grade) { Write-Host '     Bajo carga ' -NoNewline; Write-Host "[$grade]" -ForegroundColor $(if ($grade -in 'A+', 'A') { 'Green' } elseif ($grade -eq 'B') { 'Yellow' } else { 'Red' }) } else { Write-Host '' }
    Write-Host ''

    $verdict = $null
    if ($localState -eq 'MAL' -or ($localState -eq 'REGULAR' -and $netState -ne 'OK')) {
        $verdict = if ($isWifi) { 'El problema empieza entre tu PC y el router: es el Wi-Fi (señal, interferencia o distancia). Lo de Internet hereda ese problema.' }
                   else { 'El problema empieza entre tu PC y el router: revisa cable, puerto y driver del adaptador.' }
        Add-Finding $(if ($localState -eq 'MAL') { 'CRIT' } else { 'WARN' }) ('Pérdida/latencia entre tu PC y el router ({0}% pérdida, {1} ms, jitter {2} ms)' -f $gwTest.LossPct, $gwTest.Avg, $gwTest.Jitter) $verdict -Id NET_LOCAL
    } elseif ($netState -ne 'OK') {
        $verdict = 'Tu red local está bien; los problemas aparecen después del router (módem o proveedor). Reinicia el módem; si sigue, repórtalo a tu proveedor con estos datos.'
        Add-Finding $(if ($netState -eq 'MAL') { 'CRIT' } else { 'WARN' }) ('Pérdida/latencia hacia Internet ({0}% pérdida, {1} ms, jitter {2} ms) con la red local sana' -f $inet.LossPct, $inet.Avg, $inet.Jitter) $verdict -Id NET_ISP
    } elseif ($dnsState -ne 'OK') {
        $verdict = 'La conexión es estable pero el DNS es lento o falla: por eso las páginas tardan en empezar a cargar.'
    } elseif ($speedState -eq 'MAL' -or $speedState -eq 'REGULAR') {
        $verdict = 'La conexión es estable pero no llega a la velocidad contratada (revisa los detalles abajo).'
    } elseif ($grade -in 'C', 'D', 'F') {
        $verdict = 'La conexión es buena en reposo, pero se degrada cuando se usa a fondo (bufferbloat).'
    } else {
        $verdict = 'Tu conexión se ve sana en este momento. Si la lentitud es intermitente, repite la prueba justo cuando ocurra.'
    }
    Write-Host "  $verdict" -ForegroundColor White

    # ── Guardar JSON ───────────────────────────────────────────────────────
    try {
        $dir = Join-Path $env:LOCALAPPDATA 'PCDoctor'
        if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        $report = [pscustomobject]@{
            Version   = 1
            Time      = (Get-Date).ToString('s')
            Adapter   = $pa.InterfaceDescription
            IsWifi    = $isWifi
            Gateway   = $gw
            Dns       = $dnsServers
            Router    = $gwTest
            Internet  = $inet
            DownMbps  = $(if ($down) { [math]::Round($down.Mbps, 1) })
            UpMbps    = $(if ($up) { [math]::Round($up.Mbps, 1) })
            PlanMbps  = $plan
            Bufferbloat = $grade
            States    = @{ Local = $localState; Internet = $netState; Dns = $dnsState; Speed = $speedState }
            Findings  = @($script:Findings | Sort-Object Order | Select-Object Level, Id, Title, Advice, Data)
        }
        [IO.File]::WriteAllText((Join-Path $dir 'ultimo_red.json'), (ConvertTo-Json -InputObject $report -Depth 6), (New-Object System.Text.UTF8Encoding $false))
    } catch { }

    # ── Diagnóstico ────────────────────────────────────────────────────────
    Write-Section 'DIAGNÓSTICO'
    $sorted = @($script:Findings | Sort-Object Order)
    if ($sorted.Count -eq 0) {
        Write-Host '  No se encontraron problemas en el adaptador ni en la conexión.' -ForegroundColor Green
    } else {
        $labels = @{ CRIT = @('[CRÍTICO] ', 'Red'); WARN = @('[ATENCIÓN]', 'Yellow'); INFO = @('[INFO]    ', 'Cyan') }
        foreach ($f in $sorted) {
            $l = $labels[$f.Level]
            Write-Host ('  {0} ' -f $l[0]) -NoNewline -ForegroundColor $l[1]
            Write-Host $f.Title -ForegroundColor White
            Write-Host ('              -> {0}' -f $f.Advice) -ForegroundColor Gray
        }
    }
    Write-Host ''
}


###############################################################################
#  PARTE 3: OPTIMIZADOR
###############################################################################

$script:BackupDir  = Join-Path $env:LOCALAPPDATA 'PCDoctor'
$script:BackupFile = $null
$script:Changes    = New-Object System.Collections.Generic.List[object]

$PLAN_BALANCED = '381b4222-f694-41f0-9685-ff5bb260df2e'
$PLAN_HIGH     = '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'
$PLAN_SAVER    = 'a1841308-3544-414c-b0f6-ed3a1c3ee87e'
$PLAN_ULTIMATE = 'e9a42b02-d5df-448d-aa00-03f14749eb61'

# ─────────────────────────────────────────────────────────────────────────────
#  Utilidades
# ─────────────────────────────────────────────────────────────────────────────
function Write-Title([string]$Text) {
    Write-Host ''
    Write-Host " $Text " -ForegroundColor Black -BackgroundColor Cyan
    Write-Host ''
}
function Write-Ok([string]$t)   { Write-Host "  [OK] $t" -ForegroundColor Green }
function Write-Warn([string]$t) { Write-Host "  [!]  $t" -ForegroundColor Yellow }
function Write-Err([string]$t)  { Write-Host "  [X]  $t" -ForegroundColor Red }
function Write-Info([string]$t) { Write-Host "  $t" -ForegroundColor Gray }

function Confirm-Action([string]$Question) {
    $a = Read-Host "  $Question [s/N]"
    return ($a -match '^\s*(s|si|sí|y|yes)\s*$')
}
function Wait-Menu { Write-Host ''; [void](Read-Host '  Enter para volver al menú') }


function Get-DirSize([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return 0 }
    $s = (Get-ChildItem -LiteralPath $Path -Recurse -Force -File -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
    if ($s) { return [double]$s } else { return 0 }
}

function Get-FreeSpace {
    [double](Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'").FreeSpace
}

# ─────────────────────────────────────────────────────────────────────────────
#  Registro de cambios (para deshacer)
# ─────────────────────────────────────────────────────────────────────────────
function Save-Change([hashtable]$Change) {
    $Change.Time = (Get-Date).ToString('s')
    $script:Changes.Add([pscustomobject]$Change)
    if (-not $script:BackupFile) {
        if (-not (Test-Path $script:BackupDir)) { New-Item -ItemType Directory -Path $script:BackupDir -Force | Out-Null }
        $script:BackupFile = Join-Path $script:BackupDir ('cambios_{0:yyyyMMdd_HHmmss}.json' -f (Get-Date))
    }
    ConvertTo-Json -InputObject $script:Changes.ToArray() -Depth 5 | Set-Content -Path $script:BackupFile -Encoding UTF8
}

function Set-RegValue {
    param([string]$Path, [string]$Name, $Value, [string]$Kind, [string]$Desc)
    $old = $null; $oldKind = $null
    if (Test-Path -Path $Path) {
        $key = Get-Item -Path $Path
        if ($key.GetValueNames() -contains $Name) {
            $old = $key.GetValue($Name, $null, 'DoNotExpandEnvironmentNames')
            $oldKind = "$($key.GetValueKind($Name))"
            if ($old -is [byte[]]) { $old = [int[]]$old }
        }
    } else {
        New-Item -Path $Path -Force | Out-Null
    }
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Kind -Force -ErrorAction Stop | Out-Null
    Save-Change @{ Type = 'Registry'; Path = $Path; Name = $Name; Old = $old; OldKind = $oldKind; Desc = $Desc }
}

function Get-RegValue([string]$Path, [string]$Name) {
    $p = Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue
    if ($p) { return $p.$Name } else { return $null }
}

# ─────────────────────────────────────────────────────────────────────────────
#  Lecturas de estado
# ─────────────────────────────────────────────────────────────────────────────
function Get-ActivePlan {
    $out = (powercfg /getactivescheme 2>$null) -join ' '
    $plan = [pscustomobject]@{ Guid = $null; Name = $null }
    if ($out -match '([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})') { $plan.Guid = $Matches[1].ToLower() }
    if ($out -match '\(([^)]+)\)\s*\*?\s*$') { $plan.Name = $Matches[1] }
    return $plan
}

$script:SuggestRegex = 'MiniTool|MTPW|updatechecker|AdobeCollabSync|Acrobat Synchronizer|OneDriveSetup|GoogleUpdater|EdgeUpdate|Steam|Discord|Spotify|EpicGames|CCleaner|Skype|uTorrent|qBittorrent|Teams'

function Get-StartupEntries {
    $list = foreach ($s in Get-CimInstance Win32_StartupCommand) {
        $loc = "$($s.Location)"
        $val = "$($s.Name)"
        if     ($loc -match '^HKU\\[^\\]+\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run$')               { $hive = 'HKCU'; $sub = 'Run' }
        elseif ($loc -match '^HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run$')                    { $hive = 'HKLM'; $sub = 'Run' }
        elseif ($loc -match '^HKLM\\SOFTWARE\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run$')       { $hive = 'HKLM'; $sub = 'Run32' }
        elseif ($loc -eq 'Startup')        { $hive = 'HKCU'; $sub = 'StartupFolder'; $val = $(if ("$($s.Command)" -like '*.lnk') { "$($s.Command)" } else { "$($s.Name).lnk" }) }
        elseif ($loc -eq 'Common Startup') { $hive = 'HKLM'; $sub = 'StartupFolder'; $val = $(if ("$($s.Command)" -like '*.lnk') { "$($s.Command)" } else { "$($s.Name).lnk" }) }
        else { continue }   # RunOnce y otros: no se administran desde aquí

        $keyPath = "$($hive):\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\$sub"
        $cur = Get-RegValue $keyPath $val
        $enabled = -not ($cur -is [byte[]] -and $cur.Length -gt 0 -and ($cur[0] % 2) -eq 1)
        [pscustomobject]@{
            Name      = "$($s.Name)"
            Command   = "$($s.Command)"
            KeyPath   = $keyPath
            ValueName = $val
            Enabled   = $enabled
            Suggested = ("$($s.Name) $($s.Command)" -match $script:SuggestRegex)
        }
    }
    return @($list | Sort-Object Name -Unique)
}

function Show-Status {
    $plan = Get-ActivePlan
    $startup = @(Get-StartupEntries | Where-Object Enabled)
    $fast = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' 'HiberbootEnabled'
    $hags = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers' 'HwSchMode'
    $dimm = Get-CimInstance Win32_PhysicalMemory | Select-Object -First 1
    $ramSpeed = if ($dimm.ConfiguredClockSpeed) { $dimm.ConfiguredClockSpeed } else { $dimm.Speed }

    Write-Host ''
    Write-Host '  Estado actual' -ForegroundColor DarkCyan
    Write-Host ('    Plan de energía      : {0}' -f $(if ($plan.Name) { $plan.Name } else { $plan.Guid }))
    Write-Host ('    Programas al inicio  : {0} activos' -f $startup.Count) -ForegroundColor $(if ($startup.Count -ge 8) { 'Yellow' } else { 'White' })
    Write-Host ('    Inicio rápido        : {0}' -f $(if ($fast -eq 1) { 'activado' } else { 'desactivado' }))
    Write-Host ('    GPU por hardware     : {0}' -f $(if ($hags -eq 2) { 'activado' } else { 'desactivado' }))
    Write-Host ('    Velocidad de RAM     : {0} MHz' -f $ramSpeed) -ForegroundColor $(if ($ramSpeed -and $ramSpeed -le 2400) { 'Yellow' } else { 'White' })
}

# ─────────────────────────────────────────────────────────────────────────────
#  1) Punto de restauración
# ─────────────────────────────────────────────────────────────────────────────
function Invoke-RestorePoint {
    Write-Title 'PUNTO DE RESTAURACIÓN'
    Write-Info 'Crea una "foto" del sistema para volver atrás si algo sale mal (Panel de control > Recuperación).'
    if (-not (Get-Command Checkpoint-Computer -ErrorAction SilentlyContinue)) {
        Write-Err 'Esta versión de PowerShell no tiene Checkpoint-Computer. Ejecuta el optimizador con Windows PowerShell (powershell.exe).'
        return
    }
    if (-not (Confirm-Action '¿Crear punto de restauración ahora?')) { return }

    $srKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore'
    $oldFreq = Get-RegValue $srKey 'SystemRestorePointCreationFrequency'
    try {
        Enable-ComputerRestore -Drive "$env:SystemDrive\" -ErrorAction SilentlyContinue
        # Windows solo permite uno cada 24 h; se quita el límite temporalmente.
        New-ItemProperty -Path $srKey -Name 'SystemRestorePointCreationFrequency' -Value 0 -PropertyType DWord -Force | Out-Null
        Write-Info 'Creando (puede tardar un minuto)...'
        Checkpoint-Computer -Description ('PCDoctor {0:dd/MM/yyyy HH:mm}' -f (Get-Date)) -RestorePointType MODIFY_SETTINGS -ErrorAction Stop
        Write-Ok 'Punto de restauración creado.'
        $script:RestoreDone = $true
    } catch {
        Write-Err "No se pudo crear: $($_.Exception.Message)"
        Write-Info 'Revisa que la "Protección del sistema" esté activada para la unidad C: (sysdm.cpl > Protección del sistema).'
    } finally {
        if ($null -eq $oldFreq) { Remove-ItemProperty -Path $srKey -Name 'SystemRestorePointCreationFrequency' -ErrorAction SilentlyContinue }
        else { New-ItemProperty -Path $srKey -Name 'SystemRestorePointCreationFrequency' -Value $oldFreq -PropertyType DWord -Force | Out-Null }
    }
}

# ─────────────────────────────────────────────────────────────────────────────
#  2) Programas de inicio
# ─────────────────────────────────────────────────────────────────────────────
function Invoke-Startup {
    Write-Title 'PROGRAMAS QUE ARRANCAN CON WINDOWS'
    Write-Info 'Funciona igual que el Administrador de tareas: no desinstala nada, solo evita que arranquen solos.'
    Write-Host ''
    $entries = Get-StartupEntries
    if ($entries.Count -eq 0) { Write-Ok 'No hay programas de inicio administrables.'; return }

    for ($i = 0; $i -lt $entries.Count; $i++) {
        $e = $entries[$i]
        $state = if ($e.Enabled) { 'ACTIVO   ' } else { 'desactiv.' }
        $color = if (-not $e.Enabled) { 'DarkGray' } elseif ($e.Suggested) { 'Yellow' } else { 'White' }
        $tag   = if ($e.Enabled -and $e.Suggested) { '  <- sugerido desactivar' } else { '' }
        Write-Host ('  {0,2}) {1}  {2,-36}{3}' -f ($i + 1), $state, $e.Name, $tag) -ForegroundColor $color
    }
    Write-Host ''
    Write-Info 'Escribe los números a cambiar (activar/desactivar) separados por coma, p. ej. 1,4,6'
    Write-Info '"s" = desactivar solo los sugeridos  |  Enter = no cambiar nada'
    $ans = Read-Host '  Opción'
    if (-not $ans.Trim()) { return }

    $targets = @()
    if ($ans.Trim() -match '^(s|si|sí)$') {
        $targets = @($entries | Where-Object { $_.Enabled -and $_.Suggested })
    } else {
        foreach ($n in ($ans -split '[,\s]+' | Where-Object { $_ -match '^\d+$' })) {
            $idx = [int]$n - 1
            if ($idx -ge 0 -and $idx -lt $entries.Count) { $targets += $entries[$idx] }
        }
    }
    if ($targets.Count -eq 0) { Write-Warn 'Nada seleccionado.'; return }

    foreach ($t in $targets) {
        try {
            if ($t.Enabled) {
                $bytes = [byte[]](@(3, 0, 0, 0) + [BitConverter]::GetBytes([DateTime]::Now.ToFileTime()))
                Set-RegValue -Path $t.KeyPath -Name $t.ValueName -Value $bytes -Kind Binary -Desc "Inicio: desactivar $($t.Name)"
                Write-Ok "Desactivado: $($t.Name)"
            } else {
                $bytes = [byte[]](2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
                Set-RegValue -Path $t.KeyPath -Name $t.ValueName -Value $bytes -Kind Binary -Desc "Inicio: activar $($t.Name)"
                Write-Ok "Activado: $($t.Name)"
            }
        } catch {
            Write-Err "$($t.Name): $($_.Exception.Message)"
        }
    }
    Write-Info 'Los cambios se notan en el siguiente inicio de sesión.'
}

# ─────────────────────────────────────────────────────────────────────────────
#  3) Limpieza
# ─────────────────────────────────────────────────────────────────────────────
function Invoke-Cleanup {
    Write-Title 'LIMPIEZA DE ARCHIVOS TEMPORALES'
    Write-Info 'Esto NO se puede deshacer, pero solo borra archivos temporales y cachés que Windows regenera.'
    Write-Host ''
    $userTemp = $env:TEMP
    $winTemp  = Join-Path $env:SystemRoot 'Temp'
    $wuCache  = Join-Path $env:SystemRoot 'SoftwareDistribution\Download'

    Write-Info 'Calculando tamaños...'
    $sizes = [ordered]@{
        'Temporales de usuario'          = Get-DirSize $userTemp
        'Temporales de Windows'          = Get-DirSize $winTemp
        'Descargas de Windows Update'    = Get-DirSize $wuCache
    }
    $recycle = 0
    try {
        $shell = New-Object -ComObject Shell.Application
        $recycle = [double](($shell.Namespace(10).Items() | ForEach-Object { $_.Size } | Measure-Object -Sum).Sum)
    } catch { }
    $sizes['Papelera de reciclaje'] = $recycle

    foreach ($k in $sizes.Keys) { Write-Host ('    {0,-32} {1,10}' -f $k, (Format-Size $sizes[$k])) }
    Write-Host '    Caché de Optimización de distribución   (lo calcula Windows)'
    Write-Host ''
    if (-not (Confirm-Action '¿Limpiar todo lo anterior?')) { return }

    $before = Get-FreeSpace

    # Solo archivos de más de 1 día: los recientes suelen estar en uso por algún instalador.
    $cutoff = (Get-Date).AddDays(-1)
    foreach ($dir in $userTemp, $winTemp) {
        Get-ChildItem -LiteralPath $dir -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -lt $cutoff } |
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    }
    Write-Ok 'Temporales limpiados (los archivos en uso se omiten).'

    Stop-Service -Name wuauserv, bits -Force -ErrorAction SilentlyContinue
    Get-ChildItem -LiteralPath $wuCache -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    Start-Service -Name bits, wuauserv -ErrorAction SilentlyContinue
    Write-Ok 'Caché de Windows Update limpiada.'

    if (Get-Command Delete-DeliveryOptimizationCache -ErrorAction SilentlyContinue) {
        Delete-DeliveryOptimizationCache -Force -ErrorAction SilentlyContinue | Out-Null
        Write-Ok 'Caché de Optimización de distribución limpiada.'
    }

    Clear-RecycleBin -Force -ErrorAction SilentlyContinue
    Write-Ok 'Papelera vaciada.'

    $freed = (Get-FreeSpace) - $before
    Write-Host ''
    Write-Host ('  Espacio recuperado: {0}' -f (Format-Size ([math]::Max(0, $freed)))) -ForegroundColor Green

    Write-Host ''
    Write-Info 'Opcional: limpieza de componentes de Windows (versiones viejas de actualizaciones).'
    Write-Info 'Puede tardar 5-15 minutos y después ya no podrás desinstalar las actualizaciones actuales.'
    if (Confirm-Action '¿Ejecutar DISM /StartComponentCleanup?') {
        & dism.exe /Online /Cleanup-Image /StartComponentCleanup
        Write-Ok 'Limpieza de componentes terminada.'
    }
}

# ─────────────────────────────────────────────────────────────────────────────
#  4) Plan de energía
# ─────────────────────────────────────────────────────────────────────────────
function Invoke-PowerPlan {
    Write-Title 'PLAN DE ENERGÍA'
    $cur = Get-ActivePlan
    Write-Info ("Plan actual: {0}" -f $(if ($cur.Name) { $cur.Name } else { $cur.Guid }))
    Write-Host ''
    Write-Host '   1) Equilibrado        - recomendado para la mayoría; en Ryzen el turbo funciona igual'
    Write-Host '   2) Alto rendimiento   - el CPU no baja tanto de frecuencia en reposo'
    Write-Host '   3) Máximo rendimiento - quita micro-pausas de ahorro; útil para gaming/audio, consume más en reposo'
    Write-Host ''
    $op = Read-Host '  Opción (Enter = no cambiar)'
    $target = $null
    switch ($op.Trim()) {
        '1' { $target = $PLAN_BALANCED }
        '2' { $target = $PLAN_HIGH }
        '3' {
            $existing = (powercfg /list) | Where-Object { $_ -match 'Máximo rendimiento|Maximo rendimiento|Ultimate Performance' } | Select-Object -First 1
            if ($existing -and $existing -match '([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})') {
                $target = $Matches[1]
            } else {
                $dup = (powercfg -duplicatescheme $PLAN_ULTIMATE) -join ' '
                if ($dup -match '([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})') { $target = $Matches[1] }
            }
        }
        default { return }
    }
    if (-not $target) { Write-Err 'No se pudo encontrar o crear ese plan.'; return }
    if ($target -eq $cur.Guid) { Write-Ok 'Ese plan ya está activo.'; return }

    powercfg /setactive $target | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Err 'Windows no permitió activar ese plan (en algunos equipos con "Modern Standby" solo existe Equilibrado).'
        return
    }
    Save-Change @{ Type = 'PowerPlan'; Old = $cur.Guid; New = $target; Desc = 'Cambio de plan de energía' }
    Write-Ok ("Plan activo: {0}" -f (Get-ActivePlan).Name)
}

# ─────────────────────────────────────────────────────────────────────────────
#  5) Inicio rápido
# ─────────────────────────────────────────────────────────────────────────────
function Invoke-FastStartup {
    Write-Title 'INICIO RÁPIDO'
    $path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power'
    $cur = Get-RegValue $path 'HiberbootEnabled'
    $on = ($cur -eq 1)
    Write-Info ("Estado actual: {0}" -f $(if ($on) { 'activado' } else { 'desactivado' }))
    Write-Host ''
    Write-Info 'Activado : enciende unos segundos más rápido, pero "Apagar" no reinicia Windows de verdad'
    Write-Info '           (la memoria y los drivers arrastran problemas entre sesiones).'
    Write-Info 'Desactivado: cada "Apagar" deja el sistema limpio. Recomendado en PCs de escritorio con SSD.'
    Write-Host ''
    $q = if ($on) { '¿Desactivar el inicio rápido?' } else { '¿Activar el inicio rápido?' }
    if (-not (Confirm-Action $q)) { return }
    $new = if ($on) { 0 } else { 1 }
    Set-RegValue -Path $path -Name 'HiberbootEnabled' -Value $new -Kind DWord -Desc 'Inicio rápido'
    Write-Ok ("Inicio rápido {0}." -f $(if ($new -eq 1) { 'activado' } else { 'desactivado' }))
}

# ─────────────────────────────────────────────────────────────────────────────
#  6) Gaming: HAGS + Modo juego
# ─────────────────────────────────────────────────────────────────────────────
function Invoke-Gaming {
    Write-Title 'GPU Y JUEGOS'
    $gpu = (Get-CimInstance Win32_VideoController | Where-Object { $_.Name -match 'NVIDIA|AMD|Radeon|Intel\(R\) Arc' } | Select-Object -First 1).Name
    $hagsPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers'
    $hags = Get-RegValue $hagsPath 'HwSchMode'
    $gmPath = 'HKCU:\Software\Microsoft\GameBar'
    $gm = Get-RegValue $gmPath 'AutoGameModeEnabled'

    Write-Info ("GPU: {0}" -f $(if ($gpu) { $gpu } else { 'no se detectó GPU dedicada' }))
    Write-Info ("Programación de GPU acelerada por hardware: {0}" -f $(if ($hags -eq 2) { 'activada' } else { 'desactivada' }))
    Write-Info ("Modo juego: {0}" -f $(if ($gm -eq 0) { 'desactivado' } else { 'activado' }))
    Write-Host ''
    Write-Info 'La programación por hardware reduce latencia y es necesaria para DLSS Frame Generation en NVIDIA.'
    Write-Info 'Requiere reiniciar.'
    if ($gpu -and $hags -ne 2 -and (Confirm-Action '¿Activar programación de GPU por hardware?')) {
        Set-RegValue -Path $hagsPath -Name 'HwSchMode' -Value 2 -Kind DWord -Desc 'Programación de GPU por hardware'
        Write-Ok 'Activada. Reinicia para que tome efecto.'
    }
    if ($gm -eq 0 -and (Confirm-Action '¿Activar el Modo juego?')) {
        Set-RegValue -Path $gmPath -Name 'AutoGameModeEnabled' -Value 1 -Kind DWord -Desc 'Modo juego'
        Write-Ok 'Modo juego activado.'
    }
    if ($hags -eq 2 -and $gm -ne 0) { Write-Ok 'Todo ya está en su configuración recomendada.' }
}

# ─────────────────────────────────────────────────────────────────────────────
#  7) Exclusiones de Defender
# ─────────────────────────────────────────────────────────────────────────────
function Invoke-DefenderExclusions {
    Write-Title 'EXCLUSIONES DE WINDOWS DEFENDER'
    if (-not (Get-Command Add-MpPreference -ErrorAction SilentlyContinue)) { Write-Err 'Windows Defender no está disponible en este equipo.'; return }
    $status = Get-MpComputerStatus -ErrorAction SilentlyContinue
    if ($status -and -not $status.RealTimeProtectionEnabled) {
        Write-Warn 'La protección en tiempo real de Defender está apagada (quizá usas otro antivirus). Las exclusiones no cambiarán nada.'
    }
    Write-Info 'Defender escanea cada archivo que se abre. En carpetas con miles de archivos pequeños (repos,'
    Write-Info 'node_modules, venvs, VMs, builds) esto hace todo más lento: npm install, git, compilaciones.'
    Write-Host ''
    Write-Warn 'RIESGO: lo que esté en una carpeta excluida no se analiza. No excluyas Descargas ni carpetas'
    Write-Warn 'donde guardes binarios o herramientas de origen desconocido.'
    Write-Host ''

    $current = @((Get-MpPreference).ExclusionPath | Where-Object { $_ })
    if ($current.Count) {
        Write-Info 'Exclusiones actuales:'
        $current | ForEach-Object { Write-Host "    - $_" -ForegroundColor DarkGray }
        Write-Host ''
    }

    $candidates = @(
        "$env:USERPROFILE\source\repos", "$env:USERPROFILE\Projects", "$env:USERPROFILE\Proyectos",
        "$env:USERPROFILE\dev", "$env:USERPROFILE\code", "$env:USERPROFILE\repos",
        'D:\Projects', 'D:\Proyectos', 'D:\dev', 'D:\repos', 'C:\dev'
    ) | Where-Object { (Test-Path -LiteralPath $_) -and ($current -notcontains $_) }
    if ($candidates) {
        Write-Info 'Carpetas de desarrollo detectadas:'
        $candidates | ForEach-Object { Write-Host "    $_" }
        Write-Host ''
    }

    Write-Info 'Escribe una ruta por línea para excluir (Enter vacío para terminar):'
    while ($true) {
        $p = (Read-Host '  Ruta').Trim().Trim('"')
        if (-not $p) { break }
        if (-not (Test-Path -LiteralPath $p -PathType Container)) { Write-Err 'Esa carpeta no existe.'; continue }
        $full = (Resolve-Path -LiteralPath $p).ProviderPath
        if ($full -match '\\Downloads$|\\Descargas$' -or $full -match '^[A-Z]:\\?$' -or $full -ieq $env:USERPROFILE) {
            Write-Err 'Demasiado amplio o riesgoso (raíz de disco, perfil completo o Descargas). Elige una carpeta concreta.'
            continue
        }
        if ($current -contains $full) { Write-Warn 'Ya está excluida.'; continue }
        try {
            Add-MpPreference -ExclusionPath $full -ErrorAction Stop
            Save-Change @{ Type = 'DefenderExclusion'; Path = $full; Desc = "Exclusión de Defender: $full" }
            $current += $full
            Write-Ok "Excluida: $full"
        } catch {
            Write-Err "No se pudo agregar: $($_.Exception.Message)"
            Write-Info 'Si la "Protección contra alteraciones" lo bloquea, agrégala manualmente en Seguridad de Windows.'
        }
    }
}

# ─────────────────────────────────────────────────────────────────────────────
#  8) WSL2 / Docker
# ─────────────────────────────────────────────────────────────────────────────
function Invoke-Wsl {
    Write-Title 'LÍMITES DE WSL2 / DOCKER'
    if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) { Write-Ok 'WSL no está instalado; nada que hacer.'; return }
    $cfg = Join-Path $env:USERPROFILE '.wslconfig'
    $ramGB = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB)
    $threads = [Environment]::ProcessorCount
    Write-Info 'Por defecto WSL2 (y Docker Desktop, que corre encima) puede tomar hasta el 50% de la RAM y'
    Write-Info 'no la devuelve rápido a Windows. Esto le pone un tope y activa la devolución gradual de memoria.'
    Write-Host ''

    $old = $null
    if (Test-Path -LiteralPath $cfg) {
        $old = [IO.File]::ReadAllText($cfg)
        Write-Info 'Ya tienes un .wslconfig:'
        $old -split "`r?`n" | ForEach-Object { Write-Host "    $_" -ForegroundColor DarkGray }
        Write-Host ''
    }

    $defMem = [int][math]::Max(2, [math]::Min(16, [math]::Floor($ramGB / 4)))
    $defCpu = [int][math]::Max(2, [math]::Floor($threads / 2))
    $mem = Read-Host "  RAM máxima para WSL en GB (Enter = $defMem)"
    if (-not ($mem -match '^\d+$')) { $mem = $defMem }
    $cpu = Read-Host "  Hilos de CPU para WSL (Enter = $defCpu de $threads)"
    if (-not ($cpu -match '^\d+$')) { $cpu = $defCpu }

    $content = @"
[wsl2]
memory=$($mem)GB
processors=$cpu

[experimental]
autoMemoryReclaim=gradual
"@
    Write-Host ''
    Write-Info 'Se escribirá:'
    $content -split "`n" | ForEach-Object { Write-Host "    $_" }
    Write-Host ''
    if (-not (Confirm-Action "¿Guardar en $cfg?")) { return }

    [IO.File]::WriteAllText($cfg, $content)
    Save-Change @{ Type = 'File'; Path = $cfg; Old = $old; Desc = 'Configuración de WSL (.wslconfig)' }
    Write-Ok '.wslconfig guardado.'
    if (Confirm-Action '¿Reiniciar WSL ahora para aplicarlo? (cierra distros y Docker en ejecución)') {
        & wsl.exe --shutdown
        Write-Ok 'WSL detenido; la próxima vez que lo abras usará los nuevos límites.'
    }
}

# ─────────────────────────────────────────────────────────────────────────────
#  9) RAM D.O.C.P / XMP
# ─────────────────────────────────────────────────────────────────────────────
function Invoke-RamGuide {
    Write-Title 'RAM A VELOCIDAD COMPLETA (D.O.C.P. / XMP / EXPO)'
    $dimms = @(Get-CimInstance Win32_PhysicalMemory)
    foreach ($d in $dimms) {
        $cfgSpeed = if ($d.ConfiguredClockSpeed) { $d.ConfiguredClockSpeed } else { $d.Speed }
        Write-Host ('    {0,-10} {1,-22} {2,8}  ahora: {3} MHz' -f $d.DeviceLocator, "$($d.Manufacturer) $($d.PartNumber)".Trim(), (Format-Size $d.Capacity), $cfgSpeed)
    }
    Write-Host ''
    Write-Info 'Esto no se puede cambiar desde Windows: se activa en el BIOS. Busca el número de parte de arriba'
    Write-Info 'en Google para ver su velocidad real (p. ej. 3200 o 3600 MHz).'
    Write-Host ''
    Write-Host '  Pasos en placas ASUS:' -ForegroundColor White
    Write-Info '   1. Al entrar al BIOS presiona F7 para el "Advanced Mode".'
    Write-Info '   2. Pestaña Ai Tweaker > Ai Overclock Tuner > D.O.C.P. (o "XMP I").'
    Write-Info '   3. Revisa que "DRAM Frequency" muestre la velocidad de tus módulos.'
    Write-Info '   4. F10 para guardar y reiniciar. El primer arranque puede tardar (entrena la memoria).'
    Write-Host ''
    Write-Host '  Si no arranca o se reinicia solo:' -ForegroundColor White
    Write-Info '   - Con 4 módulos es común que no aguanten la velocidad completa. Baja un escalón'
    Write-Info '     (3600 -> 3466/3200) dejando D.O.C.P. activo.'
    Write-Info '   - Si no da imagen, espera ~1 min: la placa vuelve sola a valores seguros. Si no, CLR CMOS.'
    Write-Info '   - Prueba estabilidad después con TestMem5 o OCCT (memoria) unos 30 min.'
    Write-Host ''
    if (Confirm-Action '¿Reiniciar ahora directamente al BIOS? (guarda tu trabajo antes)') {
        & shutdown.exe /r /fw /t 10
        if ($LASTEXITCODE -eq 0) { Write-Ok 'Reiniciando al BIOS en 10 segundos... (cancelar: shutdown /a)' }
        else { Write-Err 'Tu equipo no admite reiniciar directo al firmware. Reinicia y presiona Supr/F2 al encender.' }
    }
}

# ─────────────────────────────────────────────────────────────────────────────
#  U) Deshacer
# ─────────────────────────────────────────────────────────────────────────────
function Invoke-Undo {
    Write-Title 'DESHACER CAMBIOS'
    $files = @(Get-ChildItem -Path $script:BackupDir -Filter 'cambios_*.json' -ErrorAction SilentlyContinue |
               Where-Object { $_.Name -notlike '*.deshecho.json' } | Sort-Object LastWriteTime -Descending)
    if ($files.Count -eq 0) { Write-Ok 'No hay cambios guardados para deshacer.'; return }

    for ($i = 0; $i -lt $files.Count; $i++) {
        $raw = Get-Content -LiteralPath $files[$i].FullName -Raw | ConvertFrom-Json
        $n = @($raw | ForEach-Object { $_ }).Count
        Write-Host ('   {0}) {1:dd/MM/yyyy HH:mm}  ({2} cambio(s))' -f ($i + 1), $files[$i].LastWriteTime, $n)
    }
    Write-Host ''
    $op = Read-Host '  ¿Qué sesión deshacer? (número, Enter = cancelar)'
    if (-not ($op -match '^\d+$') -or [int]$op -lt 1 -or [int]$op -gt $files.Count) { return }
    $file = $files[[int]$op - 1]

    $raw = Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json
    $changes = @($raw | ForEach-Object { $_ })
    [array]::Reverse($changes)

    Write-Host ''
    $changes | ForEach-Object { Write-Host "    - $($_.Desc)" }
    Write-Host ''
    if (-not (Confirm-Action '¿Revertir estos cambios?')) { return }

    foreach ($c in $changes) {
        try {
            switch ($c.Type) {
                'Registry' {
                    if ($null -eq $c.Old) {
                        Remove-ItemProperty -Path $c.Path -Name $c.Name -ErrorAction SilentlyContinue
                    } else {
                        $v = $c.Old
                        if ($c.OldKind -eq 'Binary') { $v = [byte[]]@($c.Old) }
                        elseif ($c.OldKind -eq 'MultiString') { $v = [string[]]@($c.Old) }
                        New-ItemProperty -Path $c.Path -Name $c.Name -Value $v -PropertyType $c.OldKind -Force -ErrorAction Stop | Out-Null
                    }
                }
                'PowerPlan'         { powercfg /setactive $c.Old | Out-Null }
                'DefenderExclusion' { Remove-MpPreference -ExclusionPath $c.Path -ErrorAction Stop }
                'Dns' {
                    if ($null -eq $c.Old) { Set-DnsClientServerAddress -InterfaceAlias $c.Adapter -ResetServerAddresses -ErrorAction Stop }
                    else { Set-DnsClientServerAddress -InterfaceAlias $c.Adapter -ServerAddresses ([string[]]@($c.Old)) -ErrorAction Stop }
                    Clear-DnsClientCache
                }
                'QosPolicy'    { Remove-NetQosPolicy -Name $c.Name -Confirm:$false -ErrorAction Stop }
                'AdapterProp'  { Set-NetAdapterAdvancedProperty -Name $c.Adapter -RegistryKeyword $c.Keyword -RegistryValue $c.Old -ErrorAction Stop }
                'AdapterPower' { Set-NetAdapterPowerManagement -Name $c.Adapter -AllowComputerToTurnOffDevice $c.Old -ErrorAction Stop }
                'Autotuning'   { & netsh.exe int tcp set global "autotuninglevel=$("$($c.Old)".ToLower())" | Out-Null }
                'File' {
                    if ($null -eq $c.Old) { Remove-Item -LiteralPath $c.Path -Force -ErrorAction SilentlyContinue }
                    else { [IO.File]::WriteAllText($c.Path, $c.Old) }
                }
            }
            Write-Ok "Revertido: $($c.Desc)"
        } catch {
            Write-Err "$($c.Desc): $($_.Exception.Message)"
        }
    }
    Rename-Item -LiteralPath $file.FullName -NewName ($file.BaseName + '.deshecho.json') -ErrorAction SilentlyContinue
    if ($script:BackupFile -eq $file.FullName) { $script:BackupFile = $null; $script:Changes.Clear() }
    Write-Info 'Algunos cambios (inicio rápido, GPU) requieren reiniciar.'
}


# ─────────────────────────────────────────────────────────────────────────────
#  Acciones extra que usa el plan basado en el reporte
# ─────────────────────────────────────────────────────────────────────────────
$script:SystemProcs = 'system', 'svchost', 'csrss', 'wininit', 'winlogon', 'lsass', 'lsaiso', 'services', 'smss', 'dwm',
    'explorer', 'msmpeng', 'mpdefendercoreservice', 'memory compression', 'registry', 'secure system', 'fontdrvhost',
    'audiodg', 'wmiprvse', 'idle', 'searchindexer', 'tiworker', 'trustedinstaller', 'spoolsv', 'sihost', 'ctfmon',
    'mousocoreworker', 'usocoreworker', 'wuauclt', 'vmcompute', 'vmms'

function Invoke-CloseApp([string]$Name) {
    Write-Title "CERRAR $Name"
    $procs = @(Get-Process -Name $Name -ErrorAction SilentlyContinue)
    if ($procs.Count -eq 0) { Write-Ok "$Name ya no está corriendo."; return }
    $ram = ($procs | Measure-Object -Property WorkingSet64 -Sum).Sum
    Write-Info ('{0} proceso(s), aprox. {1} de RAM.' -f $procs.Count, (Format-Size $ram))
    Write-Warn 'Si tiene trabajo sin guardar (pestañas, documentos), guárdalo antes.'
    if (-not (Confirm-Action "¿Cerrar $Name?")) { return }

    # Primero cierre "amable" (como darle a la X), luego forzado si hace falta.
    foreach ($p in $procs) { if ($p.MainWindowHandle -ne [IntPtr]::Zero) { [void]$p.CloseMainWindow() } }
    Start-Sleep -Seconds 3
    $left = @(Get-Process -Name $Name -ErrorAction SilentlyContinue)
    if ($left.Count -gt 0 -and (Confirm-Action ("Siguen {0} proceso(s) abiertos. ¿Forzar cierre?" -f $left.Count))) {
        $left | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 1
    }
    if (-not (Get-Process -Name $Name -ErrorAction SilentlyContinue)) { Write-Ok "$Name cerrado." }
    else { Write-Warn "Algunos procesos de $Name siguen activos (puede que se reinicien solos)." }

    $st = @(Get-StartupEntries | Where-Object { $_.Enabled -and ("$($_.Name) $($_.Command)" -match [regex]::Escape($Name)) })
    if ($st.Count) { Write-Info "$Name también arranca con Windows: desactívalo en H) Herramientas > 2) Programas de inicio." }
}

function Invoke-ScanFile([string]$Path) {
    Write-Title 'REVISAR PROCESO SOSPECHOSO'
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { Write-Warn 'El archivo ya no existe.'; return }
    $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    $sig  = Get-AuthenticodeSignature -LiteralPath $Path
    Write-Info "Archivo : $Path"
    Write-Info "SHA256  : $hash"
    Write-Info ("Firma   : {0} {1}" -f $sig.Status, $(if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '' }))
    Write-Info "VirusTotal: https://www.virustotal.com/gui/file/$hash"
    Write-Host ''
    if (Confirm-Action '¿Analizarlo con Windows Defender?') {
        Start-MpScan -ScanType CustomScan -ScanPath $Path -ErrorAction SilentlyContinue
        $det = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { "$($_.Resources)" -match [regex]::Escape($Path) })
        if ($det.Count) { Write-Err 'Defender detectó una amenaza. Revisa Seguridad de Windows > Historial de protección.' }
        else { Write-Ok 'Defender no encontró nada (no garantiza que sea seguro: revisa el hash en VirusTotal).' }
    }
}

function Invoke-Reboot {
    Write-Title 'REINICIAR'
    Write-Info 'Reiniciar (no "Apagar") limpia la memoria y termina actualizaciones pendientes.'
    if (Confirm-Action '¿Reiniciar en 60 segundos? (guarda tu trabajo)') {
        & shutdown.exe /r /t 60 /c 'PCDoctor: reinicio programado. Cancelar con: shutdown /a'
        Write-Ok 'Reinicio programado en 60 s. Para cancelar: shutdown /a'
    }
}

# ─────────────────────────────────────────────────────────────────────────────
#  Red
# ─────────────────────────────────────────────────────────────────────────────
function Get-PrimaryAdapter {
    $phys = @(Get-NetAdapter -Physical | Where-Object Status -eq 'Up')
    $cfg = Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway } |
           Where-Object { $i = $_.InterfaceIndex; $phys | Where-Object { $_.ifIndex -eq $i } } | Select-Object -First 1
    if ($cfg) { return Get-NetAdapter -InterfaceIndex $cfg.InterfaceIndex }
    return $phys | Select-Object -First 1
}

function Measure-DnsNow([string]$Server) {
    $names = 'google.com', 'youtube.com', 'github.com', 'wikipedia.org', 'microsoft.com'
    $t = foreach ($n in $names) {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        try {
            if ($Server) { $null = Resolve-DnsName -Name $n -Server $Server -Type A -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop }
            else { $null = Resolve-DnsName -Name $n -Type A -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop }
            $sw.Elapsed.TotalMilliseconds
        } catch { }
    }
    if ($t) { return [math]::Round(($t | Measure-Object -Average).Average) } else { return $null }
}

$script:DnsProviders = [ordered]@{
    '1' = @{ Name = 'Cloudflare';                        V4 = @('1.1.1.1', '1.0.0.1');          V6 = @('2606:4700:4700::1111', '2606:4700:4700::1001') }
    '2' = @{ Name = 'Quad9 (bloquea dominios maliciosos)'; V4 = @('9.9.9.9', '149.112.112.112'); V6 = @('2620:fe::fe', '2620:fe::9') }
    '3' = @{ Name = 'Google';                            V4 = @('8.8.8.8', '8.8.4.4');          V6 = @('2001:4860:4860::8888', '2001:4860:4860::8844') }
}

function Invoke-DnsChange([string]$Best) {
    Write-Title 'CAMBIAR SERVIDORES DNS'
    $ad = Get-PrimaryAdapter
    if (-not $ad) { Write-Err 'No encontré un adaptador de red conectado.'; return }
    $cur = @((Get-DnsClientServerAddress -InterfaceAlias $ad.Name).ServerAddresses | Where-Object { $_ })
    Write-Info "Adaptador : $($ad.Name) ($($ad.InterfaceDescription))"
    Write-Info ("DNS actual: {0}" -f $(if ($cur.Count) { $cur -join ', ' } else { 'automático' }))
    Write-Host ''
    Write-Info 'El DNS traduce nombres (google.com) a direcciones IP. Cambiarlo no altera tu IP ni tu velocidad,'
    Write-Info 'pero hace que cada página empiece a cargar antes. Se puede revertir con U) Deshacer.'
    Write-Host ''

    $def = '1'
    foreach ($k in $script:DnsProviders.Keys) { if ($script:DnsProviders[$k].V4 -contains $Best) { $def = $k } }
    Write-Info 'Midiendo cada opción...'
    $before = Measure-DnsNow $(if ($cur.Count) { $cur[0] } else { $null })
    foreach ($k in $script:DnsProviders.Keys) {
        $p = $script:DnsProviders[$k]
        $ms = Measure-DnsNow $p.V4[0]
        Write-Host ('   {0}) {1,-38} {2}{3}' -f $k, $p.Name, $(if ($null -ne $ms) { "$ms ms" } else { 'sin respuesta' }), $(if ($k -eq $def) { '   <- recomendado' } else { '' }))
    }
    Write-Host ('      (tu DNS actual: {0})' -f $(if ($null -ne $before) { "$before ms" } else { 'sin respuesta' })) -ForegroundColor DarkGray
    Write-Host ''
    $op = (Read-Host "  Opción (Enter = $def, 0 = cancelar)").Trim()
    if ($op -eq '0') { return }
    if (-not $op) { $op = $def }
    $p = $script:DnsProviders[$op]
    if (-not $p) { Write-Warn 'Opción no válida.'; return }

    # ¿El DNS actual era manual o venía del router (DHCP)? Para restaurarlo igual.
    $guid = $ad.InterfaceGuid
    $v4 = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$guid" -Name NameServer).NameServer
    $v6 = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\$guid" -Name NameServer).NameServer
    $old = @("$v4 $v6" -split '[,\s]+' | Where-Object { $_ })
    if ($old.Count -eq 0) { $old = $null }

    $addrs = @($p.V4)
    if ((Get-NetAdapterBinding -Name $ad.Name -ComponentID ms_tcpip6).Enabled) { $addrs += $p.V6 }
    try {
        Set-DnsClientServerAddress -InterfaceAlias $ad.Name -ServerAddresses $addrs -ErrorAction Stop
    } catch { Write-Err "No se pudo cambiar: $($_.Exception.Message)"; return }
    Save-Change @{ Type = 'Dns'; Adapter = $ad.Name; Old = $old; Desc = "DNS de $($ad.Name) -> $($p.Name)" }
    Clear-DnsClientCache
    Write-Ok ("DNS cambiado a {0}: {1}" -f $p.Name, ($addrs -join ', '))
    $after = Measure-DnsNow $null
    if ($null -ne $before -and $null -ne $after) { Write-Ok ("Resolución de nombres: {0} ms -> {1} ms" -f $before, $after) }
    Write-Host ''
    Write-Info 'Extra opcional (DNS cifrado): Configuración > Red e Internet > tu adaptador > Propiedades >'
    Write-Info 'Asignación de servidor DNS > Editar > "DNS sobre HTTPS: Activado (plantilla automática)".'
    Write-Info 'Para que aplique a todos tus dispositivos, cambia también el DNS en el router (si tu proveedor lo permite).'
}

function Invoke-Bufferbloat {
    Write-Title 'BUFFERBLOAT (latencia alta cuando la conexión se usa)'
    $up = if ($script:NetReport) { [double]$script:NetReport.UpMbps } else { 0 }
    if ($script:NetReport -and $script:NetReport.Bufferbloat) { Write-Info ("Calificación del último análisis: {0}" -f $script:NetReport.Bufferbloat) }
    Write-Info 'Cuando algo llena tu conexión (sobre todo la SUBIDA), el módem acumula paquetes en una cola'
    Write-Info 'enorme y todo lo demás espera detrás: juegos, llamadas y páginas se vuelven lentos.'
    Write-Info 'La solución de fondo está en el router; desde la PC se puede evitar que programas en'
    Write-Info 'segundo plano llenen la subida.'

    # 1) Optimización de distribución (Windows sube actualizaciones a otras PCs)
    Write-Host ''
    Write-Host '  1. Windows Update compartiendo actualizaciones con otras PCs' -ForegroundColor White
    $doKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization'
    $doMode = Get-RegValue $doKey 'DODownloadMode'
    if ($doMode -eq 0) { Write-Ok 'Ya está desactivado.' }
    elseif (Confirm-Action '¿Evitar que Windows suba actualizaciones a otras PCs? (descargas de Windows Update no se afectan)') {
        Set-RegValue -Path $doKey -Name 'DODownloadMode' -Value 0 -Kind DWord -Desc 'Optimización de distribución: sin compartir (P2P)'
        Write-Ok 'Listo.'
    }

    # 2) Límite de subida por programa (QoS de Windows)
    Write-Host ''
    Write-Host '  2. Limitar la subida de programas de sincronización' -ForegroundColor White
    $candidates = 'OneDrive', 'GoogleDriveFS', 'Dropbox', 'MEGAsync', 'qbittorrent', 'uTorrent', 'BitTorrent', 'Deluge', 'iCloudDrive', 'Nextcloud', 'Steam'
    $running = @($candidates | Where-Object { Get-Process -Name $_ -ErrorAction SilentlyContinue })
    if ($running.Count -eq 0) {
        Write-Info 'No hay programas de sincronización o torrents abiertos ahora.'
    } else {
        $suggest = if ($up -gt 0) { [math]::Max(1, [math]::Floor($up * 0.5)) } else { 10 }
        Write-Info ('Abiertos: {0}' -f ($running -join ', '))
        Write-Info ('Tu subida medida: {0}. Limitarlos a ~50% deja espacio para lo demás.' -f $(if ($up -gt 0) { "$up Mbps" } else { 'desconocida' }))
        foreach ($app in $running) {
            if (-not (Confirm-Action "¿Limitar la subida de $app?")) { continue }
            $v = Read-Host "  Límite en Mbps para $app (Enter = $suggest)"
            if (-not ($v -match '^\d+$')) { $v = $suggest }
            $name = "PCDoctor $app"
            Remove-NetQosPolicy -Name $name -Confirm:$false -ErrorAction SilentlyContinue
            try {
                New-NetQosPolicy -Name $name -AppPathNameMatchCondition "$app.exe" -ThrottleRateActionBitsPerSecond ([uint64]$v * 1000000) -NetworkProfile All -ErrorAction Stop | Out-Null
                Save-Change @{ Type = 'QosPolicy'; Name = $name; Desc = "Límite de subida de $app a $v Mbps" }
                Write-Ok "$app limitado a $v Mbps de subida."
            } catch { Write-Err "No se pudo crear la política: $($_.Exception.Message)" }
        }
        Write-Info 'Algunas apps toman el límite al reiniciarlas. OneDrive también tiene su propio límite en Configuración > Sincronización.'
    }

    # 3) Router
    Write-Host ''
    Write-Host '  3. La solución definitiva: el router' -ForegroundColor White
    Write-Info '- Busca en la configuración del módem/router: "QoS", "SQM", "Smart Queue" o "Adaptive QoS" y'
    Write-Info '  pon el límite a ~90% de tu velocidad real de bajada y subida.'
    Write-Info '- Los módems de proveedor (Megacable, Totalplay, Izzi...) casi nunca lo tienen. La opción es un'
    Write-Info '  router propio con SQM (OpenWrt, GL.iNet, Ubiquiti, ASUS con Adaptive QoS) y el módem en modo puente.'
    Write-Info '- Vuelve a medir con el diagnóstico de red: la meta es calificación A o B.'
}

function Invoke-AdapterPower {
    Write-Title 'AHORRO DE ENERGÍA DEL ADAPTADOR DE RED'
    $ad = Get-PrimaryAdapter
    if (-not $ad) { Write-Err 'No encontré un adaptador de red conectado.'; return }
    Write-Info "Adaptador: $($ad.Name) ($($ad.InterfaceDescription))"
    Write-Warn 'Al aplicar cambios el adaptador se reinicia y la red se corta unos segundos.'
    $changed = $false

    $props = @(Get-NetAdapterAdvancedProperty -Name $ad.Name | Where-Object {
        $_.DisplayName -match 'Energy.Efficient|Green Ethernet|EEE|Ahorro de energ|Energ.a eficiente|Power Saving|Gigabit Lite' -and
        "$(@($_.RegistryValue)[0])" -ne '0' })
    foreach ($p in $props) {
        if (Confirm-Action ("¿Desactivar '{0}' (ahora: {1})?" -f $p.DisplayName, $p.DisplayValue)) {
            try {
                Set-NetAdapterAdvancedProperty -Name $ad.Name -RegistryKeyword $p.RegistryKeyword -RegistryValue '0' -ErrorAction Stop
                Save-Change @{ Type = 'AdapterProp'; Adapter = $ad.Name; Keyword = $p.RegistryKeyword; Old = "$(@($p.RegistryValue)[0])"; Desc = "$($ad.Name): $($p.DisplayName)" }
                Write-Ok "Desactivado: $($p.DisplayName)"; $changed = $true
            } catch { Write-Err $_.Exception.Message }
        }
    }
    $pm = Get-NetAdapterPowerManagement -Name $ad.Name
    if ($pm -and "$($pm.AllowComputerToTurnOffDevice)" -eq 'Enabled') {
        if (Confirm-Action '¿Impedir que Windows apague el adaptador para ahorrar energía?') {
            try {
                Set-NetAdapterPowerManagement -Name $ad.Name -AllowComputerToTurnOffDevice Disabled -ErrorAction Stop
                Save-Change @{ Type = 'AdapterPower'; Adapter = $ad.Name; Old = 'Enabled'; Desc = "$($ad.Name): apagado por ahorro de energía" }
                Write-Ok 'Listo.'; $changed = $true
            } catch { Write-Err $_.Exception.Message }
        }
    }
    if (-not $props.Count -and -not ($pm -and "$($pm.AllowComputerToTurnOffDevice)" -eq 'Enabled')) { Write-Ok 'No hay opciones de ahorro de energía activas en este adaptador.' }
    elseif (-not $changed) { Write-Info 'Sin cambios.' }
}

function Invoke-DisableProxy {
    Write-Title 'PROXY DEL SISTEMA'
    $key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $on = Get-RegValue $key 'ProxyEnable'
    $srv = Get-RegValue $key 'ProxyServer'
    $pac = Get-RegValue $key 'AutoConfigURL'
    if ($on -ne 1 -and -not $pac) { Write-Ok 'No hay proxy configurado.'; return }
    if ($on -eq 1) {
        Write-Info "Proxy activo: $srv"
        if (Confirm-Action '¿Desactivarlo?') {
            Set-RegValue -Path $key -Name 'ProxyEnable' -Value 0 -Kind DWord -Desc "Proxy del sistema ($srv) desactivado"
            Write-Ok 'Proxy desactivado. Cierra y abre el navegador.'
        }
    }
    if ($pac) { Write-Info "También hay un script PAC: $pac. Quítalo en Configuración > Red e Internet > Proxy si no lo reconoces." }
}

function Invoke-Autotuning {
    Write-Title 'AJUSTE AUTOMÁTICO DE TCP'
    $cur = "$((Get-NetTCPSetting -SettingName Internet).AutoTuningLevelLocal)"
    Write-Info "Nivel actual: $cur"
    if ($cur -eq 'Normal') { Write-Ok 'Ya está en Normal (lo recomendado).'; return }
    if (Confirm-Action '¿Restaurarlo a Normal?') {
        & netsh.exe int tcp set global autotuninglevel=normal | Out-Null
        Save-Change @{ Type = 'Autotuning'; Old = $cur; Desc = "Ajuste automático TCP: $cur -> Normal" }
        Write-Ok 'Restaurado a Normal.'
    }
}

function Invoke-RenewIp {
    Write-Title 'RENOVAR IP Y LIMPIAR CACHÉ DNS'
    Write-Warn 'La conexión se corta unos segundos.'
    if (-not (Confirm-Action '¿Continuar?')) { return }
    & ipconfig.exe /flushdns | Out-Null
    & ipconfig.exe /release | Out-Null
    & ipconfig.exe /renew | Out-Null
    $ad = Get-PrimaryAdapter
    $ip = if ($ad) { (Get-NetIPAddress -InterfaceIndex $ad.ifIndex -AddressFamily IPv4).IPAddress } else { $null }
    if ($ip -and $ip -notlike '169.254.*') { Write-Ok "IP renovada: $ip" }
    else { Write-Err 'No se obtuvo IP del router. Reinicia el router y vuelve a intentarlo.' }
}

# ─────────────────────────────────────────────────────────────────────────────
#  Integración con los reportes de los análisis
# ─────────────────────────────────────────────────────────────────────────────
$script:ReportPath    = Join-Path $script:BackupDir 'ultimo_reporte.json'
$script:NetReportPath = Join-Path $script:BackupDir 'ultimo_red.json'
$script:Report        = $null
$script:NetReport     = $null
$script:RestoreDone   = $false

function Read-JsonFile([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    try { return (Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json) } catch { return $null }
}
function Read-Reports {
    $script:Report    = Read-JsonFile $script:ReportPath
    $script:NetReport = Read-JsonFile $script:NetReportPath
}

function Get-FindingKey($F) { '{0}|{1}{2}' -f $F.Id, $F.Data.App, $F.Data.Drive }

function Compare-Reports($Prev, $Now, [string]$Extra) {
    if (-not $Prev -or -not $Now) { return }
    $newKeys  = @($Now.Findings | ForEach-Object { Get-FindingKey $_ })
    $oldKeys  = @($Prev.Findings | ForEach-Object { Get-FindingKey $_ })
    $resolved = @($Prev.Findings | Where-Object { $newKeys -notcontains (Get-FindingKey $_) })
    $added    = @($Now.Findings | Where-Object { $oldKeys -notcontains (Get-FindingKey $_) })
    Write-Title 'COMPARACIÓN CON EL ANÁLISIS ANTERIOR'
    if ($resolved.Count) { $resolved | ForEach-Object { Write-Ok "Resuelto: $($_.Title)" } }
    if ($added.Count)    { $added    | ForEach-Object { Write-Warn "Nuevo: $($_.Title)" } }
    if (-not $resolved.Count -and -not $added.Count) { Write-Info 'Sin cambios en los hallazgos (algunos ajustes requieren reiniciar para notarse).' }
    if ($Extra) { Write-Info $Extra }
}

function Invoke-Analysis {
    Write-Host ''
    Write-Host '   1) Rendimiento de la PC (CPU, RAM, disco)'
    Write-Host '   2) Red e Internet'
    $which = (Read-Host '  ¿Qué analizar? (Enter = 1)').Trim()
    if ($which -eq '2') {
        $prev = $script:NetReport
        $script:PlanMbps = if ($prev -and $prev.PlanMbps) { [int]$prev.PlanMbps } else { 0 }
        Invoke-Exported 'PCDoctor_Red' { Invoke-NetReport }
        Read-Reports
        if ($prev -and $script:NetReport) {
            Compare-Reports $prev $script:NetReport ('Bajada: {0} -> {1} Mbps   Subida: {2} -> {3} Mbps   Bajo carga: {4} -> {5}' -f `
                $prev.DownMbps, $script:NetReport.DownMbps, $prev.UpMbps, $script:NetReport.UpMbps, $prev.Bufferbloat, $script:NetReport.Bufferbloat)
        }
    } else {
        $prev = $script:Report
        Set-MeasureSeconds
        $script:FromOptimizer = $true
        Invoke-Exported 'PCDoctor' { Invoke-Report }
        $script:FromOptimizer = $false
        Read-Reports
        if ($prev -and $script:Report) {
            Compare-Reports $prev $script:Report ('CPU: {0:N0}% -> {1:N0}%   RAM: {2:N0}% -> {3:N0}%' -f $prev.CpuPct, $script:Report.CpuPct, $prev.RamPct, $script:Report.RamPct)
        }
    }
}

# Traduce un hallazgo a una acción del optimizador (o $null si es manual/informativo).
function Get-Action($F) {
    $app = "$($F.Data.App)"
    $wsl = @{ Key = 'wsl';      Label = 'Limitar RAM/CPU de WSL2/Docker';             Fn = 'Invoke-Wsl' }
    $def = @{ Key = 'defender'; Label = 'Excluir carpetas de desarrollo en Defender'; Fn = 'Invoke-DefenderExclusions' }

    switch ($F.Id) {
        # Rendimiento
        'STARTUP_MANY'    { return @{ Key = 'startup'; Label = 'Elegir qué programas dejan de arrancar con Windows'; Fn = 'Invoke-Startup' } }
        'RAM_XMP'         { return @{ Key = 'ram';     Label = 'Guía para activar D.O.C.P. y reiniciar al BIOS';     Fn = 'Invoke-RamGuide' } }
        'FAST_STARTUP'    { return @{ Key = 'fast';    Label = 'Desactivar el inicio rápido';                        Fn = 'Invoke-FastStartup' } }
        'UPTIME'          { return @{ Key = 'reboot';  Label = 'Programar un reinicio';                               Fn = 'Invoke-Reboot' } }
        'POWER_SAVER'     { return @{ Key = 'power';   Label = 'Cambiar el plan de energía';                          Fn = 'Invoke-PowerPlan' } }
        'CPU_THROTTLE'    { return @{ Key = 'power';   Label = 'Revisar el plan de energía';                          Fn = 'Invoke-PowerPlan' } }
        'DISK_SPACE'      { return @{ Key = 'clean';   Label = 'Limpiar archivos temporales';                         Fn = 'Invoke-Cleanup' } }
        'GPU_HAGS'        { return @{ Key = 'gpu';     Label = 'Activar programación de GPU por hardware';            Fn = 'Invoke-Gaming' } }
        'SUSPICIOUS_PROC' { return @{ Key = "scan:$($F.Data.Path)"; Label = 'Revisar el archivo (hash, firma, Defender)'; Fn = 'Invoke-ScanFile'; Arg = "$($F.Data.Path)" } }
        # Red
        'DNS_SLOW'        { return @{ Key = 'dns';     Label = 'Cambiar el DNS a uno rápido (Cloudflare / Quad9 / Google)'; Fn = 'Invoke-DnsChange'; Arg = "$($F.Data.Best)" } }
        'DNS_FAIL'        { return @{ Key = 'dns';     Label = 'Cambiar el DNS a uno fiable (Cloudflare / Quad9 / Google)'; Fn = 'Invoke-DnsChange'; Arg = "$($F.Data.Best)" } }
        'DNS_TIMEOUTS'    { return @{ Key = 'dns';     Label = 'Cambiar el DNS a uno fiable (Cloudflare / Quad9 / Google)'; Fn = 'Invoke-DnsChange' } }
        'NET_BUFFERBLOAT' { return @{ Key = 'bloat';   Label = 'Reducir el bufferbloat desde la PC + guía para el router'; Fn = 'Invoke-Bufferbloat' } }
        'NET_EEE'         { return @{ Key = 'nicpwr';  Label = 'Desactivar el ahorro de energía del adaptador';       Fn = 'Invoke-AdapterPower' } }
        'NET_POWER_OFF'   { return @{ Key = 'nicpwr';  Label = 'Desactivar el ahorro de energía del adaptador';       Fn = 'Invoke-AdapterPower' } }
        'NET_PROXY'       { return @{ Key = 'proxy';   Label = 'Desactivar el proxy del sistema';                     Fn = 'Invoke-DisableProxy' } }
        'NET_AUTOTUNING'  { return @{ Key = 'tcp';     Label = 'Restaurar el ajuste automático de TCP';               Fn = 'Invoke-Autotuning' } }
        'NET_APIPA'       { return @{ Key = 'renew';   Label = 'Renovar la IP';                                       Fn = 'Invoke-RenewIp' } }
        'NET_NO_GATEWAY'  { return @{ Key = 'renew';   Label = 'Renovar la IP';                                       Fn = 'Invoke-RenewIp' } }
    }

    if ($F.Id -in 'APP_CPU', 'APP_RAM', 'APP_IO', 'CPU_HIGH', 'RAM_HIGH') {
        if ($app -match '^(vmmem|vmmemwsl|com\.docker\.backend|wslservice)$') { return $wsl }
        if ($app -match '^(msmpeng|mpdefendercoreservice)$') { return $def }
        if ($app -and $script:SystemProcs -notcontains $app.ToLower()) {
            return @{ Key = "close:$app"; Label = "Cerrar $app"; Fn = 'Invoke-CloseApp'; Arg = $app }
        }
        return $null
    }
    if ($F.Id -in 'PAGING', 'COMMIT_HIGH', 'MEM_EXHAUSTED' -and $script:Report) {
        $top = $script:Report.TopRam | Where-Object { $script:SystemProcs -notcontains "$($_.Name)".ToLower() } | Select-Object -First 1
        if (-not $top) { return $null }
        if ($top.Name -match '^(vmmem|vmmemwsl)$') { return $wsl }
        return @{ Key = "close:$($top.Name)"; Label = "Cerrar $($top.Name) (lo que más RAM usa)"; Fn = 'Invoke-CloseApp'; Arg = $top.Name }
    }
    return $null
}

$script:LevelStyle = @{ CRIT = @('[CRÍTICO] ', 'Red'); WARN = @('[ATENCIÓN]', 'Yellow'); INFO = @('[INFO]    ', 'Cyan') }

function Get-Sources {
    $s = @()
    if ($script:Report)    { $s += [pscustomobject]@{ Tag = 'PC';  Name = 'Rendimiento'; R = $script:Report } }
    if ($script:NetReport) { $s += [pscustomobject]@{ Tag = 'RED'; Name = 'Red';         R = $script:NetReport } }
    return $s
}

function Get-Plan {
    $items = @(); $seen = @{}
    foreach ($src in Get-Sources) {
        foreach ($f in @($src.R.Findings)) {
            $a = Get-Action $f
            if ($a -and -not $seen.ContainsKey($a.Key)) {
                $seen[$a.Key] = $true
                $items += [pscustomobject]@{ F = $f; A = $a; Tag = $src.Tag }
            }
        }
    }
    return $items
}

function Format-Age($Time) {
    $age = (Get-Date) - [datetime]$Time
    if ($age.TotalMinutes -lt 60) { return 'hace {0:N0} min' -f $age.TotalMinutes }
    if ($age.TotalHours -lt 48) { return 'hace {0:N0} h' -f $age.TotalHours }
    return 'hace {0:N0} días' -f $age.TotalDays
}

function Show-Plan($Plan) {
    $sources = @(Get-Sources)
    if ($sources.Count -eq 0) { Write-Host ''; Write-Warn 'Todavía no hay análisis. Usa A) para analizar la PC o la red.'; return }
    Write-Host ''
    foreach ($s in $sources) {
        $old = ((Get-Date) - [datetime]$s.R.Time).TotalHours -ge 24
        Write-Host ('  Análisis de {0}: {1:dd/MM HH:mm} ({2}){3}' -f $s.Name, [datetime]$s.R.Time, (Format-Age $s.R.Time), $(if ($old) { '  <- viejo, conviene repetirlo' } else { '' })) -ForegroundColor $(if ($old) { 'Yellow' } else { 'DarkCyan' })
    }
    Write-Host ''
    if ($Plan.Count -eq 0) { Write-Ok 'No hay nada que el optimizador pueda corregir automáticamente.' }
    for ($i = 0; $i -lt $Plan.Count; $i++) {
        $f = $Plan[$i].F; $st = $script:LevelStyle["$($f.Level)"]
        Write-Host ('  {0,2}) ' -f ($i + 1)) -NoNewline
        Write-Host ('{0,-4}' -f $Plan[$i].Tag) -NoNewline -ForegroundColor DarkCyan
        Write-Host "$($st[0]) " -NoNewline -ForegroundColor $st[1]
        Write-Host $f.Title
        Write-Host ('                -> {0}' -f $Plan[$i].A.Label) -ForegroundColor Green
    }

    $manual = @()
    foreach ($s in $sources) { $manual += @($s.R.Findings | Where-Object { -not (Get-Action $_) }) }
    if ($manual.Count) {
        Write-Host ''
        Write-Host '  Requieren acción manual o son informativos:' -ForegroundColor DarkGray
        foreach ($f in $manual) {
            $st = $script:LevelStyle["$($f.Level)"]
            Write-Host "    $($st[0]) $($f.Title)" -ForegroundColor DarkGray
            Write-Host "                -> $($f.Advice)" -ForegroundColor DarkGray
        }
    }
}

function Invoke-Recommendation($Item) {
    $f = $Item.F; $st = $script:LevelStyle["$($f.Level)"]
    Write-Host ''
    Write-Host "  $($st[0]) " -NoNewline -ForegroundColor $st[1]
    Write-Host $f.Title -ForegroundColor White
    Write-Info "Diagnóstico: $($f.Advice)"
    if ($Item.A.Arg) { & $Item.A.Fn $Item.A.Arg } else { & $Item.A.Fn }
}

function Invoke-AllRecommendations($Plan) {
    if ($Plan.Count -eq 0) { Write-Ok 'No hay recomendaciones aplicables.'; return }
    if (-not $script:RestoreDone) {
        Write-Info 'Antes de cambiar nada conviene crear un punto de restauración.'
        Invoke-RestorePoint
    }
    for ($i = 0; $i -lt $Plan.Count; $i++) {
        Write-Host ''
        Write-Host ('  ════ Recomendación {0} de {1} ════' -f ($i + 1), $Plan.Count) -ForegroundColor Cyan
        Invoke-Recommendation $Plan[$i]
        if ($i -lt $Plan.Count - 1) { [void](Read-Host '  Enter para la siguiente') }
    }
    Write-Host ''
    Write-Ok 'Recomendaciones revisadas. Usa A) para analizar de nuevo y comparar el antes/después.'
}

# ─────────────────────────────────────────────────────────────────────────────
#  Menús
# ─────────────────────────────────────────────────────────────────────────────
function Write-OptBanner {
    Clear-Host
    Write-Host ''
    Write-Host '  ╔═══════════════════════════════════════════════╗' -ForegroundColor Cyan
    Write-Host '  ║   PCDoctor Optimizer                          ║' -ForegroundColor Cyan
    Write-Host '  ╚═══════════════════════════════════════════════╝' -ForegroundColor Cyan
}

function Invoke-ToolsMenu {
    while ($true) {
        Write-OptBanner
        Show-Status
        Write-Host ''
        Write-Host '   PC' -ForegroundColor DarkCyan
        Write-Host '    1) Crear punto de restauración'
        Write-Host '    2) Programas de inicio'
        Write-Host '    3) Limpiar archivos temporales'
        Write-Host '    4) Plan de energía'
        Write-Host '    5) Inicio rápido'
        Write-Host '    6) GPU y juegos (programación por hardware, Modo juego)'
        Write-Host '    7) Exclusiones de Defender para carpetas de desarrollo'
        Write-Host '    8) Limitar RAM/CPU de WSL2 / Docker'
        Write-Host '    9) RAM a velocidad completa (D.O.C.P.): guía y reinicio al BIOS'
        Write-Host '   Red' -ForegroundColor DarkCyan
        Write-Host '   10) Cambiar servidores DNS'
        Write-Host '   11) Bufferbloat: límites de subida y guía del router'
        Write-Host '   12) Ahorro de energía del adaptador de red'
        Write-Host '   13) Proxy del sistema'
        Write-Host '   14) Ajuste automático de TCP'
        Write-Host '   15) Renovar IP y limpiar caché DNS'
        Write-Host ''
        Write-Host '    0) Volver'
        Write-Host ''
        switch ((Read-Host '  Opción').Trim()) {
            '1'  { Invoke-RestorePoint;       Wait-Menu }
            '2'  { Invoke-Startup;            Wait-Menu }
            '3'  { Invoke-Cleanup;            Wait-Menu }
            '4'  { Invoke-PowerPlan;          Wait-Menu }
            '5'  { Invoke-FastStartup;        Wait-Menu }
            '6'  { Invoke-Gaming;             Wait-Menu }
            '7'  { Invoke-DefenderExclusions; Wait-Menu }
            '8'  { Invoke-Wsl;                Wait-Menu }
            '9'  { Invoke-RamGuide;           Wait-Menu }
            '10' { Invoke-DnsChange '';       Wait-Menu }
            '11' { Invoke-Bufferbloat;        Wait-Menu }
            '12' { Invoke-AdapterPower;       Wait-Menu }
            '13' { Invoke-DisableProxy;       Wait-Menu }
            '14' { Invoke-Autotuning;         Wait-Menu }
            '15' { Invoke-RenewIp;            Wait-Menu }
            '0'  { return }
        }
    }
}

# ─────────────────────────────────────────────────────────────────────────────
#  Utilidades compartidas por el menú
# ─────────────────────────────────────────────────────────────────────────────
# Ejecuta un análisis y, si la exportación está activa, guarda lo mostrado en un .txt del Escritorio.
function Invoke-Exported([string]$Prefix, [scriptblock]$Action) {
    $outFile = $null
    if ($script:ExportOn) {
        $outFile = Join-Path ([Environment]::GetFolderPath('Desktop')) ('{0}_{1:yyyyMMdd_HHmmss}.txt' -f $Prefix, (Get-Date))
        $script:Log = New-Object System.Text.StringBuilder
    }
    try {
        & $Action
    } catch {
        Write-Host ''
        Write-Host ("  Error inesperado: {0}  (línea {1})" -f $_.Exception.Message, $_.InvocationInfo.ScriptLineNumber) -ForegroundColor Red
    } finally {
        if ($outFile) {
            [IO.File]::WriteAllText($outFile, $script:Log.ToString(), (New-Object System.Text.UTF8Encoding $true))
            $script:Log = $null
            Write-Host "  Reporte guardado en: $outFile" -ForegroundColor Green
            Write-Host ''
        }
    }
}

function Set-MeasureSeconds {
    $s = Read-Host '  Segundos de medición (Enter = 10; usa más si la lentitud es intermitente)'
    if (-not ($s -match '^\d+$')) { $s = 10 }
    $script:Seconds = [int][math]::Max(2, [math]::Min(120, [int]$s))
}

# ─────────────────────────────────────────────────────────────────────────────
#  Optimizador (menú)
# ─────────────────────────────────────────────────────────────────────────────
function Invoke-Optimizer {
    try {
        Read-Reports
        if (-not $script:IsAdmin) {
            Write-OptBanner
            Write-Warn 'El optimizador se está ejecutando sin permisos de administrador: la mayoría de los cambios fallarán.'
            Write-Info 'Cierra y vuelve a abrir PCDoctor aceptando el aviso de permisos.'
            Wait-Menu
        }
        if (-not $script:Report -and -not $script:NetReport) {
            Write-OptBanner
            Write-Host ''
            Write-Info 'No encontré análisis previos. El optimizador los usa para saber qué corregir.'
            if (Confirm-Action '¿Analizar ahora?') { Invoke-Analysis; Wait-Menu }
        }

        while ($true) {
            Write-OptBanner
            $plan = @(Get-Plan)
            Show-Plan $plan
            Write-Host ''
            if ($plan.Count) {
                Write-Host ('   1-{0}) Aplicar una recomendación' -f $plan.Count)
                Write-Host '   R) Aplicar todas, una por una (crea punto de restauración primero)' -ForegroundColor Green
            }
            Write-Host '   A) Analizar de nuevo (PC o red) y comparar antes/después'
            Write-Host '   H) Herramientas: todos los ajustes manualmente'
            Write-Host '   U) Deshacer cambios de una sesión' -ForegroundColor Yellow
            Write-Host '   0) Volver'
            if ($script:BackupFile) { Write-Host ("`n  Cambios de esta sesión guardados en: {0}" -f $script:BackupFile) -ForegroundColor DarkGray }
            Write-Host ''
            $op = (Read-Host '  Opción').Trim().ToUpper()

            if ($op -match '^\d+$' -and [int]$op -ge 1 -and [int]$op -le $plan.Count) {
                Invoke-Recommendation $plan[[int]$op - 1]
                Wait-Menu
                continue
            }
            switch ($op) {
                'R' { Invoke-AllRecommendations $plan; Wait-Menu }
                'A' { Invoke-Analysis;                 Wait-Menu }
                'H' { Invoke-ToolsMenu }
                'U' { Invoke-Undo;                     Wait-Menu }
                '0' { return }
            }
        }
    } catch {
        Write-Err ("Error inesperado: {0} (línea {1})" -f $_.Exception.Message, $_.InvocationInfo.ScriptLineNumber)
        [void](Read-Host '  Enter para continuar')
    }
}

# ─────────────────────────────────────────────────────────────────────────────
#  Menú principal
# ─────────────────────────────────────────────────────────────────────────────
function Invoke-MainMenu {
    while ($true) {
        Clear-Host
        Write-Host ''
        Write-Host '  ╔═══════════════════════════════════════════════╗' -ForegroundColor Cyan
        Write-Host '  ║   PCDoctor Suite                              ║' -ForegroundColor Cyan
        Write-Host '  ╚═══════════════════════════════════════════════╝' -ForegroundColor Cyan
        Read-Reports
        Write-Host ''
        Write-Host ('  Último análisis de la PC : {0}' -f $(if ($script:Report) { '{0:dd/MM HH:mm} ({1}), {2} hallazgo(s)' -f [datetime]$script:Report.Time, (Format-Age $script:Report.Time), @($script:Report.Findings).Count } else { 'ninguno' })) -ForegroundColor DarkGray
        Write-Host ('  Último análisis de red   : {0}' -f $(if ($script:NetReport) { '{0:dd/MM HH:mm} ({1}), {2} hallazgo(s)' -f [datetime]$script:NetReport.Time, (Format-Age $script:NetReport.Time), @($script:NetReport.Findings).Count } else { 'ninguno' })) -ForegroundColor DarkGray
        if (-not $script:IsAdmin) { Write-Host '  (Sin permisos de administrador)' -ForegroundColor Yellow }
        Write-Host ''
        Write-Host '   1) Analizar rendimiento de la PC'
        Write-Host '   2) Monitor en vivo (Q para volver)'
        Write-Host '   3) Diagnosticar red e Internet'
        Write-Host '   4) Optimizador: aplicar correcciones según los análisis' -ForegroundColor Green
        Write-Host ('   E) Guardar reportes en el Escritorio: {0}' -f $(if ($script:ExportOn) { 'SÍ' } else { 'no' }))
        Write-Host '   0) Salir'
        Write-Host ''
        switch ((Read-Host '  Opción').Trim().ToUpper()) {
            '1' { Set-MeasureSeconds; Invoke-Exported 'PCDoctor' { Invoke-Report }; Wait-Menu }
            '2' { Invoke-Monitor }
            '3' {
                $script:PlanMbps = if ($script:NetReport -and $script:NetReport.PlanMbps) { [int]$script:NetReport.PlanMbps } else { 0 }
                Invoke-Exported 'PCDoctor_Red' { Invoke-NetReport }
                Wait-Menu
            }
            '4' { Invoke-Optimizer }
            'E' { $script:ExportOn = -not $script:ExportOn }
            '0' { return }
        }
    }
}

# ─────────────────────────────────────────────────────────────────────────────
#  Entrada
# ─────────────────────────────────────────────────────────────────────────────
switch ($Mode) {
    'Report'   { Invoke-Exported 'PCDoctor' { Invoke-Report } }
    'Monitor'  { Invoke-Monitor }
    'Net'      { Invoke-Exported 'PCDoctor_Red' { Invoke-NetReport } }
    'Optimize' { Invoke-Optimizer }
    default    { Invoke-MainMenu }
}
