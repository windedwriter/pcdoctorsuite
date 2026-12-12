# PCDoctor Suite

Herramienta de terminal para Windows que **diagnostica por qué tu PC o tu Internet van lentos** y **aplica las correcciones** de forma segura y reversible.

Es un solo script de PowerShell. No requiere instalar nada.

```
  ╔═══════════════════════════════════════════════╗
  ║   PCDoctor Suite                              ║
  ╚═══════════════════════════════════════════════╝

  Último análisis de la PC : 09/12 22:45 (hace 2 días), 3 hallazgo(s)
  Último análisis de red   : 10/12 21:31 (hace 25 h), 2 hallazgo(s)

   1) Analizar rendimiento de la PC
   2) Monitor en vivo (Q para volver)
   3) Diagnosticar red e Internet
   4) Optimizador: aplicar correcciones según los análisis
   E) Guardar reportes en el Escritorio: no
   0) Salir
```

---

## Contenido

| Archivo | Descripción |
|---|---|
| `PCDoctorSuite.ps1` | El script con las cuatro herramientas |
| `PCDoctor.bat` | Lanzador para abrirlo con doble clic |

## Requisitos

- Windows 10 u 11
- Windows PowerShell 5.1 (viene con Windows) o PowerShell 7
- Permisos de administrador para el optimizador (los análisis funcionan sin ellos, aunque con menos detalle)

## Uso rápido

Da doble clic en **`PCDoctor.bat`**, o abre PowerShell en la carpeta y ejecuta:

```powershell
powershell -ExecutionPolicy Bypass -File .\PCDoctorSuite.ps1
```

Windows pedirá permisos de administrador. Acéptalos para que el optimizador pueda aplicar cambios.

**Flujo recomendado:**

1. **Analiza** la PC (opción 1) y la red (opción 3), idealmente *mientras notas la lentitud*.
2. Abre el **Optimizador** (opción 4). Te muestra un plan con una acción concreta para cada problema encontrado.
3. Aplica las recomendaciones (**R** para todas, o su número para una sola).
4. Vuelve a analizar desde el optimizador (**A**). Te muestra qué se resolvió y cómo cambiaron las cifras.

---

## Herramientas

### 1. Análisis de rendimiento

Mide durante unos segundos qué está pasando en el equipo y genera un diagnóstico.

- Uso promedio de CPU, RAM, memoria virtual, disco y paginación
- Procesos que más consumen CPU, RAM y E/S, **agrupados por aplicación** (los 30 procesos de Chrome cuentan como uno)
- Qué es cada proceso conocido y qué hacer con él (Defender, Windows Update, WSL/Docker, navegadores…)
- Servicios dentro de cada `svchost` que consume CPU
- Frecuencia del CPU (detecta throttling por calor o por el plan de energía)
- Espacio en discos, tipo (SSD/HDD) y estado de salud
- RAM corriendo a velocidad base (XMP/D.O.C.P. apagado)
- Programas que arrancan con Windows
- Días sin reiniciar, inicio rápido, plan de energía, batería
- Eventos de los últimos 7 días: errores de disco, errores de hardware (WHEA), CPU limitado por el firmware, falta de memoria
- Procesos que consumen CPU desde carpetas inusuales (`Temp`, `ProgramData`…), típico de mineros y malware

### 2. Monitor en vivo

Vista tipo `top` que se refresca cada pocos segundos, con PID, CPU, RAM y E/S de cada proceso. Presiona **Q** o **Esc** para volver al menú.

### 3. Diagnóstico de red e Internet

Revisa la conexión tramo por tramo y te dice **dónde** está el problema:

```
   Tu PC ──[OK]── Router ──[OK]── Internet
   DNS [REGULAR]     Velocidad [OK]     Bajo carga [C]
```

- **Adaptador:** driver y su antigüedad, velocidad de enlace, full/half-duplex, opciones de ahorro de energía que causan microcortes
- **Wi-Fi:** señal, banda (2.4 o 5 GHz), canal, velocidad negociada y redes vecinas que interfieren
- **Latencia y pérdida de paquetes** hacia el router, Cloudflare y Google, para separar los problemas de tu red de los de tu proveedor
- **DNS:** compara tu DNS actual con Cloudflare, Google y Quad9
- **Velocidad real** de bajada y subida contra Cloudflare, comparada con tu plan contratado
- **Bufferbloat:** cuánto sube la latencia cuando la conexión se usa a fondo (calificación A+ a F)
- Errores de paquetes del adaptador, desconexiones y timeouts de DNS de los últimos 7 días
- **Configuración:** proxy del sistema (avisa si apunta a `127.0.0.1`, como un Burp o ZAP que se quedó configurado), archivo `hosts` con redirecciones sospechosas, ajuste automático de TCP
- Avisa si el tráfico sale por una VPN, porque entonces las pruebas miden la VPN y no tu Internet

> La prueba de velocidad consume entre 50 y 500 MB según tu conexión. Usa `-NoSpeedTest` para omitirla.

### 4. Optimizador

Lee los resultados de los análisis y propone una corrección para cada hallazgo. Antes de aplicar cada cambio explica qué hace y pide confirmación.

| Problema detectado | Acción |
|---|---|
| Muchos programas al inicio | Elegir cuáles desactivar (igual que el Administrador de tareas) |
| RAM a velocidad base | Guía para activar D.O.C.P./XMP y reinicio directo al BIOS |
| Inicio rápido activado | Desactivarlo |
| Muchos días sin reiniciar | Programar un reinicio |
| Plan de energía de ahorro / CPU limitado | Cambiar plan de energía |
| Poco espacio en disco | Limpiar temporales, caché de Windows Update y papelera |
| Programación de GPU por hardware apagada | Activarla |
| App que consume mucho CPU o RAM | Cerrarla (primero amablemente, luego forzado si hace falta) |
| WSL2/Docker (`vmmem`) consumiendo mucho | Limitar su RAM y CPU en `.wslconfig` |
| Defender consumiendo mucho | Excluir carpetas de desarrollo (con validaciones de seguridad) |
| Proceso sospechoso | Mostrar SHA256, firma digital y enlace a VirusTotal, y analizar con Defender |
| DNS lento o con fallos | Cambiar a Cloudflare, Quad9 o Google (los mide antes de elegir) |
| Bufferbloat | Desactivar el P2P de Windows Update, limitar la subida de OneDrive y similares con QoS, y guía para el router |
| Ahorro de energía del adaptador | Desactivarlo |
| Proxy del sistema activo | Desactivarlo |
| Ajuste automático de TCP alterado | Restaurarlo a Normal |
| Sin IP (169.254.x.x) | Renovar la IP |

Lo que no se puede arreglar con software (disco fallando, Wi-Fi con señal débil, problemas del proveedor) aparece aparte, con el consejo de qué hacer.

El menú **H) Herramientas** permite aplicar cualquier ajuste a mano, sin depender de un análisis.

---

## Seguridad: punto de restauración y deshacer

- La opción **R** crea un **punto de restauración** del sistema antes de aplicar cambios.
- Cada cambio (registro, DNS, plan de energía, exclusiones de Defender, políticas QoS, `.wslconfig`…) se guarda junto con su **valor anterior**.
- La opción **U) Deshacer** revierte todos los cambios de una sesión, en orden inverso.
- La limpieza de archivos temporales es lo único que no se puede deshacer, y solo borra cachés que Windows vuelve a generar.

---

## Parámetros

Para ir directo a una herramienta sin pasar por el menú:

```powershell
# Análisis de rendimiento de 20 segundos, guardado en el Escritorio
.\PCDoctorSuite.ps1 -Mode Report -Seconds 20 -Export

# Monitor en vivo con 15 filas, refresco cada segundo
.\PCDoctorSuite.ps1 -Mode Monitor -Top 15 -Interval 1

# Diagnóstico de red comparando con un plan de 200 Mbps
.\PCDoctorSuite.ps1 -Mode Net -PlanMbps 200

# Diagnóstico de red sin prueba de velocidad
.\PCDoctorSuite.ps1 -Mode Net -NoSpeedTest

# Abrir directamente el optimizador
.\PCDoctorSuite.ps1 -Mode Optimize
```

| Parámetro | Valores | Descripción |
|---|---|---|
| `-Mode` | `Menu` (default), `Report`, `Monitor`, `Net`, `Optimize` | Herramienta a abrir |
| `-Seconds` | 2–120 (default 6) | Duración de la medición de rendimiento |
| `-Top` | 3–50 (default 10) | Filas por tabla |
| `-Interval` | 1–60 (default 2) | Segundos entre refrescos del monitor |
| `-PlanMbps` | número | Velocidad contratada; si no se indica, se pregunta |
| `-NoSpeedTest` | switch | Omite la prueba de velocidad |
| `-Export` | switch | Guarda cada reporte como `.txt` en el Escritorio |
| `-NoElevate` | switch | No pide permisos de administrador |

> Si ejecutas el script desde una terminal ya abierta, antepón `powershell -ExecutionPolicy Bypass -File` como en el uso rápido, o ejecuta una vez `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.

---

## Archivos que genera

Todo queda en `%LOCALAPPDATA%\PCDoctor`:

| Archivo | Contenido |
|---|---|
| `ultimo_reporte.json` | Resultado del último análisis de rendimiento |
| `ultimo_red.json` | Resultado del último diagnóstico de red |
| `cambios_AAAAMMDD_HHMMSS.json` | Cambios de cada sesión del optimizador (para deshacer) |
| `*.deshecho.json` | Sesiones ya revertidas |

Con la exportación activa también se crean `PCDoctor_*.txt` y `PCDoctor_Red_*.txt` en el Escritorio.

---

## Solución de problemas

| Síntoma | Solución |
|---|---|
| *"la ejecución de scripts está deshabilitada"* | Usa el `.bat` o ejecuta con `powershell -ExecutionPolicy Bypass -File …` |
| Los acentos se ven mal | Asegúrate de que el `.ps1` esté guardado en UTF-8 **con BOM** (así viene) |
| No aparece la señal ni el canal del Wi-Fi | Activa la ubicación: Configuración > Privacidad > Ubicación |
| Temperatura "no disponible" | Muchas placas no la exponen a Windows; usa HWiNFO o LibreHardwareMonitor |
| La prueba de velocidad falla | Un firewall, proxy o filtro puede estar bloqueando `speed.cloudflare.com` |
| El optimizador dice que no tiene permisos | Cierra y vuelve a abrir, y acepta el aviso de permisos (UAC) |
| Algo dejó de funcionar tras un cambio | Usa **U) Deshacer** o el punto de restauración (`rstrui.exe`) |

---

## Privacidad

Todo se ejecuta en tu equipo. Las únicas conexiones externas son las del diagnóstico de red: pings y consultas DNS a Cloudflare, Google y Quad9, y la prueba de velocidad contra `speed.cloudflare.com`. No se envía ningún dato del equipo a ningún servidor.
