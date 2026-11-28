<#
.SYNOPSIS
  Auditor de exposición de puertos para Windows (defensivo/hardening).
.DESCRIPTION
  Recopila puertos TCP/UDP en escucha, los correlaciona con proceso/servicio/firewall,
  clasifica el riesgo con heurísticas y genera un informe HTML + JSON.
  NO realiza cambios en el sistema. Las remediaciones son sugerencias para revisar.

.PARAMETER OutputDir
  Directorio de salida para report.html y findings.json.
.PARAMETER Format
  HTML, JSON o All (default: All).
.PARAMETER MockData
  Genera un reporte de ejemplo con datos ficticios (útil para pruebas/demo).
.PARAMETER SkipRemediation
  Omite las sugerencias de remediación en el informe.
.EXAMPLE
  .\win-port-audit.ps1 -OutputDir .\audit-out
.EXAMPLE
  .\win-port-audit.ps1 -MockData -OutputDir .\sample-output
#>
[CmdletBinding()]
param(
  [string]$OutputDir = ".\win-port-audit-out",
  [ValidateSet("HTML","JSON","All")]
  [string]$Format = "All",
  [switch]$MockData,
  [switch]$SkipRemediation
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

# ----------------------------- Utilidades ---------------------------------
function Test-IsWindowsOS {
  if ($PSVersionTable.PSEdition -eq 'Desktop') { return $true }
  if (Get-Variable -Name IsWindows -ErrorAction SilentlyContinue) { return [bool]$IsWindows }
  return ($env:OS -eq 'Windows_NT')
}

function Ensure-Dir([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path)) {
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
  }
}

function Get-SeverityRank([string]$Severity) {
  switch ($Severity) {
    'Critical' { return 4 }
    'High'     { return 3 }
    'Medium'   { return 2 }
    'Low'      { return 1 }
    default    { return 0 } # Info
  }
}

function Get-SeverityColor([string]$Severity) {
  switch ($Severity) {
    'Critical' { return '#b91c1c' }
    'High'     { return '#dc2626' }
    'Medium'   { return '#d97706' }
    'Low'      { return '#2563eb' }
    default    { return '#6b7280' }
  }
}

# ------------------------ Base de conocimiento ----------------------------
function Get-PortKnowledgeBase {
  # Clave: "PORT/PROTO" (PROTO en mayúsculas). Valor: hashtable con metadatos.
  $kb = @{}
  $entries = @(
    @{ Port=3389; Proto='TCP'; Name='RDP';          Risk='High';     Reason='Escritorio remoto expuesto permite fuerza bruta, exploits y movimiento lateral.' }
    @{ Port=445;  Proto='TCP'; Name='SMB';          Risk='Critical'; Reason='SMB expuesto históricamente asociado a ransomware/movimiento lateral (EternalBlue, relay, etc.).' }
    @{ Port=135;  Proto='TCP'; Name='RPC Endpoint'; Risk='High';     Reason='RPC puede filtrar información y facilitar movimiento lateral si está expuesto.' }
    @{ Port=139;  Proto='TCP'; Name='NetBIOS';      Risk='High';     Reason='NetBIOS/SMB legado expuesto; riesgo de enumeración y ataques SMB.' }
    @{ Port=5985; Proto='TCP'; Name='WinRM HTTP';   Risk='High';     Reason='WinRM permite administración remota; si se expone, es objetivo de abuso de credenciales.' }
    @{ Port=5986; Proto='TCP'; Name='WinRM HTTPS';  Risk='Medium';   Reason='WinRM sobre HTTPS; menor riesgo que HTTP pero sensible si está ampliamente expuesto.' }
    @{ Port=23;   Proto='TCP'; Name='Telnet';       Risk='Critical'; Reason='Telnet transmite credenciales en claro; no debería estar expuesto.' }
    @{ Port=21;   Proto='TCP'; Name='FTP';          Risk='High';     Reason='FTP suele transmitir credenciales en claro y es frecuentemente mal configurado.' }
    @{ Port=1433; Proto='TCP'; Name='MSSQL';        Risk='High';     Reason='Base de datos expuesta; objetivo de fuerza bruta y explotación.' }
    @{ Port=1434; Proto='UDP'; Name='MSSQL Browser';Risk='Medium';   Reason='Puede revelar información de instancias MSSQL.' }
    @{ Port=3306; Proto='TCP'; Name='MySQL';        Risk='High';     Reason='Base de datos expuesta; no debería ser accesible desde redes no confiables.' }
    @{ Port=5432; Proto='TCP'; Name='PostgreSQL';   Risk='High';     Reason='Base de datos expuesta; restringir a redes confiables.' }
    @{ Port=6379; Proto='TCP'; Name='Redis';        Risk='High';     Reason='Redis expuesto puede llevar a compromiso si no tiene auth/TLS adecuados.' }
    @{ Port=27017;Proto='TCP'; Name='MongoDB';      Risk='High';     Reason='Base de datos expuesta; históricamente fuente de fugas por mala configuración.' }
    @{ Port=9200; Proto='TCP'; Name='Elasticsearch';Risk='High';     Reason='API de Elasticsearch expuesta puede exponer datos o permitir abuso.' }
    @{ Port=5900; Proto='TCP'; Name='VNC';          Risk='High';     Reason='Escritorio remoto alternativo; frecuentemente con auth débil.' }
    @{ Port=111;  Proto='TCP'; Name='RPCBind';      Risk='High';     Reason='Servicio de mapeo RPC; útil para enumeración/ataques.' }
    @{ Port=2049; Proto='TCP'; Name='NFS';          Risk='High';     Reason='NFS expuesto puede exponer ficheros si está mal configurado.' }
    @{ Port=161;  Proto='UDP'; Name='SNMP';         Risk='Medium';   Reason='SNMP puede filtrar información; v1/v2c son inseguros.' }
    @{ Port=389;  Proto='TCP'; Name='LDAP';         Risk='Medium';   Reason='LDAP expuesto puede permitir enumeración; depende del contexto.' }
    @{ Port=636;  Proto='TCP'; Name='LDAPS';        Risk='Medium';   Reason='LDAP sobre TLS; sensible si se expone innecesariamente.' }
    @{ Port=3268; Proto='TCP'; Name='AD GC';        Risk='Medium';   Reason='Global Catalog de AD; sensible en controladores de dominio expuestos.' }
    @{ Port=88;   Proto='TCP'; Name='Kerberos';     Risk='Medium';   Reason='Kerberos expuesto fuera de red de confianza aumenta superficie.' }
    @{ Port=53;   Proto='UDP'; Name='DNS';          Risk='Medium';   Reason='DNS expuesto puede usarse para amplificación o filtrado; depende del rol.' }
    @{ Port=25;   Proto='TCP'; Name='SMTP';         Risk='Medium';   Reason='SMTP expuesto puede ser abusado si está mal configurado.' }
    @{ Port=80;   Proto='TCP'; Name='HTTP';         Risk='Info';     Reason='Servicio web; revisar si debe estar expuesto y si está actualizado.' }
    @{ Port=443;  Proto='TCP'; Name='HTTPS';        Risk='Info';     Reason='Servicio web TLS; revisar exposición intencional y configuración.' }
    @{ Port=8080; Proto='TCP'; Name='HTTP-alt';     Risk='Medium';   Reason='Puerto web alternativo; a menudo paneles/admin no endurecidos.' }
    @{ Port=8443; Proto='TCP'; Name='HTTPS-alt';    Risk='Medium';   Reason='Puerto web alternativo; revisar si es panel de administración.' }
  )
  foreach ($e in $entries) { $kb["$($e.Port)/$($e.Proto)"] = $e }
  return $kb
}

# ------------------------- Clasificación / riesgo -------------------------
function Get-Exposure([string]$LocalAddress) {
  if (-not $LocalAddress) { return 'Unknown' }
  $a = $LocalAddress.Trim()
  if ($a -in @('127.0.0.1','::1','0:0:0:0:0:0:0:1')) { return 'LocalOnly' }
  if ($a -in @('0.0.0.0','::','[::]')) { return 'AllInterfaces' }
  return 'SpecificIP' # IP concreta no loopback; puede ser expuesta en esa interfaz
}

function Get-Severity([hashtable]$Finding, [hashtable]$KbEntry) {
  $exposure = $Finding.Exposure
  $fw = $Finding.FirewallInboundAllow
  $base = 'Info'
  $reason = 'Puerto en escucha sin señal de alto riesgo conocida.'

  if ($KbEntry) {
    $base = $KbEntry.Risk
    $reason = $KbEntry.Reason
  }

  # Ajuste por exposición y firewall. Heurística defensiva (no un CVSS real).
  $sev = $base
  if ($exposure -eq 'LocalOnly') {
    # Servicio local: reduce severidad salvo casos extremos; mantiene visibilidad.
    if ($base -in @('Critical','High')) { $sev = 'Low' }
    elseif ($base -eq 'Medium') { $sev = 'Info' }
    else { $sev = 'Info' }
    $reason = "$reason (Bind solo local: exposición remota reducida; revisar si debe ser local.)"
  }
  elseif ($exposure -in @('AllInterfaces','SpecificIP')) {
    if ($fw -eq $true) {
      # Firewall permite: mantener o subir levemente para conocidos
      if ($base -eq 'Info') { $sev = 'Medium' }
      else { $sev = $base }
      $reason = "$reason (Bind $exposure y firewall permite entrada: revisar necesidad de exposición.)"
    }
    elseif ($fw -eq $false) {
      # No se vio regla allow: reducir un nivel
      if ($base -eq 'Critical') { $sev = 'High' }
      elseif ($base -eq 'High') { $sev = 'Medium' }
      elseif ($base -eq 'Medium') { $sev = 'Low' }
      else { $sev = 'Info' }
      $reason = "$reason (No se detectó regla inbound allow obvia; confirmar firewall real y alcance.)"
    }
    else {
      # desconocido
      if ($base -eq 'Info') { $sev = 'Low' }
      else { $sev = $base }
      $reason = "$reason (Estado de firewall no determinado; verificar manualmente.)"
    }
  }

  return @{ Severity = $sev; Reason = $reason }
}

# ----------------------- Sugerencias de remediación -----------------------
function Get-Remediation([hashtable]$F) {
  $suggestions = New-Object System.Collections.Generic.List[string]
  $port = $F.LocalPort
  $proto = $F.Protocol
  $svc = $F.ServiceName
  $proc = $F.ProcessName
  $addr = $F.LocalAddress

  $suggestions.Add("REVISAR ANTES DE APLICAR. No ejecutar a ciegas; puede afectar servicios legítimos.")

  if ($F.Exposure -ne 'LocalOnly') {
    $suggestions.Add("# 1) Restringir firewall a IPs/redes confiables (ejemplo):")
    $suggestions.Add("New-NetFirewallRule -DisplayName 'Allow-$proto-$port-Trusted' -Direction Inbound -Action Allow -Protocol $proto -LocalPort $port -RemoteAddress 10.0.0.0/8,192.168.0.0/16")
    $suggestions.Add("# Luego revisar/eliminar reglas amplias que permitan $proto/$port desde Any.")
  }

  if ($svc -and $svc -ne '-') {
    $suggestions.Add("# 2) Si el servicio NO es necesario, deshabilitarlo:")
    $suggestions.Add("Stop-Service -Name '$svc' -Force")
    $suggestions.Add("Set-Service -Name '$svc' -StartupType Disabled")
  } else {
    $suggestions.Add("# 2) Identificar qué aplicación abre el puerto y deshabilitarla si no es necesaria:")
    $suggestions.Add("# Get-Process -Id $($F.Pid) | Format-List *")
    $suggestions.Add("# Get-CimInstance Win32_Process -Filter 'ProcessId=$($F.Pid)' | Select Name,ExecutablePath,CommandLine")
  }

  # Sugerencias específicas por puerto
  switch ("$port/$proto") {
    '3389/TCP' {
      $suggestions.Add("# RDP: restringir por VPN/IP, habilitar NLA, considerar cambiar puerto solo como defensa en profundidad (no seguridad real).")
      $suggestions.Add("# Verificar NLA: (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').UserAuthentication")
    }
    '445/TCP' {
      $suggestions.Add("# SMB: no exponer a Internet; bloquear entrada desde redes no confiables.")
      $suggestions.Add("# Si no se usa compartición SMB entrante: deshabilitar regla 'File and Printer Sharing' según perfil.")
    }
    '5985/TCP' {
      $suggestions.Add("# WinRM HTTP: preferir HTTPS (5986), restringir a hosts de administración.")
      $suggestions.Add("# Ver listeners: winrm enumerate winrm/config/listener")
    }
    '135/TCP' {
      $suggestions.Add("# RPC: limitar exposición; en hosts no-DC suele no necesitar acceso remoto amplio.")
    }
    '1433/TCP' {
      $suggestions.Add("# MSSQL: bind a localhost o IP interna, usar firewall por origen, revisar SQL Browser.")
    }
    '23/TCP' {
      $suggestions.Add("# Telnet: desinstalar/deshabilitar. Usar SSH/WinRM HTTPS según caso.")
    }
  }

  if ($F.Exposure -eq 'AllInterfaces') {
    $suggestions.Add("# 3) Si la app lo soporta, configurar bind solo a localhost/IP interna (app-specific).")
  }

  return ($suggestions -join "`n")
}

# --------------------------- Firewall (best-effort) ------------------------
function Test-PortInFilter([string]$LocalPortFilter, [int]$Port) {
  if (-not $LocalPortFilter) { return $false }
  foreach ($token in ($LocalPortFilter -split ',')) {
    $t = $token.Trim()
    if ($t -eq 'Any') { return $true }
    if ($t -match '^\d+$') { if ([int]$t -eq $Port) { return $true }; continue }
    if ($t -match '^(\d+)-(\d+)$') {
      $start = [int]$Matches[1]; $end = [int]$Matches[2]
      if ($Port -ge $start -and $Port -le $end) { return $true }
    }
    # RPC/RPCEPMap/IPHTTPS etc. - no podemos mapear a puerto fijo aquí
  }
  return $false
}

function Get-FirewallAllowIndex {
  # Devuelve lista de reglas allow inbound habilitadas con sus filtros de puerto/app.
  $index = @()
  try {
    $rules = @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction Stop)
  } catch {
    Write-Warning "No se pudieron leer reglas de firewall: $($_.Exception.Message)"
    return @{ Available = $false; Rules = @(); Error = $_.Exception.Message }
  }

  foreach ($r in $rules) {
    try { $pf = $r | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue } catch { $pf = $null }
    try { $af = $r | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue } catch { $af = $null }
    $localPorts = @()
    $proto = 'Any'
    if ($pf) {
      $proto = [string]$pf.Protocol
      $localPorts = @($pf.LocalPort)
    }
    $appPath = $null
    if ($af) { $appPath = [string]$af.Program }
    $index += [pscustomobject]@{
      Name        = [string]$r.Name
      DisplayName = [string]$r.DisplayName
      Profile     = [string]$r.Profile
      Protocol    = $proto
      LocalPorts  = $localPorts
      Program     = $appPath
    }
  }
  return @{ Available = $true; Rules = $index; Error = $null }
}

function Test-FirewallInboundAllow([hashtable]$FwIndex, [int]$Port, [string]$Protocol, [string]$ProcessPath) {
  if (-not $FwIndex.Available) { return $null } # desconocido
  $protoNorm = $Protocol.ToUpperInvariant()
  foreach ($r in $FwIndex.Rules) {
    $ruleProto = ([string]$r.Protocol).ToUpperInvariant()
    $protoMatch = ($ruleProto -eq 'ANY' -or $ruleProto -eq $protoNorm -or $ruleProto -eq '256') # 256=Any a veces
    if (-not $protoMatch) { continue }

    $portMatch = $false
    foreach ($lp in @($r.LocalPorts)) {
      if (Test-PortInFilter -LocalPortFilter ([string]$lp) -Port $Port) { $portMatch = $true; break }
    }
    # Regla por app (Any port) también puede aplicar
    $appMatch = $false
    if ($r.Program -and $r.Program -ne 'Any') {
      if ($ProcessPath -and $ProcessPath -ne '-') {
        if ([string]$r.Program -ieq $ProcessPath) { $appMatch = $true }
      }
    } elseif ($r.Program -eq 'Any' -and ($r.LocalPorts -contains 'Any')) {
      # Any/Any - muy permisiva, pero cuenta
      $portMatch = $true
    }

    if ($portMatch -or ($appMatch -and ($r.LocalPorts -contains 'Any'))) { return $true }
  }
  return $false
}

# --------------------------- Recolección Windows --------------------------
function Get-HostMeta {
  $meta = [ordered]@{
    Hostname      = $env:COMPUTERNAME
    User          = $env:USERNAME
    Domain        = $env:USERDOMAIN
    OS            = $null
    OsVersion     = $null
    NetworkProfiles = @()
    CollectedAt   = (Get-Date).ToString('o')
    IsAdmin       = $false
  }
  try {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $meta.OS = [string]$os.Caption
    $meta.OsVersion = [string]$os.Version
  } catch {}
  try {
    $profiles = @(Get-NetConnectionProfile -ErrorAction Stop | Select-Object Name,InterfaceAlias,NetworkCategory)
    $meta.NetworkProfiles = @($profiles | ForEach-Object { [ordered]@{ Name=$_.Name; Interface=$_.InterfaceAlias; Category=[string]$_.NetworkCategory } })
  } catch {}
  try {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    $meta.IsAdmin = $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  } catch {}
  return $meta
}

function New-FindingObject {
  param(
    [string]$Protocol,[int]$LocalPort,[string]$LocalAddress,[int]$OwnerPid,
    [string]$ProcessName,[string]$ProcessPath,[string]$CommandLine,
    [string]$ServiceName,[string]$ServiceDisplay,[string]$ServiceStartMode,[string]$ServiceAccount,
    [object]$FirewallInboundAllow,[string]$Exposure,
    [string]$Severity,[string]$Reason,[string]$KnownService,[string]$Remediation
  )
  return [ordered]@{
    Protocol             = $Protocol
    LocalPort            = $LocalPort
    LocalAddress         = $LocalAddress
    Exposure             = $Exposure
    Pid                  = $OwnerPid
    ProcessName          = if ($ProcessName) { $ProcessName } else { '-' }
    ProcessPath          = if ($ProcessPath) { $ProcessPath } else { '-' }
    CommandLine          = if ($CommandLine) { $CommandLine } else { '-' }
    ServiceName          = if ($ServiceName) { $ServiceName } else { '-' }
    ServiceDisplay       = if ($ServiceDisplay) { $ServiceDisplay } else { '-' }
    ServiceStartMode     = if ($ServiceStartMode) { $ServiceStartMode } else { '-' }
    ServiceAccount       = if ($ServiceAccount) { $ServiceAccount } else { '-' }
    FirewallInboundAllow = $FirewallInboundAllow  # $true/$false/$null
    Severity             = $Severity
    SeverityRank         = Get-SeverityRank $Severity
    KnownService         = if ($KnownService) { $KnownService } else { '-' }
    Reason               = $Reason
    Remediation          = if ($Remediation) { $Remediation } else { '' }
  }
}

function Get-AuditFindings {
  $kb = Get-PortKnowledgeBase
  $fwIndex = Get-FirewallAllowIndex

  # Caches
  $procByPid = @{}
  try {
    foreach ($p in @(Get-CimInstance Win32_Process -ErrorAction Stop)) {
      $procByPid[[int]$p.ProcessId] = $p
    }
  } catch { Write-Warning "No se pudieron leer procesos: $($_.Exception.Message)" }

  $servicesByPid = @{}
  try {
    foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction Stop)) {
      $spid = [int]$s.ProcessId
      if (-not $servicesByPid.ContainsKey($spid)) { $servicesByPid[$spid] = New-Object System.Collections.Generic.List[object] }
      $servicesByPid[$spid].Add($s)
    }
  } catch { Write-Warning "No se pudieron leer servicios: $($_.Exception.Message)" }

  $endpoints = @()
  try {
    $tcp = @(Get-NetTCPConnection -State Listen -ErrorAction Stop)
    foreach ($t in $tcp) {
      $endpoints += [pscustomobject]@{ Protocol='TCP'; LocalAddress=[string]$t.LocalAddress; LocalPort=[int]$t.LocalPort; Pid=[int]$t.OwningProcess }
    }
  } catch { Write-Warning "No se pudieron leer TCP listen: $($_.Exception.Message)" }

  try {
    $udp = @(Get-NetUDPEndpoint -ErrorAction Stop)
    foreach ($u in $udp) {
      $endpoints += [pscustomobject]@{ Protocol='UDP'; LocalAddress=[string]$u.LocalAddress; LocalPort=[int]$u.LocalPort; Pid=[int]$u.OwningProcess }
    }
  } catch { Write-Warning "No se pudieron leer UDP endpoints: $($_.Exception.Message)" }

  # Dedup por proto/addr/port/pid
  $seen = @{}
  $findings = New-Object System.Collections.Generic.List[object]
  foreach ($e in $endpoints) {
    $key = "$($e.Protocol)|$($e.LocalAddress)|$($e.LocalPort)|$($e.Pid)"
    if ($seen.ContainsKey($key)) { continue }
    $seen[$key] = $true

    $procName = '-'; $procPath = '-'; $cmd = '-'
    $pobj = $null
    if ($procByPid.ContainsKey($e.Pid)) { $pobj = $procByPid[$e.Pid] }
    if ($pobj) {
      $procName = [string]$pobj.Name
      $procPath = if ($pobj.ExecutablePath) { [string]$pobj.ExecutablePath } else { '-' }
      $cmd = if ($pobj.CommandLine) { [string]$pobj.CommandLine } else { '-' }
    } else {
      try { $gp = Get-Process -Id $e.Pid -ErrorAction SilentlyContinue; if ($gp) { $procName = $gp.ProcessName; $procPath = $gp.Path } } catch {}
    }

    $svcName = '-'; $svcDisplay = '-'; $svcStart = '-'; $svcAcct = '-'
    if ($servicesByPid.ContainsKey($e.Pid)) {
      $svcs = @($servicesByPid[$e.Pid])
      $svcName = ($svcs | ForEach-Object { [string]$_.Name } | Select-Object -Unique) -join ', '
      $svcDisplay = ($svcs | ForEach-Object { [string]$_.DisplayName } | Select-Object -Unique) -join ', '
      $svcStart = ($svcs | ForEach-Object { [string]$_.StartMode } | Select-Object -Unique) -join ', '
      $svcAcct = ($svcs | ForEach-Object { [string]$_.StartName } | Select-Object -Unique) -join ', '
    }

    $exposure = Get-Exposure -LocalAddress $e.LocalAddress
    $fwAllow = Test-FirewallInboundAllow -FwIndex $fwIndex -Port $e.LocalPort -Protocol $e.Protocol -ProcessPath $procPath
    $kbKey = "$($e.LocalPort)/$($e.Protocol)"
    $kbEntry = $null
    if ($kb.ContainsKey($kbKey)) { $kbEntry = $kb[$kbKey] }

    $baseFinding = @{
      LocalPort=$e.LocalPort; Protocol=$e.Protocol; LocalAddress=$e.LocalAddress;
      Pid=$e.Pid; ProcessName=$procName; ProcessPath=$procPath; CommandLine=$cmd;
      ServiceName=$svcName; Exposure=$exposure; FirewallInboundAllow=$fwAllow
    }
    $sevInfo = Get-Severity -Finding $baseFinding -KbEntry $kbEntry
    $remediation = ''
    if (-not $SkipRemediation) { $remediation = Get-Remediation -F $baseFinding }

    $knownSvc = if ($kbEntry) { $kbEntry.Name } else { '-' }
    $obj = New-FindingObject -Protocol $e.Protocol -LocalPort $e.LocalPort -LocalAddress $e.LocalAddress -OwnerPid $e.Pid `
      -ProcessName $procName -ProcessPath $procPath -CommandLine $cmd `
      -ServiceName $svcName -ServiceDisplay $svcDisplay -ServiceStartMode $svcStart -ServiceAccount $svcAcct `
      -FirewallInboundAllow $fwAllow -Exposure $exposure `
      -Severity $sevInfo.Severity -Reason $sevInfo.Reason -KnownService $knownSvc -Remediation $remediation
    $findings.Add([pscustomobject]$obj)
  }

  # Orden: severidad desc, puerto asc
  $sorted = $findings | Sort-Object @{Expression={Get-SeverityRank $_.Severity};Descending=$true}, @{Expression={$_.LocalPort};Ascending=$true}
  return @($sorted)
}

# ----------------------------- Mock data ----------------------------------
function Get-MockFindings {
  $samples = @(
    @{ Protocol='TCP'; LocalPort=3389; LocalAddress='0.0.0.0'; Exposure='AllInterfaces'; Pid=1128; ProcessName='svchost.exe'; ProcessPath='C:\Windows\System32\svchost.exe'; CommandLine='C:\Windows\System32\svchost.exe -k termsvcs'; ServiceName='TermService'; ServiceDisplay='Remote Desktop Services'; ServiceStartMode='Auto'; ServiceAccount='NT Authority\NetworkService'; FirewallInboundAllow=$true; KnownService='RDP'; Severity='High'; Reason='Escritorio remoto expuesto permite fuerza bruta, exploits y movimiento lateral. (Bind AllInterfaces y firewall permite entrada: revisar necesidad de exposición.)' }
    @{ Protocol='TCP'; LocalPort=445; LocalAddress='0.0.0.0'; Exposure='AllInterfaces'; Pid=4; ProcessName='System'; ProcessPath='-'; CommandLine='-'; ServiceName='LanmanServer'; ServiceDisplay='Server'; ServiceStartMode='Auto'; ServiceAccount='LocalSystem'; FirewallInboundAllow=$true; KnownService='SMB'; Severity='Critical'; Reason='SMB expuesto históricamente asociado a ransomware/movimiento lateral (EternalBlue, relay, etc.). (Bind AllInterfaces y firewall permite entrada: revisar necesidad de exposición.)' }
    @{ Protocol='TCP'; LocalPort=135; LocalAddress='0.0.0.0'; Exposure='AllInterfaces'; Pid=888; ProcessName='svchost.exe'; ProcessPath='C:\Windows\System32\svchost.exe'; CommandLine='C:\Windows\system32\svchost.exe -k RPCSS'; ServiceName='RpcSs'; ServiceDisplay='Remote Procedure Call (RPC)'; ServiceStartMode='Auto'; ServiceAccount='NT AUTHORITY\NetworkService'; FirewallInboundAllow=$true; KnownService='RPC Endpoint'; Severity='High'; Reason='RPC puede filtrar información y facilitar movimiento lateral si está expuesto. (Bind AllInterfaces y firewall permite entrada: revisar necesidad de exposición.)' }
    @{ Protocol='TCP'; LocalPort=5985; LocalAddress='0.0.0.0'; Exposure='AllInterfaces'; Pid=4; ProcessName='System'; ProcessPath='-'; CommandLine='-'; ServiceName='WinRM'; ServiceDisplay='Windows Remote Management (WS-Management)'; ServiceStartMode='Manual'; ServiceAccount='LocalSystem'; FirewallInboundAllow=$false; KnownService='WinRM HTTP'; Severity='Medium'; Reason='WinRM permite administración remota; si se expone, es objetivo de abuso de credenciales. (No se detectó regla inbound allow obvia; confirmar firewall real y alcance.)' }
    @{ Protocol='TCP'; LocalPort=1433; LocalAddress='0.0.0.0'; Exposure='AllInterfaces'; Pid=3512; ProcessName='sqlservr.exe'; ProcessPath='C:\Program Files\Microsoft SQL Server\MSSQL15.SQLEXPRESS\MSSQL\Binn\sqlservr.exe'; CommandLine='"C:\Program Files\Microsoft SQL Server\MSSQL15.SQLEXPRESS\MSSQL\Binn\sqlservr.exe" -sSQLEXPRESS'; ServiceName='MSSQL$SQLEXPRESS'; ServiceDisplay='SQL Server (SQLEXPRESS)'; ServiceStartMode='Auto'; ServiceAccount='NT Service\MSSQL$SQLEXPRESS'; FirewallInboundAllow=$true; KnownService='MSSQL'; Severity='High'; Reason='Base de datos expuesta; objetivo de fuerza bruta y explotación. (Bind AllInterfaces y firewall permite entrada: revisar necesidad de exposición.)' }
    @{ Protocol='TCP'; LocalPort=8080; LocalAddress='0.0.0.0'; Exposure='AllInterfaces'; Pid=4920; ProcessName='python.exe'; ProcessPath='C:\Apps\venv\Scripts\python.exe'; CommandLine='python.exe -m http.server 8080'; ServiceName='-'; ServiceDisplay='-'; ServiceStartMode='-'; ServiceAccount='-'; FirewallInboundAllow=$true; KnownService='HTTP-alt'; Severity='Medium'; Reason='Puerto web alternativo; a menudo paneles/admin no endurecidos. (Bind AllInterfaces y firewall permite entrada: revisar necesidad de exposición.)' }
    @{ Protocol='TCP'; LocalPort=5432; LocalAddress='127.0.0.1'; Exposure='LocalOnly'; Pid=2740; ProcessName='postgres.exe'; ProcessPath='C:\Program Files\PostgreSQL\15\bin\postgres.exe'; CommandLine='postgres.exe -D ...'; ServiceName='postgresql-x64-15'; ServiceDisplay='postgresql-x64-15'; ServiceStartMode='Auto'; ServiceAccount='NT AUTHORITY\NetworkService'; FirewallInboundAllow=$false; KnownService='PostgreSQL'; Severity='Low'; Reason='Base de datos expuesta; restringir a redes confiables. (Bind solo local: exposición remota reducida; revisar si debe ser local.)' }
    @{ Protocol='UDP'; LocalPort=5353; LocalAddress='0.0.0.0'; Exposure='AllInterfaces'; Pid=3120; ProcessName='chrome.exe'; ProcessPath='C:\Program Files\Google\Chrome\Application\chrome.exe'; CommandLine='"C:\Program Files\Google\Chrome\Application\chrome.exe"'; ServiceName='-'; ServiceDisplay='-'; ServiceStartMode='-'; ServiceAccount='-'; FirewallInboundAllow=$null; KnownService='-'; Severity='Low'; Reason='Puerto en escucha sin señal de alto riesgo conocida. (Estado de firewall no determinado; verificar manualmente.)' }
  )

  $list = New-Object System.Collections.Generic.List[object]
  foreach ($s in $samples) {
    $rem = ''
    if (-not $SkipRemediation) { $rem = Get-Remediation -F $s }
    $obj = New-FindingObject -Protocol $s.Protocol -LocalPort $s.LocalPort -LocalAddress $s.LocalAddress -OwnerPid $s.Pid `
      -ProcessName $s.ProcessName -ProcessPath $s.ProcessPath -CommandLine $s.CommandLine `
      -ServiceName $s.ServiceName -ServiceDisplay $s.ServiceDisplay -ServiceStartMode $s.ServiceStartMode -ServiceAccount $s.ServiceAccount `
      -FirewallInboundAllow $s.FirewallInboundAllow -Exposure $s.Exposure `
      -Severity $s.Severity -Reason $s.Reason -KnownService $s.KnownService -Remediation $rem
    $list.Add([pscustomobject]$obj)
  }
  return @($list | Sort-Object @{Expression={Get-SeverityRank $_.Severity};Descending=$true}, @{Expression={$_.LocalPort};Ascending=$true})
}

# --------------------------- Reporte HTML/JSON ----------------------------
function Get-Summary([object[]]$Findings) {
  $summary = [ordered]@{
    Total    = @($Findings).Count
    Critical = @($Findings | Where-Object { $_.Severity -eq 'Critical' }).Count
    High     = @($Findings | Where-Object { $_.Severity -eq 'High' }).Count
    Medium   = @($Findings | Where-Object { $_.Severity -eq 'Medium' }).Count
    Low      = @($Findings | Where-Object { $_.Severity -eq 'Low' }).Count
    Info     = @($Findings | Where-Object { $_.Severity -eq 'Info' }).Count
    ExposedAllInterfaces = @($Findings | Where-Object { $_.Exposure -eq 'AllInterfaces' }).Count
    FirewallAllow        = @($Findings | Where-Object { $_.FirewallInboundAllow -eq $true }).Count
  }
  return $summary
}

function New-HtmlReport([object[]]$Findings, [hashtable]$Meta, [hashtable]$Summary, [string]$OutPath) {
  $findingsJson = ($Findings | ConvertTo-Json -Depth 6 -Compress)
  $metaJson = ($Meta | ConvertTo-Json -Depth 6 -Compress)
  $summaryJson = ($Summary | ConvertTo-Json -Depth 6 -Compress)
  # Evitar cierre prematuro de script
  $findingsJson = $findingsJson -replace '</script>', '<\/script>'
  $metaJson = $metaJson -replace '</script>', '<\/script>'
  $summaryJson = $summaryJson -replace '</script>', '<\/script>'

  $template = @'
<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>win-port-audit — Informe de exposición</title>
  <style>
    :root{--bg:#0d1117;--panel:#161b22;--panel2:#1b222c;--border:#30363d;--fg:#e6edf3;--muted:#8b949e;--link:#58a6ff;--crit:#b91c1c;--high:#dc2626;--med:#d97706;--low:#2563eb;--info:#6b7280;--ok:#3fb950}
    *{box-sizing:border-box} body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--fg)}
    header{padding:1.2rem 1.4rem;border-bottom:1px solid var(--border);background:linear-gradient(180deg,#161b22,#0d1117);position:sticky;top:0;z-index:20}
    h1{margin:0 0 .25rem;font-size:1.35rem} .sub{color:var(--muted);font-size:.85rem}
    .wrap{padding:1rem 1.4rem 3rem}
    .cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:.75rem;margin:1rem 0}
    .card{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:.8rem}
    .card .n{font-size:1.6rem;font-weight:700} .card .l{color:var(--muted);font-size:.78rem;text-transform:uppercase;letter-spacing:.04em}
    .toolbar{display:flex;flex-wrap:wrap;gap:.5rem;margin:.5rem 0 1rem;align-items:center}
    input,select{background:var(--panel);color:var(--fg);border:1px solid var(--border);border-radius:9px;padding:.5rem .7rem;font-size:.85rem}
    input{min-width:260px;flex:1 1 260px}
    .count{color:var(--muted);font-size:.82rem;margin-left:auto}
    table{width:100%;border-collapse:separate;border-spacing:0;font-size:13px}
    th{position:sticky;top:0;background:#12171f;color:var(--muted);text-align:left;padding:.55rem;border-bottom:1px solid var(--border);font-size:.68rem;text-transform:uppercase;letter-spacing:.04em;white-space:nowrap}
    td{padding:.55rem;border-bottom:1px solid #21262d;vertical-align:top}
    tr:hover td{background:var(--panel)}
    .pill{display:inline-block;padding:.08rem .5rem;border-radius:999px;font-size:.72rem;border:1px solid transparent;white-space:nowrap}
    .sev-Critical{background:#3d1418;color:#ff7b72;border-color:#b91c1c}
    .sev-High{background:#3d1418;color:#ff7b72;border-color:#dc2626}
    .sev-Medium{background:#3a2d12;color:#e3b341;border-color:#d97706}
    .sev-Low{background:#132a37;color:#79c0ff;border-color:#2563eb}
    .sev-Info{background:#21262d;color:#c9d1d9;border-color:#6b7280}
    .muted{color:var(--muted)} .mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.78rem}
    .fw-yes{color:#ff7b72} .fw-no{color:#3fb950} .fw-unk{color:#d29922}
    details{background:var(--panel);border:1px solid var(--border);border-radius:10px;margin:.4rem 0}
    summary{cursor:pointer;padding:.55rem .75rem;font-weight:600}
    pre{margin:0;padding:.75rem;white-space:pre-wrap;word-break:break-word;background:#0b0f14;border-top:1px solid var(--border);border-radius:0 0 10px 10px;font-size:.78rem;color:#c9d1d9}
    .hidden{display:none}
    .note{background:#1a2230;border:1px solid #2b3b52;color:#c9d1d9;padding:.75rem 1rem;border-radius:10px;font-size:.85rem;margin:.75rem 0}
    .small{font-size:.78rem;color:var(--muted)}
  </style>
</head>
<body>
<header>
  <h1>win-port-audit <span class="muted">— Informe de exposición de puertos</span></h1>
  <div class="sub" id="metaLine"></div>
</header>
<div class="wrap">
  <div class="note"><b>Alcance:</b> auditoría defensiva de exposición. <b>No se ejecutaron cambios.</b> Las remediaciones son sugerencias y deben revisarse antes de aplicarse.</div>
  <div class="cards" id="cards"></div>
  <div class="toolbar">
    <input id="q" type="search" placeholder="Buscar puerto, proceso, servicio, dirección, ruta...">
    <select id="sev"><option value="">Severidad: todas</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option><option>Info</option></select>
    <select id="exp"><option value="">Exposición: todas</option><option>AllInterfaces</option><option>SpecificIP</option><option>LocalOnly</option><option>Unknown</option></select>
    <select id="fw"><option value="">Firewall allow: todos</option><option value="true">Allow detectado</option><option value="false">Sin allow detectado</option><option value="null">Desconocido</option></select>
    <span class="count" id="count"></span>
  </div>
  <table>
    <thead><tr>
      <th>Sev</th><th>Proto</th><th>Puerto</th><th>Dirección</th><th>Exposición</th><th>PID</th><th>Proceso</th><th>Servicio</th><th>FW allow</th><th>Motivo / Remediación</th>
    </tr></thead>
    <tbody id="tbody"></tbody>
  </table>
  <p class="small" id="foot"></p>
</div>
<script>
const FINDINGS = __FINDINGS__;
const META = __META__;
const SUMMARY = __SUMMARY__;
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function fwText(v){if(v===true) return '<span class="fw-yes">sí</span>'; if(v===false) return '<span class="fw-no">no/nd</span>'; return '<span class="fw-unk">desconocido</span>';}
function render(){
  const q=(document.getElementById('q').value||'').toLowerCase().trim();
  const sev=document.getElementById('sev').value;
  const exp=document.getElementById('exp').value;
  const fw=document.getElementById('fw').value;
  const rows=FINDINGS.filter(f=>{
    const blob=[f.Protocol,f.LocalPort,f.LocalAddress,f.Exposure,f.Pid,f.ProcessName,f.ProcessPath,f.ServiceName,f.KnownService,f.Reason].join(' ').toLowerCase();
    if(q && !blob.includes(q)) return false;
    if(sev && f.Severity!==sev) return false;
    if(exp && f.Exposure!==exp) return false;
    if(fw!=='' && String(f.FirewallInboundAllow)!==fw) return false;
    return true;
  });
  document.getElementById('count').textContent = rows.length + ' de ' + FINDINGS.length + ' hallazgos';
  const tb=document.getElementById('tbody');
  tb.innerHTML = rows.map(f=>`<tr>
    <td><span class="pill sev-${esc(f.Severity)}">${esc(f.Severity)}</span></td>
    <td>${esc(f.Protocol)}</td>
    <td class="mono">${esc(f.LocalPort)}</td>
    <td class="mono">${esc(f.LocalAddress)}</td>
    <td>${esc(f.Exposure)}</td>
    <td class="mono">${esc(f.Pid)}</td>
    <td><div>${esc(f.ProcessName)}</div><div class="muted small mono">${esc(f.ProcessPath)}</div></td>
    <td><div>${esc(f.ServiceName)}</div><div class="muted small">${esc(f.KnownService!=='-'?f.KnownService:'')}</div></td>
    <td>${fwText(f.FirewallInboundAllow)}</td>
    <td><div>${esc(f.Reason)}</div>${f.Remediation?`<details><summary>Sugerencias de remediación (no ejecutadas)</summary><pre>${esc(f.Remediation)}</pre></details>`:''}</td>
  </tr>`).join('');
}
document.getElementById('metaLine').textContent = `${META.Hostname||'?'} · ${META.OS||META.OsVersion||'Windows'} · usuario ${META.User||'?'} · ${META.CollectedAt||''} · admin: ${META.IsAdmin}`;
const cards=[
  ['Total',SUMMARY.Total,'--fg'],['Critical',SUMMARY.Critical,'--crit'],['High',SUMMARY.High,'--high'],['Medium',SUMMARY.Medium,'--med'],['Low',SUMMARY.Low,'--low'],['Info',SUMMARY.Info,'--info']
];
document.getElementById('cards').innerHTML = cards.map(c=>`<div class="card"><div class="n" style="color:var(${c[2]})">${c[1]}</div><div class="l">${c[0]}</div></div>`).join('');
['q','sev','exp','fw'].forEach(id=>document.getElementById(id).addEventListener('input',render));
document.getElementById('foot').textContent = 'Generado por win-port-audit. Heurística defensiva; verificar hallazgos antes de tomar acciones.';
render();
</script>
</body>
</html>
'@
  $html = $template.Replace('__FINDINGS__', $findingsJson).Replace('__META__', $metaJson).Replace('__SUMMARY__', $summaryJson)
  [System.IO.File]::WriteAllText($OutPath, $html, [System.Text.UTF8Encoding]::new($false))
}

# --------------------------------- Main -----------------------------------
function Write-FindingsJson([object[]]$Findings, [hashtable]$Meta, [hashtable]$Summary, [string]$OutPath) {
  $payload = [ordered]@{
    meta     = $Meta
    summary  = $Summary
    findings = $Findings
  }
  $json = $payload | ConvertTo-Json -Depth 8
  [System.IO.File]::WriteAllText($OutPath, $json, [System.Text.UTF8Encoding]::new($false))
}

$onWindows = Test-IsWindowsOS
if (-not $MockData -and -not $onWindows) {
  Write-Host "[!] Este script recopila datos reales de Windows." -ForegroundColor Yellow
  Write-Host "    Ejecútalo en Windows, o usa -MockData para generar un reporte de ejemplo." -ForegroundColor Yellow
  exit 1
}

Ensure-Dir -Path $OutputDir

$meta = [ordered]@{
  Hostname        = $env:COMPUTERNAME
  User            = $env:USERNAME
  Domain          = $env:USERDOMAIN
  OS              = if ($onWindows) { $null } else { "Linux (mock/demo run)" }
  OsVersion       = [string]$PSVersionTable.PSVersion
  NetworkProfiles = @()
  CollectedAt     = (Get-Date).ToString('o')
  IsAdmin         = $false
  Mode            = if ($MockData) { 'MockData' } else { 'Live' }
  Tool            = 'win-port-audit'
  Version         = '0.1.0'
}

if ($MockData) {
  Write-Host "[*] Modo MockData: generando hallazgos de ejemplo..." -ForegroundColor Cyan
  $findings = @(Get-MockFindings)
  $meta.Hostname = 'WIN-DEMO'
  $meta.User = 'demo.user'
  $meta.Domain = 'LAB'
  $meta.OS = 'Microsoft Windows 11 Pro (mock)'
  $meta.IsAdmin = $true
  $meta.NetworkProfiles = @([ordered]@{ Name='LabNet'; Interface='Ethernet0'; Category='Private' })
} else {
  Write-Host "[*] Recolectando datos del sistema Windows..." -ForegroundColor Cyan
  $liveMeta = Get-HostMeta
  foreach ($k in $liveMeta.Keys) { $meta[$k] = $liveMeta[$k] }
  $meta.Mode = 'Live'
  $meta.Tool = 'win-port-audit'
  $meta.Version = '0.1.0'
  $findings = @(Get-AuditFindings)
}

$summary = Get-Summary -Findings $findings

$jsonPath = Join-Path $OutputDir 'findings.json'
$htmlPath = Join-Path $OutputDir 'report.html'

if ($Format -in @('JSON','All')) {
  Write-FindingsJson -Findings $findings -Meta $meta -Summary $summary -OutPath $jsonPath
  Write-Host "[+] JSON: $jsonPath" -ForegroundColor Green
}
if ($Format -in @('HTML','All')) {
  New-HtmlReport -Findings $findings -Meta $meta -Summary $summary -OutPath $htmlPath
  Write-Host "[+] HTML: $htmlPath" -ForegroundColor Green
}

Write-Host ""
Write-Host "=== Resumen ===" -ForegroundColor Cyan
Write-Host ("  Total: {0} | Critical: {1} | High: {2} | Medium: {3} | Low: {4} | Info: {5}" -f $summary.Total,$summary.Critical,$summary.High,$summary.Medium,$summary.Low,$summary.Info)
Write-Host ("  AllInterfaces: {0} | Firewall allow detectado: {1}" -f $summary.ExposedAllInterfaces,$summary.FirewallAllow)
if (-not $MockData -and -not $meta.IsAdmin) {
  Write-Host "  [!] No se ejecutó como administrador: algunos datos (servicio/ruta/firewall) pueden estar incompletos." -ForegroundColor Yellow
}
Write-Host "  Nota: auditoría defensiva; las remediaciones son sugerencias, no se ejecutan automáticamente." -ForegroundColor DarkGray
