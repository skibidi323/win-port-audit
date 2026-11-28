# win-port-audit (Windows)

Auditor defensivo de **exposición de puertos** para Windows. Recopila puertos TCP/UDP en escucha, correlaciona proceso/servicio/reglas de firewall y genera un informe HTML + JSON con severidad heurística y **sugerencias de remediación (no ejecutadas)**.

> Solo para sistemas propios o autorizados. No realiza cambios en el sistema.

## Qué hace

- Enumera listeners: `Get-NetTCPConnection -State Listen`, `Get-NetUDPEndpoint`
- Correlaciona: PID → proceso/ruta/línea de comando → servicio → firewall inbound allow (best-effort)
- Clasifica exposición: `LocalOnly`, `AllInterfaces`, `SpecificIP`
- Asigna severidad heurística (Critical/High/Medium/Low/Info) según puerto conocido + exposición + firewall
- Genera:
  - `report.html`: resumen, filtros (severidad/exposición/firewall/búsqueda), detalle y remediaciones sugeridas
  - `findings.json`: salida máquina-legible

## Uso (en Windows, PowerShell 5.1+ o pwsh 7+)

```powershell
# Auditoría real (recomendado ejecutar como Administrador)
.\win-port-audit.ps1 -OutputDir .\audit-out

# Solo HTML o solo JSON
.\win-port-audit.ps1 -OutputDir .\audit-out -Format HTML
.\win-port-audit.ps1 -OutputDir .\audit-out -Format JSON

# Sin sugerencias de remediación
.\win-port-audit.ps1 -OutputDir .\audit-out -SkipRemediation
```

## Demo / mock (funciona también en Linux con pwsh)

```powershell
pwsh -NoProfile -File ./win-port-audit.ps1 -MockData -OutputDir ./sample-output
```

Se incluye un ejemplo generado en `sample-output/report.html`.

## Cómo interpretar el informe

| Campo | Significado |
|---|---|
| **Exposure** | `LocalOnly` = solo loopback; `AllInterfaces` = 0.0.0.0/::; `SpecificIP` = IP concreta |
| **FW allow** | Se detectó regla inbound Allow que parece aplicar (best-effort). `no/nd` no garantiza bloqueo total; verificar manualmente. |
| **Severity** | Heurística defensiva, no CVSS. Combina sensibilidad del puerto, exposición y firewall. |
| **Remediation** | Comandos/sugerencias para **revisar**. No se ejecutan automáticamente. |

## Limitaciones

- No es un scanner de vulnerabilidades ni reemplaza un pentest.
- El mapeo de firewall es best-effort (reglas por puerto/app/perfil pueden ser complejas).
- Las remediaciones son genéricas; validar impacto antes de aplicar (RDP/SMB/RPC/WinRM pueden ser críticos).
- Para ver ruta/proceso/servicio/firewall completo, ejecutar como Administrador.
