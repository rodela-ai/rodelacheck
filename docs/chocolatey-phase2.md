# Chocolatey: fase 2

Chocolatey no se publica en v0.1.0. Windows se cubre con el zip de la release y el binario `rodelacheck.exe`, que se prueba en CI. La fase 2 añade el paquete `rodelacheck` a community.chocolatey.org.

## Por qué se aplaza

1. Chocolatey exige una cuenta y una API key que no están configuradas.
2. La moderación de la comunidad puede tardar días.
3. El zip de la release ya permite instalar y verificar el binario.
4. El paquete debe apuntar a una release estable con checksums publicados, no a un snapshot.

## Qué hará falta

1. Una cuenta de Chocolatey con API key.
2. El paquete `rodelacheck` con `rodelacheck.nuspec`.
3. Un script `tools/chocolateyinstall.ps1` que descargue el zip de la release y verifique el SHA256.
4. Un script `tools/chocolateyuninstall.ps1` que retire el shim.
5. Una prueba en Windows 11 con `choco install rodelacheck`.
6. La actualización del README y de `docs/install.md`.

## Estructura propuesta

```text
packaging/chocolatey/
  rodelacheck.nuspec
  tools/
    chocolateyinstall.ps1
    chocolateyuninstall.ps1
  README.md
```

## Nuspec

```xml
<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2015/06/nuspec.xsd">
  <metadata>
    <id>rodelacheck</id>
    <version>0.1.0</version>
    <title>Rodela Check</title>
    <authors>RODELA.AI</authors>
    <projectUrl>https://github.com/rodela-ai/rodelacheck</projectUrl>
    <license type="expression">MIT</license>
    <requireLicenseAcceptance>false</requireLicenseAcceptance>
    <description>Escáner de preparación post-cuántica para repositorios y cadenas de suministro Linux.</description>
    <tags>pqc post-quantum security scanner git linux</tags>
  </metadata>
  <files>
    <file src="tools\**" target="tools" />
  </files>
</package>
```

## Script de instalación

```powershell
$ErrorActionPreference = 'Stop'
$version = '0.1.0'
$url = "https://github.com/rodela-ai/rodelacheck/releases/download/v$version/rodelacheck_${version}_windows_amd64.zip"
$checksum = 'REPLACE_WITH_SHA256'
Install-ChocolateyZipPackage -PackageName 'rodelacheck' -Url $url -UnzipLocation $toolsDir -Checksum $checksum -ChecksumType 'sha256'
```

El checksum se toma de `rodelacheck_<version>_checksums.txt`. No se usa `SKIP`.

## Publicación

```powershell
choco pack packaging/chocolatey/rodelacheck.nuspec
choco push rodelacheck.0.1.0.nupkg --source https://push.chocolatey.org/ --api-key $env:CHOCO_API_KEY
```

## Verificación

```powershell
choco install rodelacheck -y
rodelacheck version
rodelacheck scan . --format json --fail-on high
choco uninstall rodelacheck -y
```

## Criterios de salida de fase 2

1. El paquete está aprobado en community.chocolatey.org.
2. `choco install rodelacheck` funciona en Windows 11 limpio.
3. `rodelacheck version` responde.
4. El checksum del zip coincide con la release.
5. El README y `docs/install.md` mencionan Chocolatey sin prometer que sea PQC.

## Lo que no cambia

El binario, el comando y el paquete se llaman `rodelacheck`. No se publica ningún artefacto llamado `rodela` a secas. Chocolatey no altera el alcance del escáner: sigue siendo un análisis de repositorio, no de host en vivo.
