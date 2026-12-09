# Rodela Check

`rodelacheck` es un escáner de preparación post-cuántica para repositorios Git y cadenas de suministro Linux. Lee código y configuración, aplica reglas explicables y reporta hallazgos con evidencia, confianza y remediación. No ejecuta el código escaneado, no modifica archivos y no emite certificaciones.

## Por qué existe

El key exchange híbrido ya viene por defecto en las distribuciones actuales. El hueco está en la autenticación: certificados TLS, host keys SSH, firma de paquetes, módulos del kernel, Secure Boot y raíces de confianza. Rodela Check prioriza ese hueco y lo separa del transporte.

La fecha de trabajo es 2029 para autenticación, no 2035. Google, Cloudflare y Sigstore han fijado 2029; NIST mantiene 2030 y 2035; la NSA pide 2027 y 2030 para sistemas de seguridad nacional. Rodela Check usa esos calendarios como perfiles, no como promesas.

## Instalación

Fase 1: Debian y Ubuntu, Arch Linux, Homebrew en macOS y Linux, y Windows con el zip de la release.

### Debian y Ubuntu con APT

```bash
curl -fsSL https://rodela-ai.github.io/rodelacheck/apt/rodelacheck-archive-keyring.gpg \
  | sudo gpg --dearmor -o /usr/share/keyrings/rodelacheck.gpg
echo "deb [signed-by=/usr/share/keyrings/rodelacheck.gpg] https://rodela-ai.github.io/rodelacheck/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/rodelacheck.list
sudo apt update
sudo apt install rodelacheck
```

El repositorio APT se publica después de configurar la clave GPG. Hasta entonces, usa el `.deb` de la release:

```bash
sudo dpkg -i rodelacheck_0.1.0_linux_amd64.deb
sudo apt-get -f install
```

### Arch Linux con AUR

```bash
yay -S rodelacheck-bin
# o
paru -S rodelacheck-bin
```

El PKGBUILD vive en `packaging/aur/PKGBUILD`. La publicación en AUR requiere una clave SSH registrada en la cuenta de AUR; sin ella, el paquete queda preparado pero no publicado.

### Homebrew en macOS y Linux

```bash
brew tap rodela-ai/rodelacheck
brew trust --formula rodela-ai/rodelacheck/rodelacheck
brew install rodela-ai/rodelacheck/rodelacheck
rodelacheck version
```

El tap es `rodela-ai/homebrew-rodelacheck`. La fórmula descarga los binarios de la release y verifica su SHA256. Homebrew 6 exige confiar explícitamente en taps de terceros; el comando `brew trust` lo hace solo para esa fórmula.

### Windows

Descarga `rodelacheck_0.1.0_windows_amd64.zip` desde GitHub Releases, verifica el SHA256 con `checksums.txt`, descomprime y añade la carpeta al `PATH`. Chocolatey queda para la fase 2 y no se publica en v0.1.0.

### Verificar la release

Cada release publica `rodelacheck_<version>_checksums.txt`, un bundle Sigstore y una atestación SLSA. Para verificar:

```bash
cosign verify-blob \
  --bundle rodelacheck_0.1.0_checksums.txt.sigstore.json \
  --certificate-identity-regexp 'https://github.com/rodela-ai/rodelacheck/.github/workflows/release.yml@refs/tags/v.*' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  rodelacheck_0.1.0_checksums.txt

gh attestation verify rodelacheck_0.1.0_linux_amd64.tar.gz \
  --repo rodela-ai/rodelacheck
```

El bundle Sigstore cubre el archivo de checksums. La atestación SLSA cubre los archivos tar.gz; los `.deb`, el zip de Windows y los checksums se verifican con SHA256. La firma de los paquetes `.deb`, APT y AUR sigue siendo clásica. No se afirma que esas firmas sean post-cuánticas.

## Uso

```bash
# Escanear el repositorio actual con el perfil por defecto
rodelacheck scan .

# Perfil auth-2029 y salida SARIF para GitHub Code Scanning
rodelacheck scan . --profile auth-2029 --format sarif --output rodelacheck.sarif

# Solo los archivos cambiados en un pull request
rodelacheck scan --diff origin/main...HEAD --format json

# Un commit o tag concreto, sin checkout
rodelacheck scan --rev v0.1.0 --format json

# Listar y explicar chequeos
rodelacheck checks list
rodelacheck checks explain ssh.hostkey_no_mldsa
```

## Modo Git

`rodelacheck scan .` detecta el repositorio y analiza solo archivos versionados. Respeta `.gitignore`. `--all` añade archivos no versionados. `--rev` lee un commit, tag o rama directamente de los objetos de Git, sin checkout. `--diff` analiza solo los archivos cambiados entre dos revisiones.

El backend usa el binario `git` con `ls-files`, `ls-tree` y `cat-file --batch`, argumentos `-z` y un entorno saneado. No ejecuta hooks, filtros externos, `fsmonitor` ni código del repositorio. Si Git no está disponible, cae a modo directorio; `--rev` y `--diff` fallan con un error claro.

## Perfiles

| Perfil | Uso | Fechas |
| --- | --- | --- |
| `nist` | NIST IR 8547 y OMB M-26-15 | 2030 key establishment, 2031 firmas, 2035 retirada |
| `cnsa2` | NSA CNSA 2.0 | 2027 nuevos sistemas, 2030 heredados |
| `ai-resilience` | Defensa en profundidad frente a criptoanálisis asistido por IA | Nivel alto, híbridos, diversidad y agilidad |
| `auth-2029` | Calendario de Google, Cloudflare y Sigstore | 2029 autenticación |

`nist`, `cnsa2` y `ai-resilience` comparten los 30 chequeos porque las reglas son transversales; cambia la interpretación de política. `auth-2029` excluye los 6 chequeos de dependencias y se queda con los 24 de transporte, SSH, PKI y cadena de suministro Linux.

## Chequeos

v0.1.0 tiene exactamente 30 chequeos en 5 familias:

1. `transport`: TLS 1.0/1.1, TLS 1.2 sin TLS 1.3, RSA estático, grupos sin `X25519MLKEM768`, OpenSSL y GnuTLS antiguos.
2. `ssh`: OpenSSH anterior a 10.0, `KexAlgorithms` sin ML-KEM, host keys y CA sin ML-DSA, `WarnWeakCrypto` desactivado, claves SSH clásicas de usuario o de host.
3. `pki`: RSA menor de 3072 bits, ECDSA, Ed25519, certificados SHA-1 y certificados clásicos que cruzan 2030.
4. `deps`: Go, OpenSSL, GnuTLS, NSS, Java y Node.js anteriores al mínimo PQC.
5. `linux-supply`: RPM sin RPMv6 y ML-DSA, APT con firma clásica, PKGBUILD con OpenPGP clásico, módulos del kernel con RSA o ECDSA, `MODULE_SIG_FORCE` desactivado, IMA/EVM con SHA-1, Secure Boot sin ML-DSA y políticas criptográficas sin `:PQ`. Los chequeos de kernel solo evalúan opciones explícitas; un fragmento de configuración sin la opción no se interpreta como valor por defecto.

El límite de 30 reglas es deliberado. CBOM, DNSSEC, VPN, Sigstore PQC y escaneo de host en vivo quedan para v0.2.

## Salidas

- `text`: legible por humanos, con ruta, línea, severidad, ID, mensaje y evidencia.
- `json`: esquema estable, ordenado por ruta, línea y check ID.
- `sarif`: SARIF 2.1.0 válido, con reglas y resultados.

Todas las salidas son deterministas. `--fail-on` devuelve 1 si hay un hallazgo igual o superior a la severidad indicada. `--baseline` oculta hallazgos conocidos y `--write-baseline` los guarda.

## Configuración

`rodelacheck.yaml` en la raíz del proyecto:

```yaml
profile: auth-2029
fail_on: high
ignore:
  - vendor/**
  - "**/*_test.go"
checks:
  - ssh.kex_no_mlkem
  - pki.cert_sha1
exclude:
  - deps.go_old
severity_overrides:
  pki.cert_expiry_2030: high
```

Los campos desconocidos fallan. Los IDs deben existir. Los perfiles seleccionan chequeos por etiqueta; `checks` y `exclude` permiten afinar sin editar reglas.

## Límites

- No es una certificación. No afirma que un repositorio sea post-cuántico.
- No hace auto-fix.
- No escanea hosts en vivo, firmware ni `/etc`, `/boot` o el TPM.
- No ejecuta código del repositorio escaneado.
- No detecta todos los usos de criptografía dentro de binarios o dependencias dinámicas.
- La firma de paquetes APT, AUR y Homebrew sigue siendo clásica.
- El modo Git necesita Git 2.25 o posterior para `--rev` y `--diff`.

## Desarrollo

```bash
go test ./...
go vet ./...
go build -o bin/rodelacheck ./cmd/rodelacheck
./bin/rodelacheck scan . --fail-on none
```

Para añadir un chequeo, consulta `docs/extension-guide.md`. Para empaquetar, consulta `docs/install.md` y `packaging/`.

## Licencia

MIT. Copyright 2026 RODELA.AI.
