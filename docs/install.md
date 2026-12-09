# Instalación

Canales de fase 1:

1. Debian y Ubuntu con `.deb` y repositorio APT.
2. Arch Linux con AUR `rodelacheck-bin`.
3. macOS y Linux con Homebrew.
4. Windows con el zip de la release.

Chocolatey está documentado en `docs/chocolatey-phase2.md` y no se publica en v0.1.0.

## Debian y Ubuntu

### Paquete `.deb`

```bash
sudo dpkg -i rodelacheck_0.1.0_linux_amd64.deb
sudo apt-get -f install
rodelacheck version
```

El paquete instala `/usr/bin/rodelacheck`, la licencia y la documentación en `/usr/share/doc/rodelacheck`. Declara `git` como dependencia y `ca-certificates` como recomendación.

### Repositorio APT

El repositorio se publica en:

```text
https://rodela-ai.github.io/rodelacheck/apt
```

La clave pública se publica como `rodelacheck-archive-keyring.gpg` después de configurar la clave GPG de firma. Mientras no exista esa clave, el repositorio no debe usarse.

```bash
curl -fsSL https://rodela-ai.github.io/rodelacheck/apt/rodelacheck-archive-keyring.gpg \
  | sudo gpg --dearmor -o /usr/share/keyrings/rodelacheck.gpg
echo "deb [signed-by=/usr/share/keyrings/rodelacheck.gpg] https://rodela-ai.github.io/rodelacheck/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/rodelacheck.list
sudo apt update
sudo apt install rodelacheck
```

La firma de APT es clásica. Debian 13 verifica con Sequoia sobre nettle, sin PQC por defecto; Ubuntu usa OpenSSL. No se afirma que este repositorio use firmas post-cuánticas.

### Compilar desde fuente

```bash
git clone https://github.com/rodela-ai/rodelacheck.git
cd rodelacheck
make build
sudo install -Dm755 bin/rodelacheck /usr/local/bin/rodelacheck
```

Go 1.23.4 o posterior. El proyecto no requiere CGO.

## Arch Linux

```bash
yay -S rodelacheck-bin
# o
paru -S rodelacheck-bin
rodelacheck version
```

El PKGBUILD está en `packaging/aur/PKGBUILD`. Usa los binarios de la release y verifica el SHA256. La publicación en AUR necesita una clave SSH registrada en la cuenta de AUR. Sin esa clave, el paquete no se publica y el goal se detiene para pedirla.

## Homebrew

```bash
brew tap rodela-ai/rodelacheck
brew trust --formula rodela-ai/rodelacheck/rodelacheck
brew install rodela-ai/rodelacheck/rodelacheck
rodelacheck version
```

La fórmula está en `packaging/homebrew/rodelacheck.rb`. Descarga los binarios de macOS Intel, macOS Apple Silicon, Linux amd64 y Linux arm64, y verifica cada SHA256. `brew trust` es necesario porque Homebrew 6 exige confianza explícita en taps de terceros.

La fórmula se renderiza con `packaging/homebrew/render.sh` a partir de `checksums.txt`. La actualización automática del tap necesita un token con permiso de escritura sobre `rodela-ai/homebrew-rodelacheck`.

## Windows

1. Descarga `rodelacheck_0.1.0_windows_amd64.zip` desde GitHub Releases.
2. Verifica el SHA256 con `rodelacheck_0.1.0_checksums.txt`.
3. Descomprime en una carpeta estable.
4. Añade esa carpeta al `PATH`.
5. Ejecuta `rodelacheck version`.

Chocolatey queda para la fase 2.

## Verificación de la release

```bash
cosign verify-blob \
  --bundle rodelacheck_0.1.0_checksums.txt.sigstore.json \
  --certificate-identity-regexp 'https://github.com/rodela-ai/rodelacheck/.github/workflows/release.yml@refs/tags/v.*' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  rodelacheck_0.1.0_checksums.txt

gh attestation verify rodelacheck_0.1.0_linux_amd64.tar.gz \
  --repo rodela-ai/rodelacheck
```

El bundle Sigstore cubre el archivo de checksums. La atestación SLSA cubre los archivos tar.gz; los `.deb`, el zip de Windows y los checksums se verifican con SHA256. La firma Sigstore y la atestación SLSA no cubren los paquetes de distribución una vez instalados.

## Requisitos

1. Git 2.25 o posterior para `--rev` y `--diff`.
2. Linux, macOS o Windows de 64 bits.
3. Sin dependencias de red durante el escaneo.
4. Sin permisos de root para escanear un repositorio.

## Desinstalación

```bash
sudo apt remove rodelacheck
sudo dpkg -r rodelacheck
yay -Rns rodelacheck-bin
brew uninstall rodela-ai/rodelacheck/rodelacheck
```

En Windows, elimina la carpeta y la entrada del `PATH`.

## Limitaciones de instalación

1. La firma de paquetes de distribución es clásica.
2. El repositorio APT no está firmado hasta que se configure la clave GPG.
3. El tap de Homebrew no está publicado hasta que exista el repositorio y la release.
4. AUR no está publicado hasta que se registre la clave SSH.
5. Chocolatey no forma parte de v0.1.0.
