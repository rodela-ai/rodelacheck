# Guía de extensión de chequeos

Rodela Check es modular, pero no carga plugins externos. Un chequeo es código Go compilado dentro del binario y, cuando aplica, una regla de patrón declarativa. El motor no cambia cuando se añade un chequeo nuevo.

## Contrato de un chequeo

Un chequeo implementa `check.Check`:

```go
type Check interface {
    Meta() Metadata
    Run(ctx context.Context, in Input) ([]Finding, error)
}
```

`Metadata` declara identidad y alcance:

```go
type Metadata struct {
    ID          string
    Title       string
    Description string
    Severity    Severity
    Confidence  Confidence
    Family      string
    Profiles    []string
    Tags        []string
    Globs       []string
    Remediation string
    References  []string
}
```

Reglas de identidad:

1. `ID` usa el formato `familia.nombre_corto`, en minúsculas y con guiones bajos.
2. `Family` coincide con el prefijo del ID, salvo la familia `linux-supply`, que usa el prefijo `linux`.
3. `Profiles` no puede estar vacío. Los perfiles válidos son `nist`, `cnsa2`, `ai-resilience` y `auth-2029`.
4. `Globs` limita los archivos que recibe el chequeo. Un glob sin barra se aplica al nombre base; un glob con barra se aplica a la ruta relativa.
5. `References` apunta a fuentes primarias, no a blogs.
6. `Remediation` dice qué hacer, no solo qué está mal.

## Tres formas de implementar

### Patrón declarativo

Usa `check.NewPatternCheck` cuando el chequeo se reduce a una o varias expresiones regulares:

```go
common.Pattern(check.Metadata{
    ID:          "transport.tls_legacy",
    Title:       "TLS 1.0/1.1 habilitado",
    Description: "La configuración permite versiones anteriores a TLS 1.2.",
    Severity:    check.SeverityHigh,
    Confidence:  check.ConfidenceHigh,
    Family:      "transport",
    Profiles:    allProfiles,
    Tags:        []string{"tls", "legacy"},
    Globs:       []string{"*.conf", "*.yml", "Dockerfile"},
    Remediation: "Exigir TLS 1.3 y retirar TLS 1.0 y 1.1.",
    References:  []string{"https://csrc.nist.gov/pubs/ir/8547/final"},
}, []check.Pattern{
    {Regex: `(?i)\bssl_protocols\b[^\n;]*\bTLSv1\b`, Message: "TLS 1.0 habilitado."},
})
```

Cada patrón puede sobrescribir `Confidence` y `Message`. El motor deduplica hallazgos por línea y mensaje.

### Línea con tokens obligatorios

Usa `check.NewLineTokenCheck` cuando una directiva debe contener al menos uno de varios tokens:

```go
common.Line(check.Metadata{
    ID:          "ssh.kex_no_mlkem",
    Title:       "KexAlgorithms sin ML-KEM",
    Description: "La lista explícita no incluye el key exchange híbrido.",
    Severity:    check.SeverityHigh,
    Confidence:  check.ConfidenceHigh,
    Family:      "ssh",
    Profiles:    allProfiles,
    Globs:       []string{"sshd_config", "*.conf"},
    Remediation: "Añadir mlkem768x25519-sha256 al principio de KexAlgorithms.",
    References:  []string{"https://www.openssh.com/pq.html"},
}, `(?i)^\s*KexAlgorithms\b`, []string{"mlkem", "sntrup"}, "KexAlgorithms explícito sin ML-KEM.")
```

El chequeo reporta la línea completa cuando coincide con el regex y no contiene ninguno de los tokens, en minúsculas.

### Chequeo Go a medida

Implementa `Check` cuando necesitas parsear un formato, como certificados X.509:

```go
type certCheck struct {
    meta check.Metadata
}

func (c *certCheck) Meta() check.Metadata { return c.meta }

func (c *certCheck) Run(ctx context.Context, in check.Input) ([]check.Finding, error) {
    // Parsear PEM o DER, evaluar la condición y usar check.MakeFinding.
    return nil, nil
}
```

Usa `check.MakeFinding` para que la ruta, línea, columna, evidencia, confianza y remediación sean consistentes con el resto del motor. No inventes un formato de hallazgo.

## Dónde vive un chequeo

1. Crea o reutiliza un paquete en `internal/checks/<familia>/`.
2. Añade la función `Checks()` que devuelve `[]check.Check`.
3. Registra la familia en `internal/checks/all/all.go`.
4. Añade el ID a `internal/checks/all/all_test.go` si cambia el recuento o las familias.
5. Añade una muestra positiva en `internal/checks/all/samples_test.go`. El test falla si un chequeo no tiene muestra o no produce ningún hallazgo.

## Pruebas mínimas

Todo chequeo nuevo necesita:

1. Una muestra positiva que produzca al menos un hallazgo.
2. Una muestra negativa que no produzca ninguno.
3. Una prueba de la ruta y la línea del hallazgo, si el formato lo permite.
4. Una prueba de que el glob no se aplica a archivos fuera de alcance.

Ejecuta:

```bash
go test ./...
go vet ./...
go build -o bin/rodelacheck ./cmd/rodelacheck
./bin/rodelacheck checks explain <id>
./bin/rodelacheck scan . --fail-on none
```

## Presupuesto de reglas

v0.1.0 tiene exactamente 30 chequeos. Un chequeo nuevo debe reemplazar uno existente o esperar a v0.2. El límite evita duplicados, falsos positivos y un producto que promete más de lo que puede mantener.

Antes de proponer un chequeo, responde:

1. ¿Qué error real detecta?
2. ¿Qué evidencia deja?
3. ¿Qué falso positivo previsible tiene?
4. ¿Qué fuente primaria lo respalda?
5. ¿Qué remediación concreta propone?

Si falta una de esas respuestas, el chequeo no entra.

## Perfiles y severidad

Un chequeo puede pertenecer a varios perfiles. La severidad no cambia por perfil; para eso existen `severity_overrides` en la configuración. La confianza expresa cuánto evidencia tiene el hallazgo, no cuánto importa.

No uses `critical` para todo. La escala es:

1. `critical`: ruptura clásica o exposición inmediata.
2. `high`: dependencia clara de criptografía vulnerable con fecha de retirada.
3. `medium`: riesgo de configuración o de cadena de suministro.
4. `low`: higiene o deuda.
5. `info`: contexto sin acción inmediata.

## Lo que no se acepta

1. Auto-fix.
2. Plugins externos, WASM o Go plugins.
3. Llamadas a red durante el escaneo.
4. Ejecución de código del repositorio escaneado.
5. Afirmaciones de certificación.
6. Reglas que solo detectan una versión de una distribución sin explicar el rango.
7. Referencias a blogs sin fuente primaria.

## Revisión

Antes de publicar un chequeo nuevo:

1. Ejecuta `go test ./...` y `go vet ./...`.
2. Ejecuta el escáner sobre su propio repositorio.
3. Revisa que la evidencia no incluya secretos.
4. Revisa que la remediación no dependa de una versión inexistente.
5. Pide una revisión independiente si el chequeo toca firma de paquetes, Secure Boot o kernel.

La revisión independiente es obligatoria para cambios en `linux-supply` y `pki`. Un error ahí puede dar una falsa sensación de seguridad.
