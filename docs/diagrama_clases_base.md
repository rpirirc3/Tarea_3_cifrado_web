# Diagrama de clases sugerido

## Clases principales
### Usuario
- id
- nombre
- email
- password_hash
- fecha_creacion
- activo

### LlaveServicio
- id
- bits
- llave_publica
- llave_privada
- fecha_generacion
- activa

### MensajeCifrado
- id
- usuario_id
- llave_id
- token
- token_hash
- texto_cifrado
- clave_simetrica_cifrada
- hash_integridad
- fecha_creacion
- fecha_expiracion
- fecha_lectura
- fecha_inactivacion
- estado
- descripcion_estado

### AuditoriaToken
- id
- mensaje_id
- token_ingresado
- fecha_evento
- tipo_evento
- resultado_interno
- resultado_publico
- ip_cliente
- detalle

### ServicioCriptografico
- generar_par_rsa(bits)
- cifrado_hibrido(texto, llave_publica)
- descifrado_hibrido(texto_cifrado, clave_cifrada, llave_privada)

### ServicioToken
- crear_token()
- validar_token()
- consumir_token()
- registrar_auditoria()

## Relaciones
- Usuario 1..N MensajeCifrado
- LlaveServicio 1..N MensajeCifrado
- MensajeCifrado 1..N AuditoriaToken