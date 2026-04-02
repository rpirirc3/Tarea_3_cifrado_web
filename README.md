# Proyecto 3 - Aplicacion web de cifrado con token de un solo uso

## Tecnologias
- Python 3
- Flask
- SQLite
- cryptography
- Werkzeug

## Como ejecutar
1. Abre terminal dentro de esta carpeta
2. Instala dependencias:
   ```bash
   pip install -r requirements.txt
   ```
3. Ejecuta:
   ```bash
   py app.py
   ```
4. Abre en el navegador:
   `http://127.0.0.1:5000`

## Lo que ya cumple esta version
- Registro e inicio de sesion para quien cifra
- Cifrado asimetrico del servicio con llaves RSA
- Soporte para textos largos mediante cifrado hibrido
- Longitud de llave configurable: 2048, 3072, 4096 bits
- Token unico, copiable, de un solo uso
- Vencimiento configurable en dias
- Descifrado por token sin login
- Historial por usuario
- Auditoria de creacion, lectura, inactivacion e intentos fallidos
- Eliminacion logica
- Mensaje publico generico: "Token invalido"
- Control atomico al consumir token con `BEGIN IMMEDIATE` en SQLite

## Nota academica
Aunque el sistema usa RSA, para permitir textos sin limite practico se aplica un esquema hibrido:
- el texto se cifra con Fernet
- la clave simetrica se protege con la llave publica RSA del servicio