# Proyecto 3 - Requisitos consolidados desde cuestionarios del catedratico

## Objetivo general
Desarrollar una aplicacion web que permita cifrar texto, generar un token unico compartible y visualizar el contenido una sola vez o hasta que expire, manteniendo historial y auditoria de eventos.

## Funcionalidades minimas obligatorias
1. Un usuario autenticado puede cifrar texto y generar un token que podra compartir.
2. El token es de un solo uso.
3. El sistema debe mantener historial de creacion, lectura, inactivacion y demas eventos relevantes.
4. Cada intento de uso del token debe registrarse.
5. Para descifrar no es necesario estar autenticado.
6. Los textos pueden inactivarse logicamente; el historial se conserva.
7. El cifrado debe usar llave publica y privada.
8. El usuario puede seleccionar la longitud de la llave en bits.
9. El token es un identificador unico.
10. El token puede copiarse.
11. El sistema debe aceptar texto libre, incluyendo caracteres especiales y espacios.
12. El sistema debe orientar al usuario con instrucciones de uso.
13. Se deben manejar concurrencia y exclusion mutua al consumir un token.

## Criterios derivados de las respuestas del catedratico
- El texto no se edita despues de guardarse.
- El sistema no debe revelar si el token fallo por expiracion, uso previo o inexistencia; externamente basta con "Token invalido".
- Internamente si debe registrarse la causa real en auditoria.
- El usuario que cifra solo visualiza su propio historial.
- El descifrado ocurre en el servidor.
- No es obligatorio identificar a quien consume el token.
- Si dos personas intentan usar el mismo token al mismo tiempo, solo una debe poder lograrlo.
- Puede agregarse verificacion de integridad del contenido.
- El sistema puede evitar duplicados, pero no es obligatorio.

## Auditoria minima recomendada
- token ingresado
- fecha y hora del intento
- evento realizado
- resultado interno real
- resultado publico entregado al usuario
- IP del cliente
- detalle tecnico adicional

## Justificacion tecnica de la version implementada
Aunque el requerimiento pide llave publica y privada, RSA por si solo no es practico para textos largos. Por eso la solucion usa cifrado hibrido:
- RSA protege la clave simetrica
- Fernet cifra el texto
Esto mantiene el cumplimiento criptografico y permite manejar textos extensos.