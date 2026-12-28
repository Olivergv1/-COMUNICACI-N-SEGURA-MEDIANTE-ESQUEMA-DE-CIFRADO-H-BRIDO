# Práctica Unidad 4: Seguridad en Transmisiones (Cifrado Híbrido AES-256-GCM + RSA-2048)

## Archivos del proyecto
- `Receiver.java`: Servidor TCP que genera el par de claves RSA-2048, envía su clave pública al emisor, descifra la clave de sesión AES con su clave privada y verifica/descifra el archivo con AES-256-GCM.
- `Sender.java`: Cliente TCP que lee `mensaje.txt`, recibe la clave pública RSA, genera una clave aleatoria AES-256, cifra el archivo con AES-GCM, protege la clave AES con RSA y transmite todo al receptor.
- `mensaje.txt`: Archivo de texto original de entrada.

## Cómo compilar y ejecutar (VS Code)

1. Abrir la carpeta `Practica_Unidad_4` en VS Code o Antigravity.
2. Abrir una terminal PowerShell (`Ctrl + Ñ` o `Terminal -> New Terminal`) y verificar que estás dentro de `Practica_Unidad_4`:
   ```powershell
   javac -encoding UTF-8 Receiver.java Sender.java
   ```
3. Dividir la terminal en dos paneles (botón de dividir terminal o abrir una segunda terminal).
4. **En la Terminal 1 (Receptor)**:
   ```powershell
   chcp 65001 > $null
   java Receiver
   ```
5. **En la Terminal 2 (Emisor - prueba normal)**:
   ```powershell
   chcp 65001 > $null
   java Sender
   ```
6. **Comparar archivo original vs recuperado (Terminal 2)**:
   ```powershell
   Get-FileHash .\mensaje.txt, .\archivo_recuperado.txt -Algorithm SHA256
   fc.exe /b .\mensaje.txt .\archivo_recuperado.txt
   ```
7. **Prueba de integridad AES-GCM (alteración de 1 byte)**:
   - Volver a iniciar `java Receiver` en Terminal 1.
   - En Terminal 2 ejecutar:
     ```powershell
     java Sender --alterar
     ```
   - Observar cómo `Receiver` lanza `AEADBadTagException` y rechaza el archivo sin guardarlo.
