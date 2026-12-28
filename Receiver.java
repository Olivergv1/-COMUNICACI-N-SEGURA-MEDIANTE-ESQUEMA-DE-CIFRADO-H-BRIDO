import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.util.Base64;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

// servidor que recibe el archivo cifrado y valida que no haya sido modificado
public class Receiver {

    private static final int PUERTO_POR_DEFECTO = 5000;
    private static final int TAMANO_CLAVE_RSA = 2048;
    private static final int LONGITUD_TAG_GCM_BITS = 128;
    private static final String ARCHIVO_SALIDA = "archivo_recuperado.txt";

    public static void main(String[] args) {
        // para que no salgan raros los caracteres en consola
        System.setOut(new PrintStream(System.out, true, StandardCharsets.UTF_8));
        System.setErr(new PrintStream(System.err, true, StandardCharsets.UTF_8));

        int puerto = (args.length > 0) ? Integer.parseInt(args[0]) : PUERTO_POR_DEFECTO;

        try {
            System.out.println("============================================================");
            System.out.println("   RECEPTOR (RECEIVER) - CIFRADO HÍBRIDO (RSA + AES-GCM)");
            System.out.println("============================================================");

            // generamos el par de claves rsa en memoria
            KeyPairGenerator generadorRSA = KeyPairGenerator.getInstance("RSA");
            generadorRSA.initialize(TAMANO_CLAVE_RSA);
            KeyPair parClavesRSA = generadorRSA.generateKeyPair();

            byte[] clavePublicaBytes = parClavesRSA.getPublic().getEncoded();
            System.out.println("[1] Par de claves RSA generado correctamente (" + TAMANO_CLAVE_RSA + " bits).");
            System.out.println("    - Clave privada: almacenada exclusivamente en memoria del Receiver.");
            System.out.println("    - Clave pública (Base64, vista previa): " + resumirBase64(clavePublicaBytes));

            // abrimos el socket y esperamos conexion del emisor
            try (ServerSocket servidor = new ServerSocket(puerto)) {
                System.out.println("\n[2] Servidor TCP escuchando conexiones en el puerto " + puerto + "...");

                try (
                    Socket socket = servidor.accept();
                    DataOutputStream salida = new DataOutputStream(socket.getOutputStream());
                    DataInputStream entrada = new DataInputStream(socket.getInputStream())
                ) {
                    System.out.println("[3] Conexión establecida con Sender desde: "
                            + socket.getInetAddress().getHostAddress() + ":" + socket.getPort());

                    // apenas conecta le pasamos la clave publica
                    salida.writeInt(clavePublicaBytes.length);
                    salida.write(clavePublicaBytes);
                    salida.flush();
                    System.out.println("[4] Clave pública RSA enviada al Sender (" + clavePublicaBytes.length + " bytes).");

                    // leemos todo el paquete que envia el sender
                    String nombreOriginal = entrada.readUTF();

                    int longitudClaveAESCifrada = entrada.readInt();
                    byte[] claveAESCifrada = new byte[longitudClaveAESCifrada];
                    entrada.readFully(claveAESCifrada);

                    int longitudIV = entrada.readInt();
                    byte[] iv = new byte[longitudIV];
                    entrada.readFully(iv);

                    int longitudContenidoCifrado = entrada.readInt();
                    byte[] contenidoCifrado = new byte[longitudContenidoCifrado];
                    entrada.readFully(contenidoCifrado);

                    System.out.println("\n[5] Paquete híbrido recibido:");
                    System.out.println("    - Archivo de origen reportado : " + nombreOriginal);
                    System.out.println("    - Clave AES cifrada con RSA   : " + longitudClaveAESCifrada + " bytes");
                    System.out.println("    - Vector de inicialización IV : " + longitudIV + " bytes (" + resumirBase64(iv) + ")");
                    System.out.println("    - Contenido cifrado + Tag GCM : " + longitudContenidoCifrado + " bytes");

                    // sacamos la clave aes con nuestra privada
                    Cipher descifradorRSA = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
                    descifradorRSA.init(Cipher.DECRYPT_MODE, parClavesRSA.getPrivate());
                    byte[] claveAESBytes = descifradorRSA.doFinal(claveAESCifrada);
                    SecretKey claveAES = new SecretKeySpec(claveAESBytes, "AES");

                    System.out.println("\n[6] Clave de sesión AES recuperada con la clave privada RSA ("
                            + (claveAESBytes.length * 8) + " bits).");

                    // desciframos el archivo, si cambiaron algo salta excepcion por el tag gcm
                    try {
                        Cipher descifradorAES = Cipher.getInstance("AES/GCM/NoPadding");
                        GCMParameterSpec parametrosGCM = new GCMParameterSpec(LONGITUD_TAG_GCM_BITS, iv);
                        descifradorAES.init(Cipher.DECRYPT_MODE, claveAES, parametrosGCM);

                        byte[] contenidoDescifrado = descifradorAES.doFinal(contenidoCifrado);
                        String textoRecuperado = new String(contenidoDescifrado, StandardCharsets.UTF_8);

                        // si todo salio bien guardamos el texto recuperado
                        File archivoSalida = new File(ARCHIVO_SALIDA);
                        try (PrintWriter escritor = new PrintWriter(archivoSalida, StandardCharsets.UTF_8)) {
                            escritor.print(textoRecuperado);
                        }

                        System.out.println("[7] Autenticación AES-GCM EXITOSA. Integridad verificada.");
                        System.out.println("    - Archivo guardado como: " + archivoSalida.getAbsolutePath());
                        System.out.println("    - Tamaño recuperado    : " + contenidoDescifrado.length + " bytes");
                        System.out.println("    - SHA-256 recuperado   : " + calcularSHA256(contenidoDescifrado));
                        System.out.println("\n--- CONTENIDO RECUPERADO ---");
                        System.out.println(textoRecuperado);
                        System.out.println("----------------------------");
                        System.out.println("\n[FIN] Recepción finalizada correctamente.");

                        salida.writeUTF("OK: Archivo autenticado con AES-GCM y guardado como " + ARCHIVO_SALIDA);
                        salida.flush();

                    } catch (AEADBadTagException ex) {
                        // cae aca si alteraron algun byte en el camino
                        System.err.println("\n[ERROR] Fallo en la autenticación AES-GCM (AEADBadTagException).");
                        System.err.println("        El contenido cifrado, el IV o la etiqueta fueron alterados.");
                        System.err.println("        Contenido RECHAZADO. No se guardó ningún archivo.");

                        salida.writeUTF("ERROR: Fallo de autenticación AES-GCM. Contenido rechazado por el Receiver.");
                        salida.flush();
                    }
                }
            }
        } catch (Exception e) {
            System.err.println("[ERROR CRÍTICO EN RECEIVER] " + e.getMessage());
            e.printStackTrace();
        }
    }

    // recorta el base64 para no llenar toda la pantalla
    private static String resumirBase64(byte[] datos) {
        String b64 = Base64.getEncoder().encodeToString(datos);
        return (b64.length() > 48) ? b64.substring(0, 48) + "..." : b64;
    }

    private static String calcularSHA256(byte[] datos) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] hash = digest.digest(datos);
        StringBuilder sb = new StringBuilder();
        for (byte b : hash) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}
