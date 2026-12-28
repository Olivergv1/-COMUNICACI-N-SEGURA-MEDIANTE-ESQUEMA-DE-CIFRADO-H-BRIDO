import java.io.BufferedReader;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileReader;
import java.io.PrintStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

// cliente tcp para mandar el archivo cifrado al receiver
// si se ejecuta con --alterar modifica un byte para probar que falle
public class Sender {

    private static final String HOST_POR_DEFECTO = "localhost";
    private static final int PUERTO_POR_DEFECTO = 5000;
    private static final String ARCHIVO_POR_DEFECTO = "mensaje.txt";
    private static final int TAMANO_CLAVE_AES_BITS = 256;
    private static final int LONGITUD_IV_BYTES = 12;
    private static final int LONGITUD_TAG_GCM_BITS = 128;

    public static void main(String[] args) {
        System.setOut(new PrintStream(System.out, true, StandardCharsets.UTF_8));
        System.setErr(new PrintStream(System.err, true, StandardCharsets.UTF_8));

        boolean simularAlteracion = false;
        String rutaArchivo = ARCHIVO_POR_DEFECTO;

        // revisamos si pasaron el flag para alterar o algun otro archivo
        for (String arg : args) {
            if ("--alterar".equalsIgnoreCase(arg) || "--tamper".equalsIgnoreCase(arg)) {
                simularAlteracion = true;
            } else {
                rutaArchivo = arg;
            }
        }

        try {
            System.out.println("============================================================");
            System.out.println("    EMISOR (SENDER) - CIFRADO HÍBRIDO (AES-GCM + RSA)");
            System.out.println("============================================================");

            // cargamos el txt que vamos a mandar
            File archivo = new File(rutaArchivo);
            if (!archivo.exists() || !archivo.isFile()) {
                System.err.println("[ERROR] No se encontró el archivo de entrada: " + archivo.getAbsolutePath());
                return;
            }

            String textoOriginal = leerArchivoTexto(archivo);
            byte[] contenidoOriginal = textoOriginal.getBytes(StandardCharsets.UTF_8);

            System.out.println("[1] Archivo leído correctamente: " + archivo.getName()
                    + " (" + contenidoOriginal.length + " bytes)");
            System.out.println("    - SHA-256 original: " + calcularSHA256(contenidoOriginal));
            System.out.println("\n--- CONTENIDO ORIGINAL ---");
            System.out.println(textoOriginal);
            System.out.println("--------------------------");

            // conectamos con el servidor
            System.out.println("\n[2] Conectando al Receiver en " + HOST_POR_DEFECTO + ":" + PUERTO_POR_DEFECTO + "...");
            try (
                Socket socket = new Socket(HOST_POR_DEFECTO, PUERTO_POR_DEFECTO);
                DataInputStream entrada = new DataInputStream(socket.getInputStream());
                DataOutputStream salida = new DataOutputStream(socket.getOutputStream())
            ) {
                System.out.println("[3] Conexión TCP establecida.");

                // leemos la clave publica rsa que nos manda apenas conectamos
                int longitudClavePublica = entrada.readInt();
                byte[] clavePublicaBytes = new byte[longitudClavePublica];
                entrada.readFully(clavePublicaBytes);

                X509EncodedKeySpec especificacionPublica = new X509EncodedKeySpec(clavePublicaBytes);
                KeyFactory fabricaRSA = KeyFactory.getInstance("RSA");
                PublicKey clavePublicaRSA = fabricaRSA.generatePublic(especificacionPublica);

                System.out.println("[4] Clave pública RSA recibida y reconstruida (" + longitudClavePublica + " bytes).");
                System.out.println("    - Clave pública (Base64, vista previa): " + resumirBase64(clavePublicaBytes));

                // generamos una clave aes nueva para este envio
                KeyGenerator generadorAES = KeyGenerator.getInstance("AES");
                generadorAES.init(TAMANO_CLAVE_AES_BITS);
                SecretKey claveAES = generadorAES.generateKey();
                byte[] claveAESBytes = claveAES.getEncoded();
                System.out.println("\n[5] Clave de sesión AES generada aleatoriamente (" + TAMANO_CLAVE_AES_BITS + " bits).");

                // creamos el iv y ciframos el contenido con gcm
                byte[] iv = new byte[LONGITUD_IV_BYTES];
                SecureRandom aleatorio = new SecureRandom();
                aleatorio.nextBytes(iv);

                Cipher cifradorAES = Cipher.getInstance("AES/GCM/NoPadding");
                GCMParameterSpec parametrosGCM = new GCMParameterSpec(LONGITUD_TAG_GCM_BITS, iv);
                cifradorAES.init(Cipher.ENCRYPT_MODE, claveAES, parametrosGCM);
                byte[] contenidoCifrado = cifradorAES.doFinal(contenidoOriginal);

                System.out.println("[6] Contenido cifrado con AES-256-GCM (" + contenidoCifrado.length
                        + " bytes, incluye etiqueta GCM de 16 bytes).");
                System.out.println("    - IV (Base64)                : " + Base64.getEncoder().encodeToString(iv));
                System.out.println("    - Cifrado (Base64, vista)    : " + resumirBase64(contenidoCifrado));

                // protegemos la clave aes usando la publica del servidor
                Cipher cifradorRSA = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
                cifradorRSA.init(Cipher.ENCRYPT_MODE, clavePublicaRSA);
                byte[] claveAESCifrada = cifradorRSA.doFinal(claveAESBytes);

                System.out.println("[7] Clave AES protegida mediante RSA-OAEP-SHA256 (" + claveAESCifrada.length + " bytes).");

                // si activamos la prueba de fallo tocamos el primer byte del cifrado
                if (simularAlteracion && contenidoCifrado.length > 0) {
                    contenidoCifrado[0] ^= 0x01;
                    System.out.println("\n[PRUEBA DE INTEGRIDAD] Se alteró 1 byte del contenido cifrado antes de enviarlo.");
                }

                // mandamos nombre, clave cifrada, iv y los datos
                salida.writeUTF(archivo.getName());
                salida.writeInt(claveAESCifrada.length);
                salida.write(claveAESCifrada);
                salida.writeInt(iv.length);
                salida.write(iv);
                salida.writeInt(contenidoCifrado.length);
                salida.write(contenidoCifrado);
                salida.flush();

                System.out.println("\n[8] Datos y clave protegida enviados al Receiver.");

                // esperamos confirmacion del receiver
                String respuestaReceiver = entrada.readUTF();
                System.out.println("[9] Respuesta del Receiver: " + respuestaReceiver);
                if (respuestaReceiver.startsWith("OK:")) {
                    System.out.println("\n[FIN] Transmisión completada con éxito.");
                } else {
                    System.err.println("\n[AVISO] La transmisión fue rechazada por el Receiver debido a un error de verificación.");
                }
            }
        } catch (Exception e) {
            System.err.println("[ERROR EN SENDER] Ocurrió un error durante la transmisión: " + e.getMessage());
            e.printStackTrace();
        }
    }

    // lee todo el contenido del archivo tal cual esta
    private static String leerArchivoTexto(File archivo) throws Exception {
        StringBuilder contenido = new StringBuilder();
        try (BufferedReader lector = new BufferedReader(new FileReader(archivo, StandardCharsets.UTF_8))) {
            char[] buffer = new char[4096];
            int leidos;
            while ((leidos = lector.read(buffer)) != -1) {
                contenido.append(buffer, 0, leidos);
            }
        }
        return contenido.toString();
    }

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
