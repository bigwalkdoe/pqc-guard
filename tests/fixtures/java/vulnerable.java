import java.security.*;

public class V {
    public static void main(String[] args) throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        MessageDigest md = MessageDigest.getInstance("SHA-1");
    }
}
