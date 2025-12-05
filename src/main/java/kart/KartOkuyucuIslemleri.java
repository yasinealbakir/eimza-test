package kart;

import java.io.File;
import java.io.FileWriter;
import java.security.Provider;
import java.security.Security;

public class KartOkuyucuIslemleri {
    private final String libraryPath;
    private final int slotIndex;
    private Provider pkcs11Provider;

    public KartOkuyucuIslemleri(String libraryPath, int slotIndex) {
        this.libraryPath = libraryPath;
        this.slotIndex = slotIndex;

        if (Security.getProvider("BC") == null) {
            Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());
        }
    }

    public Provider providerYukle() throws Exception {
        if (pkcs11Provider != null) {
            return pkcs11Provider;
        }

        Provider base = Security.getProvider("SunPKCS11");
        if (base == null) {
            throw new IllegalStateException(
                    "SunPKCS11 bulunamadı. JVM'e '--add-modules jdk.crypto.cryptoki' ekle."
            );
        }

        String config =
                "name = Akis\n" +
                        "library = " + libraryPath + "\n" +
                        "slotListIndex = " + slotIndex + "\n";

        File temp = File.createTempFile("pkcs11_", ".cfg");
        try (FileWriter fw = new FileWriter(temp)) {
            fw.write(config);
        }

        Provider provider = base.configure(temp.getAbsolutePath());
        Security.addProvider(provider);
        pkcs11Provider = provider;

        return provider;
    }
}
