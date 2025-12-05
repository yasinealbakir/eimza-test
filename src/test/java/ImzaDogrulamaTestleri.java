import imzalama.ImzaIslemleri;
import kart.KartOkuyucuIslemleri;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.CMSSignerDigestMismatchException;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.w3c.dom.Document;
import sertifika.SertifikaIslemleri;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.InputStream;
import java.security.Provider;
import java.security.cert.X509Certificate;

public class ImzaDogrulamaTestleri {
    public static void main(String[] args) throws Exception {

        // AKIS PKCS#11 DLL yolunu veriyoruz.
        String akisDllPath = "C:\\Windows\\System32\\akisp11.dll";
        int slotIndex = 0;

        KartOkuyucuIslemleri okuyucuIslemleri = new KartOkuyucuIslemleri(akisDllPath, slotIndex);
        Provider provider = okuyucuIslemleri.providerYukle();
        SertifikaIslemleri s = new SertifikaIslemleri(provider);
        char[] pin = "1310".toCharArray();

        ImzaIslemleri imza = new ImzaIslemleri(s);

        X509Certificate intermediate = s.kaynaktanSertifikaYukle("arakok.cer");
        X509Certificate root = s.kaynaktanSertifikaYukle("anakok.cer");

        boolean padesSonuc = imza.padesDogrula("imzali-dosyam.pdf", intermediate, root);
        System.out.println("PDF doğrulama sonucu: " + padesSonuc);

        boolean cadesSonuc = imza.cadesDogrula("cades-imzali.jpg", "cades-imzali.jpg.p7s");
        System.out.println("CMS imza doğrulama sonucu: " + cadesSonuc);

        boolean xadesSonuc = imza.xadesDogrula("context.imz");
        InputStream xmlStream =
                ImzaIslemleri.class.getClassLoader().getResourceAsStream("context.imz");

        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        dbf.setIgnoringElementContentWhitespace(false);

        DocumentBuilder builder = dbf.newDocumentBuilder();
        Document doc = builder.parse(xmlStream);

        imza.xadesZamanKontrolu(doc);


    }


}
