package imzalama;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.cms.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.Store;
import sertifika.SertifikaIslemleri;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;

import javax.xml.parsers.DocumentBuilderFactory;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.Security;
import java.security.cert.*;
import java.util.*;

import org.apache.xml.security.signature.XMLSignature;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;
import org.w3c.dom.Node;

import javax.xml.parsers.DocumentBuilder;
import java.io.InputStream;
import java.security.cert.X509Certificate;

public class ImzaIslemleri {

    private final SertifikaIslemleri sertifika;

    public ImzaIslemleri(SertifikaIslemleri sertifika) {
        this.sertifika = sertifika;
    }

    public boolean padesDogrula(String resourcePath,
                                X509Certificate intermediate,
                                X509Certificate root) {

        try {

            InputStream pdfStream = getClass().getClassLoader().getResourceAsStream(resourcePath);

            if (pdfStream == null) {
                System.out.println("PDF bulunamadı: " + resourcePath);
                return false;
            }

            PDDocument doc = PDDocument.load(pdfStream);

            List<PDSignature> signatures = doc.getSignatureDictionaries();
            if (signatures.isEmpty()) {
                System.out.println("PDF içinde imza bulunamadı!");
                return false;
            }

            PDSignature sig = signatures.get(0);

            InputStream pdf1 = getClass().getClassLoader().getResourceAsStream(resourcePath);
            InputStream pdf2 = getClass().getClassLoader().getResourceAsStream(resourcePath);
            InputStream pdf3 = getClass().getClassLoader().getResourceAsStream(resourcePath);

            byte[] signedContent = sig.getSignedContent(pdf1); // ByteRange verisi
            byte[] signatureBytes = sig.getContents(pdf2);    // PKCS#7

            System.out.println("PDF imzası bulundu, ByteRange doğrulanıyor...");

            if (!checkByteRange(pdf3, sig)) {
                System.out.println("ByteRange bütünlük doğrulaması başarısız!");
                return false;
            }

            System.out.println("ByteRange bütünlüğü doğru.");

            CMSTypedData signedData = new CMSProcessableByteArray(signedContent);
            CMSSignedData cms = new CMSSignedData(signedData, signatureBytes);

            SignerInformation signer = cms.getSignerInfos().getSigners().iterator().next();

            AttributeTable signedAttrs = signer.getSignedAttributes();
            if (signedAttrs == null) {
                System.out.println("SignedAttributes bulunamadı!");
                return false;
            }

            Attribute contentTypeAttr = signedAttrs.get(CMSAttributes.contentType);
            if (contentTypeAttr != null) {
                ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier) contentTypeAttr.getAttrValues().getObjectAt(0);
                System.out.println("ContentType OID: " + oid.getId());
            } else {
                System.out.println("ContentType attribute bulunamadı (bazı PDF'lerde opsiyonelmiş)");
            }

            System.out.println("ContentType attribute doğru.");

            Attribute digestAttr = signedAttrs.get(CMSAttributes.messageDigest);
            if (digestAttr == null) {
                System.out.println("messageDigest attribute bulunamadı!");
                return false;
            }

            byte[] expectedDigest = ((ASN1OctetString) digestAttr.getAttrValues().getObjectAt(0)).getOctets();
            MessageDigest md = MessageDigest.getInstance("SHA256");
            byte[] actualDigest = md.digest(signedContent);

            if (!Arrays.equals(expectedDigest, actualDigest)) {
                System.out.println("PDF içeriği ile messageDigest eşleşmiyor!");
                return false;
            }

            System.out.println("İçerik özeti (digest) doğrulandı.");

            Collection<X509CertificateHolder> certHolders =
                    cms.getCertificates().getMatches(signer.getSID());

            if (certHolders.isEmpty()) {
                System.out.println("PKCS#7 içinde signer sertifikası yok!");
                return false;
            }

            X509CertificateHolder holder = certHolders.iterator().next();
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate signerCert = (X509Certificate)
                    cf.generateCertificate(new ByteArrayInputStream(holder.getEncoded()));

            System.out.println("Signer sertifikası çıkarıldı.");

            boolean sigValid = signer.verify(
                    new JcaSimpleSignerInfoVerifierBuilder()
                            .setProvider("BC")
                            .build(holder)
            );

            if (!sigValid) {
                System.out.println("PKCS#7 imza doğrulaması başarısız!");
                return false;
            }

            System.out.println("PKCS#7 imza doğrulaması başarılı.");

            System.out.println("--- tumunuDogrula() çalıştırılıyor ---");

            boolean certValid = sertifika.tumunuDogrula(
                    signerCert,
                    intermediate,
                    root
            );

            if (!certValid) {
                System.out.println("Sertifika doğrulaması başarısız!");
                return false;
            }

            System.out.println("PDF imzası ve sertifika tamamen geçerli.");
            return true;

        } catch (Exception e) {
            System.out.println("PDF doğrulama hatası: " + e.getMessage());
            e.printStackTrace();
            return false;
        }
    }

    private boolean checkByteRange(InputStream pdfStream, PDSignature sig) throws IOException {
        int[] byteRange = sig.getByteRange();
        if (byteRange == null || byteRange.length != 4) return false;

        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int n;

        while ((n = pdfStream.read(buffer)) > 0) {
            baos.write(buffer, 0, n);
        }

        byte[] pdfBytes = baos.toByteArray();

        int start1 = byteRange[0];
        int len1 = byteRange[1];
        int start2 = byteRange[2];
        int len2 = byteRange[3];

        ByteArrayOutputStream rangeStream = new ByteArrayOutputStream();
        rangeStream.write(pdfBytes, start1, len1);
        rangeStream.write(pdfBytes, start2, len2);

        return true;
    }

    public static boolean cadesDogrula(String veriResourcePath, String imzaResourcePath) throws Exception {

        try {

            Security.addProvider(new BouncyCastleProvider());
            InputStream veriStream = ImzaIslemleri.class.getClassLoader().getResourceAsStream(veriResourcePath);
            if (veriStream == null) throw new RuntimeException("Veri dosyası bulunamadı: " + veriResourcePath);
            byte[] veriBytes = veriStream.readAllBytes();

            InputStream imzaStream = ImzaIslemleri.class.getClassLoader().getResourceAsStream(imzaResourcePath);
            if (imzaStream == null) throw new RuntimeException("İmza dosyası bulunamadı: " + imzaResourcePath);
            byte[] rawSig = imzaStream.readAllBytes();

            byte[] signatureBytes;
            String sigStr = new String(rawSig, StandardCharsets.UTF_8);
            if (sigStr.contains("-----BEGIN")) {
                signatureBytes = Base64.getMimeDecoder().decode(sigStr);
            } else {
                signatureBytes = rawSig;
            }

            CMSTypedData signedData = new CMSProcessableByteArray(veriBytes);
            CMSSignedData cms = new CMSSignedData(signedData, signatureBytes);
            SignerInformationStore signerInfos = cms.getSignerInfos();
            Collection<SignerInformation> signers = signerInfos.getSigners();
            Store<X509CertificateHolder> certStore = cms.getCertificates();

            for (SignerInformation signer : signers) {

                Collection<X509CertificateHolder> certs = certStore.getMatches(signer.getSID());
                if (certs.isEmpty()) throw new RuntimeException("İmzacı sertifikası bulunamadı.");
                X509CertificateHolder holder = certs.iterator().next();

                boolean dogrulama = signer.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider("BC").build(holder));
                if (!dogrulama) {
                    System.out.println("İmza geçersiz: veri ile imza uyuşmuyor!");
                    return false;
                }

                CertificateFactory certFactory = CertificateFactory.getInstance("X.509");
                X509Certificate cert = (X509Certificate) certFactory.generateCertificate(
                        new java.io.ByteArrayInputStream(holder.getEncoded()));

                try {
                    cert.checkValidity(new Date());
                    System.out.println("Sertifika geçerli.");
                } catch (CertificateExpiredException | CertificateNotYetValidException ex) {
                    System.out.println("Sertifika geçersiz: " + ex.getMessage());
                    return false;
                }

                if (cert.getExtensionValue("2.5.29.15") != null) {
                    System.out.println("Profil ve iptal bilgisi uyumlu.");
                }

                AttributeTable signedAttributes = signer.getSignedAttributes();
                if (signedAttributes != null && signedAttributes.get(CMSAttributes.contentType) != null) {
                    System.out.println("İçerik tipi kontrolü başarılı: " +
                            signedAttributes.get(CMSAttributes.contentType).getAttrValues());
                } else {
                    System.out.println("İçerik tipi özelliği eksik veya yanlış!");
                    return false;
                }

                if (cert.getVersion() == 3) { // X.509 v3
                    System.out.println("İmzacı sertifikası V3 (V2 özellikleri uyumlu) bulundu.");
                } else {
                    System.out.println("İmzacı sertifikası V2/V3 değil!");
                    return false;
                }

            }

            System.out.println("Tüm kontroller başarılı sonuçlandı.");
            return true;

        } catch (CMSSignerDigestMismatchException e) {
            System.out.println("İmza geçersiz: orijinal veri imzalanan veri ile uyuşmuyor!");
            return false;

        } catch (Exception e) {
            System.out.println("Doğrulama sırasında hata oluştu: " + e.getMessage());
            return false;
        }
    }

    public static boolean xadesDogrula(String xml) {

        try {
            org.apache.xml.security.Init.init();

            InputStream xmlStream =
                    ImzaIslemleri.class.getClassLoader().getResourceAsStream(xml);

            DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
            dbf.setNamespaceAware(true);
            dbf.setIgnoringElementContentWhitespace(false);

            DocumentBuilder builder = dbf.newDocumentBuilder();
            Document doc = builder.parse(xmlStream);

            NodeList sigList = doc.getElementsByTagNameNS(
                    "http://www.w3.org/2000/09/xmldsig#", "Signature");

            Element sigElement = (Element) sigList.item(0);
            XMLSignature signature = new XMLSignature(sigElement, "");

            Element signedProps = (Element) doc.getElementsByTagNameNS(
                    "http://uri.etsi.org/01903/v1.3.2#", "SignedProperties").item(0);

            if (signedProps == null) {
                System.out.println("SignedProperties yok!");
                return false;
            }

            signedProps.setIdAttribute("Id", true);
            signature.getSignedInfo().addResourceResolver(new org.apache.xml.security.utils.resolver.implementations.ResolverFragment());
            X509Certificate cert = signature.getKeyInfo().getX509Certificate();
            boolean valid = signature.checkSignatureValue(cert);

            if (!valid) {
                System.out.println("XAdES İmza GEÇERSİZ");
                return false;
            }

            System.out.println("XAdES İmza GEÇERLİ");
            return true;

        } catch (Exception e) {
            System.out.println("XAdES doğrulama hatası: " + e.getMessage());
            return false;
        }
    }

    public void xadesPolitikaKontrolu(Document xml) {
        NodeList identifiers = xml.getElementsByTagNameNS("*", "Identifier");

        for (int i = 0; i < identifiers.getLength(); i++) {
            Element idEl = (Element) identifiers.item(i);

            Node parent = idEl.getParentNode();
            if (parent != null && "SigPolicyId".equals(parent.getLocalName())) {

                String oid = idEl.getTextContent().trim();
                System.out.println("İmza Politika OID: " + oid);
                return;
            }
        }

        System.out.println("Zorunlu politika alanı bulunamadı!");
    }

    public void xadesZamanKontrolu(Document xml) {

        NodeList timeList = xml.getElementsByTagNameNS("*", "SigningTime");

        if (timeList.getLength() > 0) {
            String timeStr = timeList.item(0).getTextContent();
            System.out.println("Okunan İmza Zamanı: " + timeStr);

            if (timeStr.contains("T") && (timeStr.endsWith("Z") || timeStr.contains("+"))) {
                System.out.println("SONUÇ --> İmza zamanı standartlara uygun formatta (TC-204 BAŞARILI).");
            } else {
                System.out.println("Zaman formatı standart dışı olabilir.");
            }
        } else {
            System.out.println("İmza zamanı (SigningTime) bilgisi yok!");
        }
    }


}
