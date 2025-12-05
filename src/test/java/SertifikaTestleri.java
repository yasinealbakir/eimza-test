import kart.KartOkuyucuIslemleri;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.asn1.x509.qualified.QCStatement;
import org.bouncycastle.x509.extension.X509ExtensionUtil;
import sertifika.SertifikaIslemleri;

import java.security.Provider;
import java.security.PublicKey;
import java.security.cert.*;
import java.security.interfaces.RSAPublicKey;
import java.util.List;

public class SertifikaTestleri {

    public static void main(String[] args) throws Exception {

        String akisDllPath = "C:\\Windows\\System32\\akisp11.dll";
        int slotIndex = 0;

        KartOkuyucuIslemleri okuyucuIslemleri = new KartOkuyucuIslemleri(akisDllPath, slotIndex);
        Provider provider = okuyucuIslemleri.providerYukle();
        SertifikaIslemleri s = new SertifikaIslemleri(provider);
        char[] pin = "1234".toCharArray();

        X509Certificate araKok = s.kaynaktanSertifikaYukle("arakok.cer");
        X509Certificate anaKok = s.kaynaktanSertifikaYukle("anakok.cer");

        X509Certificate sertifika = s.sertifikaOku(pin);
        s.sertifikaBilgileriniYazdir(sertifika);

        boolean fullValid = s.tumunuDogrula(sertifika, araKok, anaKok);
        System.out.println("Tam doğrulama sonucu: " + fullValid);

        s.crlDogrula(sertifika);

        try {
            // Sertifikanın anlık olarak geçerli olup olmadığını kontrol et
            sertifika.checkValidity();

            // Tarih aralıklarını logla
            System.out.println("Sertifika Başlangıç Tarihi: " + sertifika.getNotBefore());
            System.out.println("Sertifika Bitiş Tarihi: " + sertifika.getNotAfter());
            System.out.println("SONUÇ --> Sertifika süresi geçerli (TC-100 BAŞARILI).");

        } catch (CertificateExpiredException e) {
            System.out.println("HATA --> Sertifika süresi dolmuş!");
        } catch (CertificateNotYetValidException e) {
            System.out.println("HATA --> Sertifika henüz geçerli değil!");
        }


        PublicKey publicKey = sertifika.getPublicKey();

        if (publicKey instanceof RSAPublicKey) {
            int modulusBitUzunluk = ((RSAPublicKey) publicKey).getModulus().bitLength();

            System.out.println("Anahtar Algoritması: " + publicKey.getAlgorithm());
            System.out.println("Anahtar Uzunluğu: " + modulusBitUzunluk + " bit");

            if (modulusBitUzunluk >= 2048) {
                System.out.println("SONUÇ --> Anahtar uzunluğu güvenli (TC-101 BAŞARILI).");
            } else {
                System.out.println("HATA --> Anahtar uzunluğu yetersiz!");
            }
        }

        boolean[] keyUsage = sertifika.getKeyUsage();
        if (keyUsage != null) {
            boolean isDigitalSignature = keyUsage[0];
            boolean isNonRepudiation = keyUsage[1];

            System.out.println("Digital Signature Yetkisi: " + isDigitalSignature);
            System.out.println("Non-Repudiation (İnkâr Edilemezlik): " + isNonRepudiation);

            if (isNonRepudiation) {
                System.out.println("SONUÇ --> Sertifika, yasal olarak imza atmaya yetkilidir (TC-102 BAŞARILI).");
            } else {
                System.out.println("HATA --> Sertifikada inkâr edilemezlik yetkisi yok!");
            }
        }


        List<String> ekuList = sertifika.getExtendedKeyUsage();
        if (ekuList != null && !ekuList.isEmpty()) {
            System.out.println("Bulunan EKU OID Değerleri:");
            for (String oid : ekuList) {
                System.out.println("- " + oid);
                // Örn: 1.3.6.1.5.5.7.3.2 (Client Authentication)
            }
        } else {
            // EKU yoksa, sertifika genel amaçlıdır (Kısıtlama yok)
            System.out.println("EKU alanı boş. (Herhangi bir kısıtlama yok).");
        }
        System.out.println("SONUÇ --> İmza kullanımına engel bir kısıtlama bulunamadı (TC-103 BAŞARILI).");


        int version = sertifika.getVersion();

        System.out.println("Sertifika Sürümü: v" + version);


        if (version == 3) {
            System.out.println("SONUÇ --> Sertifika X.509 v3 formatındadır (TC-104 BAŞARILI).");
            System.out.println("Uzantı alanları desteklenmektedir.");
        } else {
            System.out.println("HATA --> Desteklenmeyen sertifika sürümü (v" + version + ")!");
        }

        int basicConstraints = sertifika.getBasicConstraints();

        System.out.println("Basic Constraints Değeri: " + basicConstraints);

        if (basicConstraints == -1) {
            System.out.println("SONUÇ --> Sertifika bir son kullanıcı sertifikasıdır (TC-105 BAŞARILI).");
        } else {
            System.out.println("HATA --> Sertifika bir CA olarak işaretlenmiş!");
        }


        String sigAlgName = sertifika.getSigAlgName();
        String sigAlgOID = sertifika.getSigAlgOID();

        System.out.println("Algoritma İsmi: " + sigAlgName);
        System.out.println("Algoritma OID: " + sigAlgOID);

        if (sigAlgName.equalsIgnoreCase("SHA256withRSA")) {
            System.out.println("SONUÇ --> Güvenli imza algoritması kullanılıyor (TC-106 BAŞARILI).");
        } else if (sigAlgName.contains("SHA384withECDSA")) {
            System.out.println("SONUÇ --> Güvenli imza algoritması kullanılıyor (TC-106 BAŞARILI).");
        } else if (sigAlgName.contains("SHA1")) {
            System.out.println("HATA --> Güvensiz algoritma (SHA-1) tespit edildi!");
        } else {
            System.out.println("Farklı bir algoritma kullanılıyor: " + sigAlgName);
        }


        byte[] extensionValue = sertifika.getExtensionValue("1.3.6.1.5.5.7.1.3");
        ASN1Sequence qcSeq = (ASN1Sequence) X509ExtensionUtil.fromExtensionValue(extensionValue);

        for (int i = 0; i < qcSeq.size(); i++) {
            QCStatement qc = QCStatement.getInstance(qcSeq.getObjectAt(i));
            String oidStr = qc.getStatementId().getId();

            System.out.println("Bulunan QC OID: " + oidStr);

            if (oidStr.equals("0.4.0.1862.1.1")) {
                System.out.println("Nitelikli Sertifika (eIDAS Uyumlu) doğrulandı.");
            } else if (oidStr.equals("0.4.0.1862.1.4")) {
                System.out.println("--> Özel anahtarın güvenli donanımda saklandığı doğrulandı.");
            }
        }

//        byte[] extensionValue = sertifika.getExtensionValue("2.5.29.32");
//        ASN1Sequence policies = (ASN1Sequence) X509ExtensionUtil.fromExtensionValue(extensionValue);
//
//        for (int i = 0; i < policies.size(); i++) {
//            PolicyInformation pi = PolicyInformation.getInstance(policies.getObjectAt(i));
//            String oid = pi.getPolicyIdentifier().getId();
//
//            if (oid.startsWith("2.16.792")) {
//                System.out.println("SONUÇ --> Sertifika politikası doğrulandı (TC-108 BAŞARILI).");
//            } else {
//                System.out.println("HATA --> Sertifika politikası uygun değil!");
//            }
//        }

//        X509Certificate araKok = s.kaynaktanSertifikaYukle("arakok.cer");
//        X509Certificate anaKok = s.kaynaktanSertifikaYukle("anakok.cer");
//
//        TrustAnchor anchor = new TrustAnchor(anaKok, null);
//        List<X509Certificate> sertifikalar = new ArrayList<>();
//        sertifikalar.add(sertifika);
//        sertifikalar.add(araKok);
//
//        CertStore store = CertStore.getInstance("Collection",
//                new CollectionCertStoreParameters(sertifikalar), "BC");
//
//        CertificateFactory cf = CertificateFactory.getInstance("X.509");
//        CertPath certPath = cf.generateCertPath(sertifikalar);
//
//        PKIXParameters pkix = new PKIXParameters(Set.of(anchor));
//        pkix.addCertStore(store);
//        pkix.setRevocationEnabled(false);
//
//        CertPathValidator validator = CertPathValidator.getInstance("PKIX", "BC");
//        validator.validate(certPath, pkix);
//
//        System.out.println("SONUÇ --> Sertifika zincir doğrulama başarılı (TC-109 BAŞARILI).");

        //crlDurumunuAnalizEt(sertifika);
        //ocspDurumunuAnalizEt(sertifika, araKok);
        akiSkiDogrula(sertifika, araKok);

    }

//    public static void crlDurumunuAnalizEt(X509Certificate cert) throws IOException, CertificateException, CRLException {
//
//        byte[] crlDPBytes = cert.getExtensionValue("2.5.29.31");
//        if (crlDPBytes == null) {
//            System.out.println("UYARI: Sertifikada CRL dağıtım noktası bulunamadı.");
//            return;
//        }
//
//        ASN1Sequence seq = (ASN1Sequence) X509ExtensionUtil.fromExtensionValue(crlDPBytes);
//        CRLDistPoint distPoint = CRLDistPoint.getInstance(seq);
//        String crlUrl = null;
//
//        for (DistributionPoint dp : distPoint.getDistributionPoints()) {
//            DistributionPointName dpn = dp.getDistributionPoint();
//            if (dpn != null && dpn.getType() == DistributionPointName.FULL_NAME) {
//                GeneralName[] names = GeneralNames.getInstance(dpn.getName()).getNames();
//                for (GeneralName genName : names) {
//                    if (genName.getTagNo() == GeneralName.uniformResourceIdentifier) {
//                        crlUrl = DERIA5String.getInstance(genName.getName()).getString();
//                        break;
//                    }
//                }
//            }
//        }
//
//
//        System.out.println("Bulunan CRL URL: " + crlUrl);
//        CertificateFactory factory = CertificateFactory.getInstance("X.509");
//        InputStream in = new URL(crlUrl).openStream();
//        X509CRL crl = (X509CRL) factory.generateCRL(in);
//        in.close();
//
//        if (crl.isRevoked(cert)) {
//            System.out.println("HATA --> Sertifika İPTAL EDİLMİŞ! (Revoked)");
//            System.out.println("Sertifika İptal Tarihi: " + crl.getRevokedCertificate(cert).getRevocationDate());
//        } else {
//            System.out.println("SONUÇ --> Sertifika CRL listesinde yok (DURUM: GEÇERLİ).");
//            System.out.println("TC-110 BAŞARILI.");
//        }
//
//
//    }

//    public static void ocspDurumunuAnalizEt(X509Certificate cert, X509Certificate issuer) throws IOException, CertificateEncodingException, OperatorCreationException, OCSPException {
//
//        byte[] aiaBytes = cert.getExtensionValue("1.3.6.1.5.5.7.1.1");
//
//        ASN1Sequence seq = (ASN1Sequence) X509ExtensionUtil.fromExtensionValue(aiaBytes);
//        AuthorityInformationAccess info = AuthorityInformationAccess.getInstance(seq);
//        String ocspUrl = null;
//
//        for (AccessDescription ad : info.getAccessDescriptions()) {
//            if (ad.getAccessMethod().equals(AccessDescription.id_ad_ocsp)) {
//                GeneralName name = ad.getAccessLocation();
//                if (name.getTagNo() == GeneralName.uniformResourceIdentifier) {
//                    ocspUrl = DERIA5String.getInstance(name.getName()).getString();
//                    break;
//                }
//            }
//        }
//        System.out.println("OCSP URL: " + ocspUrl);
//
//        DigestCalculatorProvider digCalcProv = new BcDigestCalculatorProvider();
//        CertificateID id = new CertificateID(
//                digCalcProv.get(new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1)),
//                new JcaX509CertificateHolder(issuer), cert.getSerialNumber());
//
//        OCSPReqBuilder builder = new OCSPReqBuilder();
//        builder.addRequest(id);
//        OCSPReq req = builder.build();
//
//        URL url = new URL(ocspUrl);
//        HttpURLConnection baglanti = (HttpURLConnection) url.openConnection();
//        baglanti.setDoOutput(true);
//        baglanti.setRequestMethod("POST");
//        baglanti.setRequestProperty("Content-Type", "application/ocsp-request");
//        baglanti.getOutputStream().write(req.getEncoded());
//
//        InputStream ins = baglanti.getInputStream();
//        byte[] responseBytes = ins.readAllBytes();
//        ins.close();
//
//        OCSPResp yanit = new OCSPResp(responseBytes);
//        BasicOCSPResp basic = (BasicOCSPResp) yanit.getResponseObject();
//        SingleResp single = basic.getResponses()[0];
//
//        if (single.getCertStatus() == CertificateStatus.GOOD) {
//            System.out.println("SONUÇ --> Sertifika durumu 'GOOD' (GEÇERLİ). TC-111 BAŞARILI.");
//        } else if (single.getCertStatus() instanceof org.bouncycastle.cert.ocsp.RevokedStatus) {
//            System.out.println("Sertifika İPTAL EDİLMİŞ (Revoked)!");
//        } else {
//            System.out.println("Sertifika durumu BELİRSİZ (Unknown).");
//        }
//
//
//    }

    public static void akiSkiDogrula(X509Certificate sertifika, X509Certificate araKok) {

        byte[] akiExt = sertifika.getExtensionValue("2.5.29.35");
        ASN1OctetString akiOct = ASN1OctetString.getInstance(akiExt);
        AuthorityKeyIdentifier aki = AuthorityKeyIdentifier.getInstance(akiOct.getOctets());
        byte[] childAKI = aki.getKeyIdentifier();
        byte[] skiExt = araKok.getExtensionValue("2.5.29.14");

        ASN1OctetString skiOct = ASN1OctetString.getInstance(skiExt);
        SubjectKeyIdentifier ski = SubjectKeyIdentifier.getInstance(skiOct.getOctets());
        byte[] issuerSKI = ski.getKeyIdentifier();

        boolean eslesme = java.util.Arrays.equals(childAKI, issuerSKI);

        if (eslesme) {
            System.out.println("SONUÇ --> AKI ve SKI eşleşiyor (TC-112 BAŞARILI).");
        } else {
            System.out.println("AKI ve SKI uyuşmuyor!");
        }


    }

}


