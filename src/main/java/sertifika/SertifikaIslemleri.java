package sertifika;

import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.oiw.OIWObjectIdentifiers;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.asn1.x509.qualified.QCStatement;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.ocsp.*;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.bc.BcDigestCalculatorProvider;
import org.bouncycastle.x509.extension.X509ExtensionUtil;

import javax.security.auth.x500.X500Principal;
import java.io.FileNotFoundException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.Provider;
import java.security.PublicKey;
import java.security.cert.*;
import java.security.interfaces.RSAPublicKey;
import java.util.*;

import static utility.CryptoUtil.bytesToHex;
import static utility.CryptoUtil.decodeASN1String;

public class SertifikaIslemleri {

    private final Provider provider;

    public SertifikaIslemleri(Provider provider) {
        this.provider = provider;
    }

    private static final String OCSP_ACCESS_OID = "1.3.6.1.5.5.7.48.1";
    private static final String CA_ISSUER_ACCESS_OID = "1.3.6.1.5.5.7.48.2";
    private static final String AIA_OID = "1.3.6.1.5.5.7.1.1";

    /**
     * Karttan ilk X509 sertifikayı okur.
     */
    public X509Certificate sertifikaOku(char[] pin) throws Exception {

        KeyStore ks = KeyStore.getInstance("PKCS11", provider);
        //PIN ile login
        ks.load(null, pin);

        Enumeration<String> aliases = ks.aliases();
        while (aliases.hasMoreElements()) {
            String alias = aliases.nextElement();
            if (ks.getCertificate(alias) instanceof X509Certificate) {
                return (X509Certificate) ks.getCertificate(alias);
            }
        }

        throw new RuntimeException("Kartta X.509 sertifika bulunamadı!");
    }

    /**
     * Bouncy Castle kullanarak sertifikayı parse eder ve bilgileri ekrana basar.
     */
    public void sertifikaBilgileriniYazdir(X509Certificate cert) throws Exception {
        X509CertificateHolder holder = new JcaX509CertificateHolder(cert);
        X500Name subject = holder.getSubject();
        X500Name issuer = holder.getIssuer();
        String eposta = cert.getSubjectAlternativeNames().toString().split(",")[1].split("]")[0].trim();

        System.out.println("========== SERTİFİKA BİLGİLERİ ==========");
        System.out.println("Subject (X500): " + subject);
        System.out.println("Issuer  (X500): " + issuer);
        System.out.println("Serial Number  : " + holder.getSerialNumber());
        System.out.println("Version        : " + holder.getVersion());
        System.out.println("Valid From     : " + holder.getNotBefore());
        System.out.println("Valid To       : " + holder.getNotAfter());
        System.out.println("Sig Alg OID    : " + holder.getSignatureAlgorithm().getAlgorithm());
        System.out.println("E-Posta        : " + eposta);


        System.out.println();
        String cn = rdnDegerleriniGetir(subject, BCStyle.CN);
        String serialNumberRdn = rdnDegerleriniGetir(subject, BCStyle.SERIALNUMBER);
        String organization = rdnDegerleriniGetir(subject, BCStyle.O);
        String country = rdnDegerleriniGetir(subject, BCStyle.C);

        System.out.println("--- Subject RDN'ler ---");
        System.out.println("CN              : " + cn);
        System.out.println("SERIALNUMBER    : " + serialNumberRdn);
        System.out.println("O (Organization): " + organization);
        System.out.println("C (Country)     : " + country);
        System.out.println();

        // KeyUsage
        boolean[] ku = cert.getKeyUsage();
        if (ku != null) {
            String[] names = {
                    "digitalSignature",
                    "nonRepudiation",
                    "keyEncipherment",
                    "dataEncipherment",
                    "keyAgreement",
                    "keyCertSign",
                    "cRLSign",
                    "encipherOnly",
                    "decipherOnly"
            };
            System.out.println("--- KeyUsage ---");
            for (int i = 0; i < ku.length && i < names.length; i++) {
                if (ku[i]) {
                    System.out.println("  * " + names[i]);
                }
            }
            System.out.println();
        }

        // EKU
        List<String> eku = cert.getExtendedKeyUsage();
        if (eku != null) {
            System.out.println("--- ExtendedKeyUsage ---");
            for (String oid : eku) {
                System.out.println("  * " + oid);
            }
            System.out.println();
        }

        System.out.println("===================================================\n");
    }

    /**
     * BC X500Name içinden belirli bir RDN (örneğin CN, SERIALNUMBER) değerini al.
     */
    private String rdnDegerleriniGetir(X500Name name, org.bouncycastle.asn1.ASN1ObjectIdentifier oid) {
        RDN[] rdns = name.getRDNs(oid);
        if (rdns == null || rdns.length == 0) {
            return null;
        }
        ASN1Encodable value = rdns[0].getFirst().getValue();
        return value.toString();
    }

    public void anahtarBilgileriniYazdir(X509Certificate cert) throws Exception {

        PublicKey pk = cert.getPublicKey();
        String alg = pk.getAlgorithm();
        int keySize = -1;

        if (pk instanceof java.security.interfaces.RSAPublicKey rsa) {
            keySize = rsa.getModulus().bitLength();
        } else if (pk instanceof java.security.interfaces.ECPublicKey ec) {
            keySize = ec.getParams().getCurve().getField().getFieldSize();
        }

        X509CertificateHolder holder = new JcaX509CertificateHolder(cert);
        SubjectPublicKeyInfo spki = holder.getSubjectPublicKeyInfo();
        AlgorithmIdentifier algId = spki.getAlgorithm();

        System.out.println("===== ANAHTAR BİLGİLERİ =====");
        System.out.println("Key Algorithm (Type): " + alg);
        System.out.println("Key Size (bit)      : " + keySize);
        System.out.println("Key Algorithm OID   : " + algId.getAlgorithm());
        System.out.println("Algorithm Params    : " + algId.getParameters());
        System.out.println("==============================\n");
    }


    public X509Certificate kaynaktanSertifikaYukle(String resourcePath) throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream(resourcePath);
        if (is == null) {
            throw new FileNotFoundException("Resource bulunamadı: " + resourcePath);
        }

        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        return (X509Certificate) factory.generateCertificate(is);
    }

    public boolean sertifikaZinciriniDogrula(X509Certificate userCert,
                                             X509Certificate intermediate,
                                             X509Certificate root) throws CertPathValidatorException {

        try {
            TrustAnchor anchor = new TrustAnchor(root, null);

            // Immutable list kullanmıyoruz!
            List<X509Certificate> certs = new ArrayList<>();
            certs.add(userCert);
            certs.add(intermediate);

            CollectionCertStoreParameters params =
                    new CollectionCertStoreParameters(certs);

            CertStore store = CertStore.getInstance("Collection", params, "BC");

            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            CertPath certPath = cf.generateCertPath(certs);

            PKIXParameters pkix = new PKIXParameters(Set.of(anchor));
            pkix.addCertStore(store);
            pkix.setRevocationEnabled(false);

            CertPathValidator validator = CertPathValidator.getInstance("PKIX");

            validator.validate(certPath, pkix);

            return true;
        } catch (Exception e) {
            e.printStackTrace();
            return false;
        }
    }

    public List<String> crlBaglantiBilgisiniGetir(X509Certificate cert) throws Exception {
        byte[] crlDPBytes = cert.getExtensionValue("2.5.29.31"); // CRL Distribution Points
        if (crlDPBytes == null) return List.of();

        ASN1Sequence seq = (ASN1Sequence) X509ExtensionUtil.fromExtensionValue(crlDPBytes);
        CRLDistPoint distPoint = CRLDistPoint.getInstance(seq);

        List<String> urls = new ArrayList<>();

        for (DistributionPoint dp : distPoint.getDistributionPoints()) {
            DistributionPointName dpn = dp.getDistributionPoint();
            if (dpn != null && dpn.getType() == DistributionPointName.FULL_NAME) {
                GeneralName[] names = GeneralNames.getInstance(dpn.getName()).getNames();
                for (GeneralName genName : names) {
                    if (genName.getTagNo() == GeneralName.uniformResourceIdentifier) {
                        String url = DERIA5String.getInstance(genName.getName()).getString();
                        urls.add(url);
                    }
                }
            }
        }
        return urls;
    }

    public X509CRL crlIndır(String url) throws Exception {
        try (InputStream in = new URL(url).openStream()) {
            CertificateFactory factory = CertificateFactory.getInstance("X.509");
            return (X509CRL) factory.generateCRL(in);
        }
    }

    public boolean crlGecerliMi(X509Certificate cert, X509CRL crl) {
        return crl.isRevoked(cert);
    }

    public boolean crlDogrula(X509Certificate cert) {
        try {
            List<String> urls = crlBaglantiBilgisiniGetir(cert);
            if (urls.isEmpty()) {
                System.out.println("CRL URL bulunamadı.");
                return false;
            }

            for (String url : urls) {
                System.out.println("CRL indiriliyor: " + url);
                X509CRL crl = crlIndır(url);

                if (crl.isRevoked(cert)) {
                    System.out.println("CRL kontrolü: SERTİFİKA İPTAL EDİLMİŞ!");
                    return false;
                }
            }

            System.out.println("CRL kontrolü: Sertifika iptal edilmemiş.");
            return true;
        } catch (Exception e) {
            System.out.println("CRL doğrulama hatası: " + e.getMessage());
            return false;
        }
    }

    public String ocspBaglantiBilgisiniGetir(X509Certificate cert) {
        try {
            byte[] aia = cert.getExtensionValue("1.3.6.1.5.5.7.1.1");
            if (aia == null) return null;

            ASN1Sequence seq = (ASN1Sequence) X509ExtensionUtil.fromExtensionValue(aia);
            AuthorityInformationAccess info = AuthorityInformationAccess.getInstance(seq);

            for (AccessDescription ad : info.getAccessDescriptions()) {
                if (ad.getAccessMethod().equals(AccessDescription.id_ad_ocsp)) {
                    GeneralName name = ad.getAccessLocation();
                    if (name.getTagNo() == GeneralName.uniformResourceIdentifier) {
                        return DERIA5String.getInstance(name.getName()).getString();
                    }
                }
            }
            return null;
        } catch (Exception e) {
            return null;
        }
    }

    private byte[] ocspIstegiGonder(String url, byte[] requestBytes) throws Exception {
        URL u = new URL(url);
        HttpURLConnection con = (HttpURLConnection) u.openConnection();

        con.setDoOutput(true);
        con.setRequestMethod("POST");
        con.setRequestProperty("Content-Type", "application/ocsp-request");
        con.setRequestProperty("Accept", "application/ocsp-response");

        con.getOutputStream().write(requestBytes);

        try (InputStream in = con.getInputStream()) {
            return in.readAllBytes();
        }
    }

    public boolean ocspDogrula(X509Certificate cert, X509Certificate issuer) {
        try {
            String ocspUrl = ocspBaglantiBilgisiniGetir(cert);
            if (ocspUrl == null) {
                System.out.println("OCSP URL bulunamadı.");
                return false;
            }

            System.out.println("OCSP URL: " + ocspUrl);

            DigestCalculatorProvider digCalcProv =
                    new BcDigestCalculatorProvider();

            AlgorithmIdentifier sha1AlgId = new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1);

            CertificateID id = new CertificateID(
                    digCalcProv.get(sha1AlgId),
                    new JcaX509CertificateHolder(issuer),
                    cert.getSerialNumber()
            );

            OCSPReqBuilder builder = new OCSPReqBuilder();
            builder.addRequest(id);

            OCSPReq req = builder.build();

            byte[] responseBytes = ocspIstegiGonder(ocspUrl, req.getEncoded());
            OCSPResp resp = new OCSPResp(responseBytes);

            if (resp.getStatus() != 0) {
                System.out.println("OCSP response başarısız. Kod: " + resp.getStatus());
                return false;
            }

            BasicOCSPResp basic = (BasicOCSPResp) resp.getResponseObject();
            SingleResp single = basic.getResponses()[0];

            if (single.getCertStatus() == CertificateStatus.GOOD) {
                System.out.println("OCSP: Sertifika GEÇERLİ (GOOD)");
                return true;
            }

            if (single.getCertStatus() instanceof RevokedStatus) {
                System.out.println("OCSP: Sertifika İPTAL EDİLMİŞ!");
                return false;
            }

            System.out.println("OCSP: Sertifika durumu BELİRSİZ (UNKNOWN)");
            return false;
        } catch (Exception e) {
            System.out.println("OCSP doğrulama hatası: " + e.getMessage());
            return false;
        }
    }

    public boolean anahtarKullanimiDogrula(X509Certificate cert) {
        try {
            boolean[] ku = cert.getKeyUsage();

            if (ku == null) {
                System.out.println("KeyUsage bulunamadı (null).");
                return false;
            }

            boolean digitalSignature = ku[0];
            boolean nonRepudiation = ku[1];

            if (!digitalSignature) {
                System.out.println("KeyUsage hatası: digitalSignature = false");
                return false;
            }

            if (!nonRepudiation) {
                System.out.println("KeyUsage hatası: nonRepudiation = false");
                return false;
            }

            System.out.println("KeyUsage doğrulaması başarılı.");
            return true;
        } catch (Exception e) {
            System.out.println("KeyUsage doğrulama hatası: " + e.getMessage());
            return false;
        }
    }

    public boolean ekuDogrula(X509Certificate cert) {
        try {
            List<String> eku = cert.getExtendedKeyUsage();

            if (eku == null) {
                System.out.println("EKU bulunamadı. (Bu durum nitelikli e-imza sertifikaları için normaldir)");
                return true; // EKU YOK AMA SERTİFİKA GEÇERLİ
            }

            if (eku.isEmpty()) {
                System.out.println("EKU boş. (Bu durum nitelikli e-imza sertifikaları için normaldir)");
                return true; // EKU BOŞ AMA SERTİFİKA GEÇERLİ
            }

            System.out.println("EKU listesi:");
            for (String oid : eku) {
                System.out.println(" - " + oid);
            }

            return true;
        } catch (Exception e) {
            System.out.println("EKU doğrulama hatası: " + e.getMessage());
            return false;
        }
    }

    public boolean imzaAlgoritmaDogrula(X509Certificate cert) {
        try {
            String algName = cert.getSigAlgName().toUpperCase();
            String algOID = cert.getSigAlgOID();

            System.out.println("Sertifika İmza Algoritması: " + cert.getSigAlgName() + " (OID=" + algOID + ")");

            // 1) MD5 tabanlı imzalar her durumda RED
            if (algName.contains("MD5")) {
                System.out.println("MD5 tabanlı imza algoritması kabul edilmez!");
                return false;
            }

            // 2) SHA-1 tabanlı imzalar RED
            if (algName.contains("SHA1") && !algName.contains("ECDSA")) {
                // ECDSA + SHA1 görürsen onu da istersen reddedebiliriz.
                System.out.println("SHA-1 tabanlı imza algoritması güvenli değildir!");
                return false;
            }

            // 3) GERÇEK DSA algorirmalarını reddet
            // "DSA" ile biten algoritmalar → örn: SHA1withDSA, SHA256withDSA
            if (algName.endsWith("WITHDSA")) {
                System.out.println("DSA tabanlı sertifikalar kabul edilmez!");
                return false;
            }

            // 4) Güvenli ise OK
            System.out.println("Algorithm doğrulaması başarılı.");
            return true;
        } catch (Exception e) {
            System.out.println("Algoritma doğrulama hatası: " + e.getMessage());
            return false;
        }
    }

    public boolean acikAnahtarUzunlukDogrula(X509Certificate cert) {
        try {
            PublicKey publicKey = cert.getPublicKey();
            int keyLength = ((RSAPublicKey) publicKey).getModulus().bitLength();
            System.out.println("RSA Key Length: " + keyLength + " bit");

            if (keyLength < 2048) {
                System.out.println("RSA anahtar uzunluğu 2048 bit altında olamaz!");
                return false;
            }

            System.out.println("RSA anahtar uzunluğu geçerli.");
            return true;

        } catch (Exception e) {
            System.out.println("Public key doğrulama hatası: " + e.getMessage());
            return false;
        }
    }

    public boolean basicConstraintsDogrula(X509Certificate cert) {
        try {
            int bc = cert.getBasicConstraints();

            // bc == -1 → Bu CA DEĞİL (kullanıcı sertifikası), yani doğru
            if (bc == -1) {
                System.out.println("BasicConstraints: CA=false (doğru)");
                return true;
            }

            // 0 veya daha büyük ise CA sertifikasıdır → reddet
            System.out.println("Bu sertifika CA=true görünüyor! (BasicConstraints=" + bc + ")");
            return false;
        } catch (Exception e) {
            System.out.println("BasicConstraints doğrulama hatası: " + e.getMessage());
            return false;
        }
    }

    public boolean nitelikSertifikaMı(X509Certificate cert) {
        try {
            byte[] extVal = cert.getExtensionValue("1.3.6.1.5.5.7.1.3"); // QCStatements

            if (extVal == null) {
                System.out.println("QCStatements bulunamadı! Bu nitelikli bir sertifika olmayabilir.");
                return false;
            }

            // Extension'ı ASN1 formunda çöz
            ASN1Sequence qcSeq = (ASN1Sequence) X509ExtensionUtil.fromExtensionValue(extVal);

            boolean foundQcCompliance = false;
            boolean foundQcSSCD = false;

            for (int i = 0; i < qcSeq.size(); i++) {
                QCStatement qc = QCStatement.getInstance(qcSeq.getObjectAt(i));

                ASN1ObjectIdentifier oid = qc.getStatementId();

                String oidStr = oid.getId();
                System.out.println("QC Statement OID: " + oidStr);

                if (oidStr.equals("0.4.0.1862.1.1")) {
                    foundQcCompliance = true;
                } else if (oidStr.equals("0.4.0.1862.1.4")) {
                    foundQcSSCD = true;
                }
            }

            if (!foundQcCompliance) {
                System.out.println("id-etsi-qcs-QcCompliance (0.4.0.1862.1.1) bulunamadı!");
                return false;
            }

            if (!foundQcSSCD) {
                System.out.println("QcSSCD (0.4.0.1862.1.4) yok. Cihazın kart/HSM olduğundan emin olun.");
                // SSCD zorunlu değildir, uyarı verip TRUE dönüyoruz
            }

            System.out.println("QCStatements doğrulaması başarılı (Nitelikli Sertifika).");
            return true;
        } catch (Exception e) {
            System.out.println("QCStatements doğrulama hatası: " + e.getMessage());
            return false;
        }
    }

    public boolean sertifikaPolitikalariniDogrula(X509Certificate cert) {
        try {
            byte[] extVal = cert.getExtensionValue("2.5.29.32"); // Certificate Policies

            if (extVal == null) {
                System.out.println("Certificate Policies bulunamadı! Bu nitelikli bir sertifika olmayabilir.");
                return false;
            }

            ASN1Sequence policies = (ASN1Sequence) X509ExtensionUtil.fromExtensionValue(extVal);

            boolean foundTRPolicy = false;

            System.out.println("Certificate Policies OID Listesi:");

            for (int i = 0; i < policies.size(); i++) {
                PolicyInformation pi = PolicyInformation.getInstance(policies.getObjectAt(i));
                String oid = pi.getPolicyIdentifier().getId();

                System.out.println(" - " + oid);

                // TÜRKİYE e-imza politika OID bloğu:
                // 2.16.792.1.x  → eski
                // 2.16.792.3.x  → yeni
                if (oid.startsWith("2.16.792.")) {
                    foundTRPolicy = true;
                }
            }

            if (!foundTRPolicy) {
                System.out.println("Bu sertifika Türkiye e-imza politika OID’lerine sahip değil!");
                return false;
            }

            System.out.println("Certificate Policies doğrulaması başarılı.");
            return true;
        } catch (Exception e) {
            System.out.println("Certificate Policies doğrulama hatası: " + e.getMessage());
            return false;
        }
    }

    public boolean konuDogrula(X509Certificate cert) {
        try {
            X500Principal subject = cert.getSubjectX500Principal();
            String dn = subject.getName(X500Principal.RFC2253);

            System.out.println("Subject DN: " + dn);

            String cn = null;
            String serial = null;
            String country = null;
            String locality = null;
            String organization = null;

            String[] parts = dn.split(",");

            for (String p : parts) {
                p = p.trim();

                if (p.startsWith("CN=")) cn = p.substring(3);
                if (p.startsWith("O=")) organization = p.substring(2);
                if (p.startsWith("L=")) locality = p.substring(2);
                if (p.startsWith("C=")) country = p.substring(2);

                // Normal SERIALNUMBER formatı
                if (p.startsWith("SERIALNUMBER=")) {
                    serial = p.substring("SERIALNUMBER=".length());
                }

                // Hex-encoded SERIALNUMBER (OID: 2.5.4.5)
                if (p.startsWith("2.5.4.5=#")) {
                    String hex = p.substring("2.5.4.5=#".length());
                    serial = decodeASN1String(hex);
                }
            }

            // SERIALNUMBER zorunlu
            if (serial == null) {
                System.out.println("SERIALNUMBER alanı bulunamadı!");
                return false;
            }

            if (!serial.matches("\\d{10}|\\d{11}")) {
                System.out.println("SERIALNUMBER 10 veya 11 haneli rakam olmalıdır!");
                return false;
            }

            // TCKN kontrolü (11 haneliyse)
            if (serial.length() == 11 && !tcknDogrula(serial)) {
                System.out.println("TCKN algoritması geçersiz!");
                return false;
            }

            // CN kontrolü
            if (cn == null || cn.isEmpty()) {
                System.out.println("CN (isim) alanı boş!");
                return false;
            }

            // Ülke kontrolü
            if (!"TR".equals(country)) {
                System.out.println("C=TR olması gerekir!");
                return false;
            }

            // Organization boş olamaz
            if (organization == null || organization.isEmpty()) {
                System.out.println("Organization alanı boş!");
                return false;
            }

            System.out.println("Subject doğrulaması başarılı.");
            return true;

        } catch (Exception e) {
            System.out.println("Subject doğrulama hatası: " + e.getMessage());
            return false;
        }
    }


    private boolean tcknDogrula(String tckn) {
        int[] digits = tckn.chars().map(c -> c - '0').toArray();

        if (digits[0] == 0) return false;

        int oddSum = digits[0] + digits[2] + digits[4] + digits[6] + digits[8];
        int evenSum = digits[1] + digits[3] + digits[5] + digits[7];

        int check10 = (oddSum * 7 - evenSum) % 10;
        int check11 = (oddSum + evenSum + digits[9]) % 10;

        return check10 == digits[9] && check11 == digits[10];
    }

    public boolean sertifikaVerenMakamDogrula(X509Certificate cert) {
        try {
            X500Principal issuer = cert.getIssuerX500Principal();
            String dn = issuer.getName(X500Principal.RFC2253);

            System.out.println("Issuer DN: " + dn);

            // Parçala
            String cn = null;
            String o = null;
            String ou = null;
            String l = null;
            String c = null;

            String[] parts = dn.split(",");

            for (String p : parts) {
                p = p.trim();

                if (p.startsWith("CN=")) cn = p.substring(3);
                if (p.startsWith("O=")) o = p.substring(2);
                if (p.startsWith("OU=")) ou = p.substring(3);
                if (p.startsWith("L=")) l = p.substring(2);
                if (p.startsWith("C=")) c = p.substring(2);
            }

            // ------------------------------
            // 1) Ülke doğrulaması
            // ------------------------------
            if (!"TR".equalsIgnoreCase(c)) {
                System.out.println("Issuer C=TR olmalıdır!");
                return false;
            }

            // ------------------------------
            // 2) Şehir doğrulaması
            // ------------------------------
            if (l == null || !l.equalsIgnoreCase("Ankara")) {
                System.out.println("Issuer L=Ankara olmalıdır!");
                return false;
            }

            // ------------------------------
            // 3) Organizasyon doğrulaması
            // ------------------------------
            if (o == null || !o.toUpperCase().contains("TÜRKTRUST")) {
                System.out.println("Issuer O alanı TÜRKTRUST içermiyor!");
                return false;
            }

            // ------------------------------
            // 4) OU doğrulaması (opsiyonel ama güçlü kontrol)
            // Genelde: Dayanak: T.C. 5070 sayılı Elektronik İmza Kanunu
            // ------------------------------
            if (ou != null && !ou.contains("5070")) {
                // OU olmayabilir → sadece varsa kontrol ederiz
                System.out.println("Issuer OU 5070 sayılı kanun bilgisini içermiyor (opsiyonel).");
            }

            // ------------------------------
            // 5) CN doğrulaması (kritik)
            // TÜRKTRUST CA profilleri aşağıdakilerden biri olmalı:
            // ------------------------------
            String[] validCNs = {
                    "TÜRKTRUST Nitelikli Elektronik Sertifika Hizmetleri",
                    "TÜRKTRUST Elektronik Sertifika Hizmet Sağlayıcısı",
                    "TURKTRUST Nitelikli Elektronik Sertifika Hizmetleri",
                    "TURKTRUST Elektronik Sertifika Hizmet Sağlayıcısı",
                    "TÜRKTRUST Nitelikli Elektronik Sertifika Hizmetleri H7"
            };

            boolean cnValid = false;
            if (cn != null) {
                for (String v : validCNs) {
                    if (cn.startsWith(v)) {
                        cnValid = true;
                        break;
                    }
                }
            }

            if (!cnValid) {
                System.out.println("Issuer CN TÜRKTRUST CA profiline uymuyor!");
                return false;
            }

            System.out.println("Issuer doğrulaması başarılı.");
            return true;
        } catch (Exception e) {
            System.out.println("Issuer doğrulama hatası: " + e.getMessage());
            return false;
        }
    }

    /**
     * Sertifikadaki Subject Key Identifier (SKI) değerini döndürür.
     */
    public static byte[] getSKI(X509Certificate cert) throws Exception {
        byte[] ext = cert.getExtensionValue("2.5.29.14");
        if (ext == null) {
            System.out.println("Sertifikada SKI uzantısı yok!");
            return null;
        }

        ASN1OctetString oct = ASN1OctetString.getInstance(ext);
        SubjectKeyIdentifier ski = SubjectKeyIdentifier.getInstance(oct.getOctets());
        return ski.getKeyIdentifier();
    }

    /**
     * Sertifikadaki Authority Key Identifier (AKI) değerini döndürür.
     */
    public static byte[] getAKI(X509Certificate cert) throws Exception {
        byte[] ext = cert.getExtensionValue("2.5.29.35");
        if (ext == null) {
            System.out.println("Sertifikada AKI uzantısı yok!");
            return null;
        }

        ASN1OctetString oct = ASN1OctetString.getInstance(ext);
        AuthorityKeyIdentifier aki = AuthorityKeyIdentifier.getInstance(oct.getOctets());
        return aki.getKeyIdentifier();
    }

    public static boolean akiSkiDogrula(X509Certificate childCert,
                                        X509Certificate issuerCert) {
        try {
            byte[] childAKI = getAKI(childCert);
            byte[] issuerSKI = getSKI(issuerCert);

            if (childAKI == null) {
                System.out.println("Sertifikada AKI yok!");
                return false;
            }
            if (issuerSKI == null) {
                System.out.println("Sertifikada SKI yok!");
                return false;
            }

            boolean match = java.util.Arrays.equals(childAKI, issuerSKI);

            if (match) {
                System.out.println("AKI SKI eşleşmesi doğru");
            } else {
                System.out.println("AKI SKI eşleşmiyor!");
                System.out.println("AKI = " + bytesToHex(childAKI));
                System.out.println("SKI = " + bytesToHex(issuerSKI));
            }

            return match;

        } catch (Exception e) {
            System.out.println("AKI-SKI doğrulama hatası: " + e.getMessage());
            return false;
        }
    }

    // Sertifika parmak izi değeri hesaplanır
    public static String parmakiziGetir(X509Certificate cert, String algorithm) throws Exception {
        MessageDigest md = MessageDigest.getInstance(algorithm);
        byte[] der = cert.getEncoded();
        byte[] digest = md.digest(der);

        StringBuilder sb = new StringBuilder();
        for (byte b : digest) {
            sb.append(String.format("%02X", b));
        }
        return sb.toString();
    }

    public static boolean parmakiziDogrula(X509Certificate cert, String expected, String algorithm) {
        try {
            String fp = parmakiziGetir(cert, algorithm);
            return fp.equalsIgnoreCase(expected.replace(":", ""));
        } catch (Exception e) {
            System.out.println("Parmak izi doğrulanırken bir hata oluştu!");
            return false;
        }
    }

    public static boolean aiaDogrula(X509Certificate cert) {
        Map<String, String> aiaUrls = getAiaUrls(cert);
        boolean isValid = true;

        // OCSP
        if (aiaUrls.containsKey(OCSP_ACCESS_OID)) {
            String ocspUrl = aiaUrls.get(OCSP_ACCESS_OID);
            if (isValidUrl(ocspUrl)) {
                System.out.println("OCSP URL'si bulundu: " + ocspUrl);
            } else {
                System.err.println("OCSP URL formatı geçersiz: " + ocspUrl);
                isValid = false;
            }
        } else {
            System.err.println("OCSP bilgisi bulunamadı.");
            isValid = false;
        }

        // CA ISSUER
        if (aiaUrls.containsKey(CA_ISSUER_ACCESS_OID)) {
            String caUrl = aiaUrls.get(CA_ISSUER_ACCESS_OID);
            if (isValidUrl(caUrl)) {
                System.out.println("CA Issuer URL'si bulundu: " + caUrl);
            } else {
                System.err.println("CA Issuer URL formatı geçersiz: " + caUrl);
                isValid = false;
            }
        } else {
            System.err.println("CA Issuer bilgisi bulunamadı.");
        }

        return isValid;
    }


    public static Map<String, String> getAiaUrls(X509Certificate cert) {
        Map<String, String> urls = new HashMap<>();

        try {
            // AIA uzantısı ham veri
            byte[] rawValue = cert.getExtensionValue(AIA_OID);

            if (rawValue == null) {
                System.out.println("UYARI: AIA uzantısı sertifikada bulunamadı.");
                return urls;
            }

            // OCTET STRING çöz
            ASN1OctetString octet = ASN1OctetString.getInstance(rawValue);
            ASN1Sequence seq = ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(octet.getOctets()));

            AuthorityInformationAccess aia = AuthorityInformationAccess.getInstance(seq);

            for (AccessDescription ad : aia.getAccessDescriptions()) {
                String oid = ad.getAccessMethod().getId();

                GeneralName gn = ad.getAccessLocation();

                if (gn.getTagNo() == GeneralName.uniformResourceIdentifier) {
                    String url = gn.getName().toString();

                    // Map’e ekle
                    urls.put(oid, url);
                }
            }

        } catch (Exception e) {
            System.err.println("HATA: AIA uzantısı ayrıştırılırken hata: " + e.getMessage());
        }

        return urls;
    }


    /**
     * URL formatının temel geçerliliğini kontrol eder.
     */
    private static boolean isValidUrl(String url) {
        if (url == null || url.trim().isEmpty()) {
            return false;
        }
        try {
            new URL(url.trim());
            return true;
        } catch (Exception e) {
            return false;
        }
    }


    public boolean tumunuDogrula(X509Certificate cert,
                                 X509Certificate intermediate,
                                 X509Certificate root) throws Exception {

        System.out.println("\n========== TÜM SERTİFİKA DOĞRULAMALARI BAŞLADI ==========\n");

        // 1) Zaman Kontrolü
        System.out.println("1) Geçerlilik Süresi Kontrolü...");
        try {
            cert.checkValidity();
            System.out.println("Sertifika geçerlilik süresi uygun.");
        } catch (Exception e) {
            System.out.println("Sertifikanın süresi geçersiz: " + e.getMessage());
            return false;
        }

        // 2) BasicConstraints (CA=false)
        System.out.println("2) BasicConstraints Kontrolü...");
        if (!basicConstraintsDogrula(cert)) return false;

        // 3) KeyUsage
        System.out.println("3) KeyUsage Kontrolü...");
        if (!anahtarKullanimiDogrula(cert)) return false;

        // 4) EKU
        System.out.println("4) EKU Kontrolü...");
        if (!ekuDogrula(cert)) return false;

        // 5) Signature Algorithm
        System.out.println("5) İmza Algoritması Kontrolü...");
        if (!imzaAlgoritmaDogrula(cert)) return false;

        // 6) Public Key Length
        System.out.println("6) Public Key Uzunluğu Kontrolü...");
        if (!acikAnahtarUzunlukDogrula(cert)) return false;

        // 7) Subject alanı
        System.out.println("7) Subject Alanı Kontrolü...");
        if (!konuDogrula(cert)) return false;

        // 8) Issuer alanı
        System.out.println("8) Issuer Alanı Kontrolü...");
        if (!sertifikaVerenMakamDogrula(cert)) return false;

        // 9) QCStatements
        System.out.println("9) QCStatements Kontrolü...");
        if (!nitelikSertifikaMı(cert)) return false;

        // 10) Certificate Policies
        System.out.println("10) Certificate Policies Kontrolü...");
        if (!sertifikaPolitikalariniDogrula(cert)) return false;

        // 11) Zincir doğrulama
        System.out.println("11) Zincir Doğrulama (Chain Validation)...");
        if (!sertifikaZinciriniDogrula(cert, intermediate, root)) {
            System.out.println("Zincir doğrulaması başarısız!");
            return false;
        }
        System.out.println(" doğrulaması başarılı.");

        // 12) CRL kontrolü
        System.out.println("12) CRL İptal Kontrolü...");
        if (!crlDogrula(cert)) {
            System.out.println("CRL kontrolü başarısız!");
            return false;
        }

        // 13) OCSP kontrolü
        System.out.println("13) OCSP İptal Kontrolü...");
        if (!ocspDogrula(cert, intermediate)) {
            System.out.println("OCSP kontrolü başarısız!");
            return false;
        }

        // 14) AKI-SKI kontrolü
        System.out.println("14) AKI/SKI Kontrolü...");
        if (!akiSkiDogrula(cert, intermediate)) {
            System.out.println("AKI-SKI kontrolü başarısız!");
            return false;
        }

        // 15) Parmak izi kontrolü
        System.out.println("15) Parmak izi kontrolü");
        if (!parmakiziDogrula(cert, "4EAC6A8BDA142C2625D696FD0034C5DAC29AF193748BD34A09467697F74ED776", "SHA-256")) {
            System.out.println("Parmak izi doğrulaması başarısız!");
            return false;
        } else {
            System.out.println("Parmak izi doğrulaması başarılı");
        }

        // 16) AIA Kontrolü
        System.out.println("16) AIA kontrolü");
        if (!aiaDogrula(cert)) {
            System.out.println("AIA doğrulaması başarısız!");
            return false;
        }


        System.out.println("\n========== TÜM DOĞRULAMALAR BAŞARILI ==========\n");
        return true;
    }


}
