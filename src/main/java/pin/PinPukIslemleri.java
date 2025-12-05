package pin;

import javax.smartcardio.*;
import java.io.ByteArrayOutputStream;
import java.util.List;

import static utility.CryptoUtil.bytesToHex;

public class PinPukIslemleri {


    public static byte[] hexStringToByteArray(String s) {
        int len = s.length();
        byte[] data = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            data[i / 2] = (byte) ((Character.digit(s.charAt(i), 16) << 4)
                    + Character.digit(s.charAt(i + 1), 16));
        }
        return data;
    }

    private static String toHex(byte[] arr) {
        StringBuilder sb = new StringBuilder();
        for (byte b : arr) {
            sb.append(String.format("%02X", b));
        }
        return sb.toString();
    }

    public static void main(String[] args) {
        try {
            // 1. Kart Okuyucuları Listele
            TerminalFactory factory = TerminalFactory.getDefault();
            List<CardTerminal> terminals = factory.terminals().list();

            if (terminals.isEmpty()) {
                System.out.println("HATA: Hiçbir kart okuyucu bulunamadı!");
                return;
            }

            // İlk okuyucuyu seç ve bağlan
            CardTerminal terminal = terminals.get(0);
            System.out.println("Okuyucuya Bağlanılıyor: " + terminal.getName());

            // Karta Bağlan ("*" her iki protokolü de dener: T=0 veya T=1)
            Card card = terminal.connect("*");
            CardChannel channel = card.getBasicChannel();

            // --- TEST SENARYOLARI ---
            //verifyPinRaw(channel, "1310");

            //int hak = verifyPinRaw(channel, "1310");

            //pinBlokeOlmaKontrolü(channel, "1234");

            //pinKurtarmaTesti(channel, "", "2828");

            // İşlem bitince bağlantıyı kes
            card.disconnect(false); // false: Kartı resetleme/eject etme


        } catch (Exception e) {
            System.out.println("Kart Bağlantı Hatası: " + e.getMessage());
            e.printStackTrace();
        }
    }

    public static int pinDogrula(CardChannel channel, String pin) throws Exception {

        // 1) SELECT MF
        ResponseAPDU r1 = komutGonder(channel, "00 A4 00 00 02 3F 00 00");
        System.out.println("SELECT MF: " + Integer.toHexString(r1.getSW()));

        // 2) SELECT PKCS#15 DF = 3D01
        ResponseAPDU r2 = komutGonder(channel, "00 A4 00 00 02 3D 01 00");
        System.out.println("SELECT 3D01: " + Integer.toHexString(r2.getSW()));

        // 3) VERIFY PIN
        byte[] pinBytes = pin.getBytes("ASCII"); // ASCII PIN
        String verify =
                "00 20 00 81 " +
                        String.format("%02X ", pinBytes.length) +
                        toHex(pinBytes);

        ResponseAPDU r3 = komutGonder(channel, verify);
        int sw = r3.getSW();

        System.out.println("VERIFY SW: " + Integer.toHexString(sw));

        // ===========================
        //   PIN SAYACINI ANALİZ ET
        // ===========================

        // 9000 → PIN doğru
        if (sw == 0x9000) {
            System.out.println("Girilen PIN doğru.");
            System.out.println("PIN Kodu Doğru Girildiğinden PIN Sayacı Gösterilmez");
            return -1;  // sayaç görünmez
        }

        // 63Cx → yanlış PIN, x = kalan hak
        if ((sw & 0xFF00) == 0x6300) {
            int kalan = sw & 0x000F;
            System.out.println("Yanlış PIN Kodu! Kalan Hak: " + kalan);
            return kalan;
        }

        // 6983 → PIN bloke
        if (sw == 0x6983) {
            System.out.println("PIN Kodu Bloke Oldu!");
            return 0;
        }

        // Diğer durumlar
        System.out.println("Beklenmeyen SW: " + Integer.toHexString(sw));
        return -1;
    }

    public static void pinBlokeOlmaKontrolü(CardChannel kanal, String pin) throws Exception {

        System.out.println("PIN Bloke Olma Kontrolü (TC-300)");
        int denemeSayisi = 1;

        while (true) {

            System.out.println("---------------------------------------");
            System.out.println("Deneme: " + denemeSayisi);

            ResponseAPDU istek1 = komutGonder(kanal, "00A40000023F0000");
            if (istek1.getSW() != 0x9000) {
                System.out.println("SELECT MF başarısız: " + Integer.toHexString(istek1.getSW()));
                return;
            }

            ResponseAPDU istek2 = komutGonder(kanal, "00A40000023D0100");
            if (istek2.getSW() != 0x9000) {
                System.out.println("SELECT 3D01 başarısız: " + Integer.toHexString(istek2.getSW()));
                return;
            }

            byte[] pinBytes = pin.getBytes("ASCII");
            String verify = "00200081" +
                    String.format("%02X", pinBytes.length) +
                    bytesToHex(pinBytes);

            ResponseAPDU yanit = komutGonder(kanal, verify);
            int sw = yanit.getSW();

            if (sw == 0x6983) {
                System.out.println("PIN BLOKE OLDU! (0x69 0x83)");
                break;
            }

            if ((sw & 0xFF00) == 0x6300) {
                int kalan = sw & 0x000F;
                System.out.println("Yanlış PIN Kodu! Kalan Hak: " + kalan);

                if (kalan == 0) {
                    System.out.println("Bir sonraki yanlış girişte PIN bloke olacak!");
                }
            }

            denemeSayisi++;

            Thread.sleep(500);
        }

        System.out.println("Test tamamlandı.");
    }

    private static ResponseAPDU komutGonder(CardChannel ch, String hex) throws Exception {
        byte[] data = hexStringToByteArray(hex.replace(" ", ""));
        CommandAPDU cmd = new CommandAPDU(data);
        return ch.transmit(cmd);
    }

    public static void pinKurtarmaTesti(CardChannel kanal, String puk, String yeniPin) throws Exception {

        System.out.println("Bloke Olan Kart İçin Kurtarma Testi (TC-301)");

        ResponseAPDU istek1 = komutGonder(kanal, "00 A4 00 00 02 3F 00 00");
        System.out.println("SELECT MF: " + Integer.toHexString(istek1.getSW()));

        ResponseAPDU istek2 = komutGonder(kanal, "00 A4 00 00 02 3D 01 00");
        System.out.println("SELECT 3D01: " + Integer.toHexString(istek2.getSW()));

        byte[] pukBytes = puk.getBytes();
        byte[] pinBytes = yeniPin.getBytes();

        byte[] data = new byte[pukBytes.length + pinBytes.length];
        System.arraycopy(pukBytes, 0, data, 0, pukBytes.length);
        System.arraycopy(pinBytes, 0, data, pukBytes.length, pinBytes.length);

        int lc = data.length;

        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        baos.write(0x00);
        baos.write(0x2C);
        baos.write(0x00);
        baos.write(0x81);
        baos.write(lc);
        baos.write(data);

        byte[] apduBlokaj = baos.toByteArray();

        ResponseAPDU yanit = kanal.transmit(new CommandAPDU(apduBlokaj));
        int sw = yanit.getSW();

        if (sw == 0x9000) {
            System.out.println("PIN blokajı kaldırıldı.");
        }
    }

    public static void pukBlokeTesti(CardChannel kanal, String hataliPUK, String pin) throws Exception {


        ResponseAPDU r1 = komutGonder(kanal, "00 A4 00 00 02 3F 00 00");
        System.out.println("SELECT MF: " + Integer.toHexString(r1.getSW()));

        ResponseAPDU r2 = komutGonder(kanal, "00 A4 00 00 02 3D 01 00");
        System.out.println("SELECT 3D01: " + Integer.toHexString(r2.getSW()));

        int denemeSayisi = 1;

        while (true) {

            System.out.println("\n--- PUK Kodu Deneme Sayısı" + denemeSayisi + " ---");

            byte[] pukBytes = hataliPUK.getBytes();
            byte[] pinBytes = pin.getBytes();

            // PUK || NEWPIN
            byte[] data = new byte[pukBytes.length + pinBytes.length];
            System.arraycopy(pukBytes, 0, data, 0, pukBytes.length);
            System.arraycopy(pinBytes, 0, data, pukBytes.length, pinBytes.length);

            int lc = data.length;

            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            baos.write(0x00);
            baos.write(0x2C);
            baos.write(0x00);
            baos.write(0x81);
            baos.write(lc);
            baos.write(data);

            byte[] apdu = baos.toByteArray();
            System.out.println("GÖNDER: " + toHex(apdu));

            ResponseAPDU resp = kanal.transmit(new CommandAPDU(apdu));
            int sw = resp.getSW();

            System.out.println("RESPONSE SW = " + Integer.toHexString(sw));

            if (sw == 0x6983) {
                System.out.println("\n!!! KART TAMAMEN BLOKE OLDU !!!");
                break;
            }

            if ((sw & 0xFF00) == 0x6300) {
                int remaining = sw & 0x000F;
                System.out.println("PUK HATALI → Kalan HAK: " + remaining);

                if (remaining == 0) {
                    System.out.println("Kalan hak 0'a indi. Sonraki deneme 6983 dönecek...");
                }
            }

            denemeSayisi++;

        }

        System.out.println("\nTEST TAMAMLANDI: Kart PUK üzerinden tamamen kilitlendi.\n");
    }


}
