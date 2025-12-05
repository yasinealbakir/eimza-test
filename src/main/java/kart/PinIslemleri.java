package kart;

import javax.smartcardio.*;
import java.security.KeyStore;
import java.security.Provider;
import java.security.Security;
import java.util.List;

public class PinIslemleri {

    private CardTerminal terminal;
    private Card card;
    private CardChannel channel;

    public void kartaBaglan() throws Exception {
        TerminalFactory factory = TerminalFactory.getDefault();
        List<CardTerminal> terminals = factory.terminals().list();

        if (terminals.isEmpty()) {
            throw new Exception("Kart okuyucu bulunamadı!");
        }

        terminal = terminals.get(0);
        System.out.println("Kart okuyucu: " + terminal.getName());

        if (!terminal.isCardPresent()) {
            throw new Exception("Kart takılı değil!");
        }

        card = terminal.connect("*");
        channel = card.getBasicChannel();
        System.out.println("Kart bağlandı.");
    }

    public int pinDogrula(String pin) throws Exception {

        if (channel == null) {
            throw new Exception("Kart bağlantısı yok!");
        }

        byte[] apdu = new byte[5 + pin.length()];
        apdu[0] = (byte) 0x00;
        apdu[1] = (byte) 0x20;
        apdu[2] = (byte) 0x00;
        apdu[3] = (byte) 0x01;
        apdu[4] = (byte) pin.length();

        for (int i = 0; i < pin.length(); i++) {
            apdu[5 + i] = (byte) pin.charAt(i);
        }

        ResponseAPDU resp = channel.transmit(new CommandAPDU(apdu));
        System.out.println("[PIN] SW = " + Integer.toHexString(resp.getSW()));

        return resp.getSW();
    }

    public void baglantiyiKapat() {
        try {
            if (card != null) {
                card.disconnect(false);
                System.out.println("Kart bağlantısı kapatıldı.");
            }
        } catch (Exception ignored) {
        }
    }

    public int pinKalanHak(int sw) {
        // 63Cx formatı mı?
        if ((sw & 0xFF00) == 0x6300) {
            int x = sw & 0x000F;  // son nibble
            System.out.println("Kalan deneme: " + x);
            return x;
        }

        if (sw == 0x6983) {
            System.out.println("PIN bloke!");
            return 0;
        }

        if (sw == 0x9000) {
            System.out.println("PIN doğru — sayaç tam durumda.");
            return -1; // sayaç etkilenmedi
        }

        System.out.println("PIN sayaç bilgisi alınamadı: " + Integer.toHexString(sw));
        return -1;
    }


}
