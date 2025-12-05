import kart.PinIslemleri;

public class PinTestleri {
    public static void main(String[] args) throws Exception {
        PinIslemleri pin = new PinIslemleri();
        pin.kartaBaglan();
        int sw = pin.pinDogrula("1234");
        pin.pinKalanHak(sw);

    }

}
