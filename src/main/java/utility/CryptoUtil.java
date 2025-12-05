package utility;

import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.*;

public class CryptoUtil {

    public static byte[] hexToBytes(String hex) {
        int len = hex.length();
        byte[] data = new byte[len / 2];

        for (int i = 0; i < len; i += 2) {
            int high = Character.digit(hex.charAt(i), 16);
            int low = Character.digit(hex.charAt(i + 1), 16);
            data[i / 2] = (byte) ((high << 4) + low);
        }
        return data;
    }

    public static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format("%02X", b));
        return sb.toString();
    }

    public static String decodeASN1String(String hex) {
        try {
            byte[] bytes = hexToBytes(hex);

            if (bytes.length < 2) return null;

            int tag = bytes[0] & 0xFF;
            int len = bytes[1] & 0xFF;

            byte[] value = Arrays.copyOfRange(bytes, 2, 2 + len);

            return switch (tag) {
                case 0x0C -> new String(value, StandardCharsets.UTF_8); // UTF8String
                case 0x13, 0x16 -> new String(value, StandardCharsets.US_ASCII); // Printable / IA5
                default -> new String(value, StandardCharsets.UTF_8);
            };

        } catch (Exception e) {
            return null;
        }
    }


    public static Date decodeAsn1UTCTime(String hex) throws Exception {
        String val = decodeASN1String(hex);
        if (val == null) return null;

        SimpleDateFormat sdf = new SimpleDateFormat("yyMMddHHmmss'Z'");
        sdf.setTimeZone(TimeZone.getTimeZone("UTC"));
        return sdf.parse(val);
    }

    public static Date decodeAsn1GeneralizedTime(String hex) throws Exception {
        String val = decodeASN1String(hex);
        if (val == null) return null;

        SimpleDateFormat sdf = new SimpleDateFormat("yyyyMMddHHmmss'Z'");
        sdf.setTimeZone(TimeZone.getTimeZone("UTC"));
        return sdf.parse(val);
    }


    public static class TLV {
        public int tag;
        public int length;
        public byte[] value;

        public TLV(int tag, int length, byte[] value) {
            this.tag = tag;
            this.length = length;
            this.value = value;
        }

        public String toHex() {
            return bytesToHex(value);
        }
    }

    public static List<TLV> parseTLV(byte[] data) {
        List<TLV> list = new ArrayList<>();
        int pos = 0;

        while (pos < data.length) {
            int tag = data[pos] & 0xFF;
            pos++;

            int len = data[pos] & 0xFF;
            pos++;

            byte[] value = Arrays.copyOfRange(data, pos, pos + len);
            pos += len;

            list.add(new TLV(tag, len, value));
        }
        return list;
    }


    public static int getSW(byte[] resp) {
        if (resp.length < 2) return -1;
        int sw1 = resp[resp.length - 2] & 0xFF;
        int sw2 = resp[resp.length - 1] & 0xFF;
        return (sw1 << 8) | sw2;
    }

    public static byte[] getData(byte[] resp) {
        if (resp.length <= 2) return new byte[0];
        return Arrays.copyOfRange(resp, 0, resp.length - 2);
    }

    public static boolean isSuccess(int sw) {
        return sw == 0x9000;
    }


    public static List<TLV> parseASN1Sequence(byte[] seq) {
        int len = seq[1] & 0xFF;
        byte[] content = Arrays.copyOfRange(seq, 2, 2 + len);
        return parseTLV(content);
    }
}
