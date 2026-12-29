public class ZzmarkerCheck {
    public static void main(String[] args) {
        if (2 * 3 != 6) {
            throw new AssertionError("zzmarker");
        }
    }
}
