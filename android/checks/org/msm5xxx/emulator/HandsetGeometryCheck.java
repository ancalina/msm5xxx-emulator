package org.msm5xxx.emulator;

public final class HandsetGeometryCheck {
    public static void main(String[] args) {
        check(1000, 500, 374);
        check(831, 514, 317);
        check(700, 500, 288);
        check(600, 500, 288);
        check(200, 600, 200);
    }
    private static void check(int available, int image, int expected) {
        if (HandsetGeometry.keypadHeight(available, image, 32, 48) != expected)
            throw new AssertionError("keypad allocation");
        if (expected > 288 && HandsetGeometry.rowHeight(expected, 0, 32)
                >= HandsetGeometry.rowHeight(expected, 1, 32))
            throw new AssertionError("short soft row");
        int total = 3 * 32;
        for (int row = 0; row < 6; row++) {
            int height = HandsetGeometry.rowHeight(expected, row, 32);
            if (expected >= 288 && height < 32) throw new AssertionError("minimum row");
            total += height;
        }
        if (total != expected) throw new AssertionError("row rounding");
    }
}
