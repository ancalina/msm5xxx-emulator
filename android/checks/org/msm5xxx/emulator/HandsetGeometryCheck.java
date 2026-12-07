package org.msm5xxx.emulator;

public final class HandsetGeometryCheck {
    public static void main(String[] args) {
        check(1000, 500, 8, 384);
        check(831, 514, 8, 317);
        check(700, 500, 8, 256);
        check(1000, 600, 10, 400);
        check(900, 600, 10, 320);
        check(831, 514, 9, 317);
        check(200, 600, 10, 200);
    }
    private static void check(int available, int image, int rows, int expected) {
        if (HandsetGeometry.keypadHeight(available, image, rows, 32, 48) != expected)
            throw new AssertionError("keypad allocation");
    }
}
