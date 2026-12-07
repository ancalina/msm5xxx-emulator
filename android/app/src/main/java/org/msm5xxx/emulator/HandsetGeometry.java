package org.msm5xxx.emulator;

final class HandsetGeometry {
    private HandsetGeometry() {}

    static int rowHeight(int height, int row, int minimum) {
        int remaining = Math.max(0, height - 3 * minimum);
        // Soft row has four height units; each of the five other rows has five.
        int soft = Math.min(remaining, Math.max(minimum, remaining * 4 / 29));
        if (row == 0) return soft;
        int rest = remaining - soft;
        return row * rest / 5 - (row - 1) * rest / 5;
    }

    static int keypadHeight(int available, int image, int minimum, int preferred) {
        // Three navigation rows share the two outer shortcut rows.
        int navigation = 3 * minimum;
        return Math.min(available, navigation + Math.max(6 * minimum,
                Math.min(29 * preferred / 5, available - image - navigation)));
    }
}
