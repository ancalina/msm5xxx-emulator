package org.msm5xxx.emulator;

final class HandsetGeometry {
    private HandsetGeometry() {}

    static int rowHeight(int height, int row, int minimum) {
        // Soft row has four height units; each of the eight other rows has five.
        int soft = Math.min(height, Math.max(minimum, height * 4 / 44));
        if (row == 0) return soft;
        int rest = height - soft;
        return row * rest / 8 - (row - 1) * rest / 8;
    }

    static int keypadHeight(int available, int image, int minimum, int preferred) {
        return Math.min(available, Math.max(9 * minimum,
                Math.min(44 * preferred / 5, available - image)));
    }
}
