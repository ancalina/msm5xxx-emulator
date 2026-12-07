package org.msm5xxx.emulator;

final class HandsetGeometry {
    private HandsetGeometry() {}

    static int keypadHeight(int available, int image, int rows, int minimum, int preferred) {
        return Math.min(available, Math.max(rows * minimum,
                Math.min(rows * preferred, available - image)));
    }
}
