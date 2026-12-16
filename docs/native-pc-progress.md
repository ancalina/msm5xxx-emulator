# Native peripheral behavior progress

The workspace report records the native site inventory and launch counts. It stays outside Git because it contains firmware-derived addresses.

Timer-control and copied-handler arm writes use register offset, access width, and value. The serial-panel GPIO observer traces register transitions without the guest PC. The unused emulator-only REX idle warp and its transport setting were removed. Remaining sites need device models or concrete blockers. Tests, a native build, and runtime comparison remain pending.
