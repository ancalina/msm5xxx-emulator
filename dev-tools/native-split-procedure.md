# Native machine layout

The machine is split per hardware block: `native/qemu/msm5xxx-poc.c` (machine
init, reset, finalize), `msm5xxx-poc-<block>.c`, the shared
`msm5xxx-poc-internal.h` and `msm5xxx-poc-source-map.json`. Owners are listed
in `native-split-owners.md`.

## Editing existing code

Edit the owning file directly. Keep the `/* split-source: ID */` and
`/* split-source-end: ID */` comments around existing definitions: tests read
the machine through `tests/native_source.py`, which rebuilds the original
declaration view from these regions and appends every definition added outside
them.

## Adding a chip-block model

Put a new block in its own `msm5xxx-poc-<block>.c` (and optional
`msm5xxx-poc-<block>.h`). Staging copies, builds and hashes every
`msm5xxx-poc-*.c/.h` file on all platforms, so no build script changes are
needed. Register the block instead of editing the machine's init, reset or
property registration:

```c
#include "msm5xxx-poc-internal.h"

static void sbi_class_init(ObjectClass *oc) { /* properties */ }
static void sbi_init(MSM5xxxPOCMachineState *s) { /* map regions, timers */ }
static void sbi_reset(MSM5xxxPOCMachineState *s) { /* register defaults */ }
static void sbi_finalize(MSM5xxxPOCMachineState *s) { /* free timers */ }

static MSM5xxxPOCBlock sbi_block = {
    .name = "sbi", .class_init = sbi_class_init,
    .init = sbi_init, .reset = sbi_reset, .finalize = sbi_finalize,
};
MSM5XXX_POC_BLOCK(sbi_block)
```

Hooks run after the machine's own init, reset and property registration, in
block-name order. Finalize hooks run before the machine frees its own resources. To pass detector results to the block, add
`src/msm5xxx_emulator/detection/devices/<domain>/block.py` with
`machine_properties(image, config)` returning `name=value` strings; the
transport appends them to the machine options without further edits. Keep block state in the block file or a structure owned by
it, so parallel block branches do not edit the shared machine state.

## Moving a branch made before the split

Convert the common ancestor and the feature tip with the splitter, then
cherry-pick the converted difference onto the split:

```sh
set -eu
export TMPDIR="$(git rev-parse --show-toplevel)/../tmp"
mkdir -p "$TMPDIR"
land=origin/dev
feature=$(git rev-parse HEAD)
base=$(git merge-base "$feature" "$land")
splitter="$(git rev-parse --show-toplevel)/dev-tools/split_native.py"
convert="$TMPDIR/convert-$feature"
git worktree add --detach "$convert" "$base"
for revision in "$base" "$feature"; do
    git -C "$convert" restore --source="$revision" --staged --worktree -- .
    python3 "$splitter" "$convert/native/qemu/msm5xxx-poc.c"
    git -C "$convert" add -A
    git -C "$convert" commit --allow-empty -m 'Convert native source layout'
done
converted=$(git -C "$convert" rev-parse HEAD)
git switch -c feature-split "$land"
git cherry-pick "$converted"
git worktree remove "$convert"
PYTHONPATH=src python3 -m unittest discover -s tests
```

Conversion changes the region IDs of edited definitions in the source map;
that is expected.
