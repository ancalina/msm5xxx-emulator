# Native split window

Keep this preparation branch unsplit until the coordinated window. Freeze
monolith edits briefly and record all branch heads. First merge/rebase the
feature work intended for the common base while it still has one C file. Apply
the preparation commit (staging, test readers and splitter) to that base.

On a clean working tree, run:

```sh
python3 dev-tools/split_native.py native/qemu/msm5xxx-poc.c
PYTHONPATH=src:tests python3 -m unittest discover -s tests -q
```

Review and commit all generated `native/qemu/msm5xxx-poc*` files together. Rebuild
Linux and Android and compare the agreed guest screenshots before landing.
In-place splitting also migrates branch-added Python harness readers to
`tests/native_source.py`. Running the command again validates the listed files and writes nothing. For
preview, use `--output <empty-directory>`; this writes only generated sources,
header and source map, so stage/build them in a complete scratch checkout.
Unknown declaration macros or top-level conditional preprocessing fail before any write;
add an explicit supported rule and test before continuing.

Re-split `land-batch`, then `desktop-ma7`, then `curitel-support`, then remaining
feature branches, using each recorded monolithic head and the same splitter
revision. The first two currently share a head; retain their independent build
proof. Apply the preparation changes while each branch is still monolithic,
run its full tests/build, and make its generated split a separate final commit.
Never merge generated split commits from independently split branches directly.

For a branch created before the split, preserve a backup ref and create a
scratch branch from the last common monolithic base. Rebase its feature commits
onto the final pre-split base, resolving ordinary feature conflicts in the
monolith. Apply the preparation changes, run the splitter, then commit the
result. The feature diff between this result and the common split base now
addresses the same owner files. Apply that diff to a branch based on the split
base (`git diff <split-base> <resplit-tip> --binary > feature.patch`, then
`git apply --3way feature.patch`), retain the original commit history on the
backup ref, and rerun tests/builds. For separate feature commits, repeat this
conversion at each monolithic feature commit and commit each resulting delta.

Every platform reaches `native/qemu/stage_qemu_source.sh`: native Linux/macOS
through `build_qemu_native.sh`, Windows through its QEMU workflow, Android
through `android/build_qemu_android.sh`, and iOS through
`ios/build_qemu_ios.sh` / `build_qemu_framework.sh`. Staging discovers split C
files, copies their header, adds Meson entries and records/checks every source
hash. Android's runtime cache already hashes all `msm5xxx-*.c` and `*.h` files.
No generated native split is committed on this preparation branch.
