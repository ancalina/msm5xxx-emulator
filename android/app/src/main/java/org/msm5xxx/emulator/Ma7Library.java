package org.msm5xxx.emulator;

import android.content.Context;
import android.net.Uri;
import android.system.ErrnoException;
import android.system.Os;
import org.json.JSONException;
import org.json.JSONObject;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;

/** Import bytes without executing them; only the spawned QEMU loads the engine. */
final class Ma7Library {
    private static final long LIMIT = 64L * 1024L * 1024L;
    private Ma7Library() {}

    static String importFile(Context context, Uri uri) throws IOException {
        File directory = new File(context.getNoBackupFilesDir(), "ma7").getCanonicalFile();
        if (!directory.isDirectory() && !directory.mkdirs())
            throw new IOException("MA-7 storage is unavailable");
        File temporary = File.createTempFile("import-", ".so", directory);
        try {
            try (InputStream source = context.getContentResolver().openInputStream(uri);
                 FileOutputStream output = new FileOutputStream(temporary)) {
                if (source == null) throw new IOException("Unable to open selected library");
                // Mark read-only before writing through the already-open descriptor.
                // The destination name is never overwritten while another QEMU uses it.
                try { Os.chmod(temporary.getPath(), 0400); }
                catch (ErrnoException error) { throw new IOException("Unable to protect library", error); }
                byte[] bytes = new byte[65536];
                long total = 0;
                int count;
                while ((count = source.read(bytes)) != -1) {
                    total += count;
                    if (total > LIMIT) throw new IOException("MA-7 library exceeds 64 MiB");
                    output.write(bytes, 0, count);
                }
                output.getFD().sync();
            }
            String digest;
            try {
                JSONObject verified = new JSONObject(PythonRuntime.validateMa7Library(context, temporary));
                digest = verified.getString("sha256");
                if (verified.getInt("schema") != 1 || !digest.matches("[0-9a-f]{64}"))
                    throw new JSONException("invalid validation result");
            } catch (JSONException | RuntimeException | LinkageError error) {
                throw new IOException("Select a valid aarch64 MA-7 library with all Hw_* exports", error);
            }
            File destination = new File(directory, digest + ".so");
            if (destination.exists()) {
                // Revalidate an existing content-addressed copy before reusing it.
                try {
                    String previous = new JSONObject(PythonRuntime.validateMa7Library(context, destination)).getString("sha256");
                    if (!digest.equals(previous)) throw new IOException("Stored MA-7 library was modified");
                } catch (JSONException error) { throw new IOException("Invalid stored MA-7 library", error); }
            } else if (!temporary.renameTo(destination)) {
                throw new IOException("Unable to store selected MA-7 library");
            }
            context.getSharedPreferences("launcher", Context.MODE_PRIVATE).edit()
                    .putString("ma7_import", destination.getName()).putBoolean("ma7_enabled", true).apply();
            return destination.getName();
        } finally {
            // Deletes only our temporary file, never an imported library in use.
            if (temporary.exists()) temporary.delete();
        }
    }

    static void importVoiceRom(Context context, Uri uri) throws IOException {
        File directory = new File(context.getNoBackupFilesDir(), "ma7").getCanonicalFile();
        if (!directory.isDirectory() && !directory.mkdirs()) throw new IOException("MA-7 storage is unavailable");
        File source = File.createTempFile("rom-input-", ".tmp", directory);
        File result = File.createTempFile("rom-output-", ".tmp", directory);
        try {
            try (InputStream input = context.getContentResolver().openInputStream(uri);
                 FileOutputStream output = new FileOutputStream(source)) {
                if (input == null) throw new IOException("Unable to open selected ROM");
                byte[] data = new byte[65536];
                int count;
                long size = 0;
                while ((count = input.read(data)) != -1) {
                    size += count;
                    if (size > LIMIT) throw new IOException("ROM source exceeds 64 MiB");
                    output.write(data, 0, count);
                }
            }
            String hash;
            try {
                JSONObject verified = new JSONObject(PythonRuntime.importMa5Rom(context, source, result));
                hash = verified.getString("sha256");
                if (verified.getInt("schema") != 1 || !hash.matches("[0-9a-f]{64}") || result.length() != 16384)
                    throw new JSONException("invalid ROM import result");
            } catch (JSONException | RuntimeException | LinkageError error) {
                throw new IOException("Select a raw 16 KiB MA-5 voice ROM or supported MA5 DLL", error);
            }
            File destination = new File(directory, hash + ".bin");
            if (destination.exists()) {
                // ROM data is not code; replacing the name leaves any open reader
                // of the previous inode intact while restoring validated bytes.
                if (!destination.delete()) throw new IOException("Unable to replace stored ROM");
            }
            if (!result.renameTo(destination)) throw new IOException("Unable to store voice ROM");
            context.getSharedPreferences("launcher", Context.MODE_PRIVATE).edit()
                    .putString("ma5_rom_import", destination.getName()).apply();
        } finally {
            source.delete(); result.delete();
        }
    }

    static File packaged(Context context) throws IOException {
        File file = new File(context.getApplicationInfo().nativeLibraryDir, "libM7_EmuSmw7.so").getCanonicalFile();
        return file.isFile() ? file : null;
    }

    static File selected(Context context) throws IOException {
        if (!context.getSharedPreferences("launcher", Context.MODE_PRIVATE).getBoolean("ma7_enabled", false))
            return null;
        String name = context.getSharedPreferences("launcher", Context.MODE_PRIVATE).getString("ma7_import", "");
        if (name != null && name.matches("[0-9a-f]{64}\\.so")) {
            File imported = new File(new File(context.getNoBackupFilesDir(), "ma7"), name).getCanonicalFile();
            if (imported.isFile()) return imported;
        }
        return packaged(context);
    }

    static File voiceRom(Context context) throws IOException {
        String name = context.getSharedPreferences("launcher", Context.MODE_PRIVATE).getString("ma5_rom_import", "");
        if (name == null || !name.matches("[0-9a-f]{64}\\.bin")) return null;
        File file = new File(new File(context.getNoBackupFilesDir(), "ma7"), name).getCanonicalFile();
        return file.isFile() ? file : null;
    }
}
