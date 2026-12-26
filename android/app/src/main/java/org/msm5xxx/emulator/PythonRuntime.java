package org.msm5xxx.emulator;

import android.content.Context;
import android.system.ErrnoException;
import android.system.Os;
import android.util.Log;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.File;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.concurrent.locks.ReentrantLock;

/** Official CPython asset layout and the one detector JSON seam. */
final class PythonRuntime {
    // Lifecycle holds both the class monitor and this gate. Keys never take
    // the frame/status monitor; a stop/start still waits for an in-flight edge.
    private static final ReentrantLock KEY_GATE = new ReentrantLock(true);
    private static final ReentrantLock AUDIO_GATE = new ReentrantLock(true);
    private static File home;

    static {
        System.loadLibrary("msm5xxx_python");
    }

    private PythonRuntime() {}

    static synchronized String probe(Context context) throws IOException {
        File pythonHome = prepare(context);
        File state = new File(context.getNoBackupFilesDir(), "backend-state");
        if (!state.isDirectory() && !state.mkdirs()) {
            throw new IOException("state directory unavailable");
        }
        try {
            Os.setenv("TMPDIR", context.getCacheDir().getPath(), true);
        } catch (ErrnoException error) {
            throw new IOException("temporary directory unavailable", error);
        }
        return nativeProbe(pythonHome.getPath(),
                context.getApplicationInfo().nativeLibraryDir, state.getPath());
    }

    static synchronized String detect(Context context, File firmware)
            throws IOException {
        if (home == null) {
            probe(context);
        }
        return nativeDetect(firmware.getPath());
    }

    static synchronized String describeLibrary(Context context, File firmware, String name)
            throws IOException {
        if (home == null) probe(context);
        try {
            JSONObject request = new JSONObject().put("path", firmware.getPath())
                    .put("cache", new File(context.getFilesDir(), "library-cache.json").getPath())
                    .put("name", name);
            return nativeDetect("library-v1:" + LibraryPolicy.asciiJson(request.toString()));
        } catch (JSONException error) {
            throw new IOException("invalid library request", error);
        }
    }

    static synchronized String validateMa7Library(Context context, File library) throws IOException {
        if (home == null) probe(context);
        try {
            JSONObject request = new JSONObject().put("path", library.getPath());
            return nativeDetect("ma7-validate-v1:" + LibraryPolicy.asciiJson(request.toString()));
        } catch (JSONException error) {
            throw new IOException("invalid MA-7 validation request", error);
        }
    }

    static synchronized String importMa5Rom(Context context, File input, File output) throws IOException {
        if (home == null) probe(context);
        try {
            JSONObject request = new JSONObject().put("path", input.getPath()).put("destination", output.getPath());
            return nativeDetect("ma7-rom-v1:" + LibraryPolicy.asciiJson(request.toString()));
        } catch (JSONException error) {
            throw new IOException("invalid MA-5 voice ROM request", error);
        }
    }

    static synchronized long librarySizeLimit(Context context, String name) throws IOException {
        if (home == null) probe(context);
        try {
            JSONObject request = new JSONObject().put("limit_name", name);
            return new JSONObject(nativeDetect("library-v1:" + LibraryPolicy.asciiJson(request.toString()))).getLong("limit");
        } catch (JSONException error) {
            throw new IOException("invalid library size", error);
        }
    }

    static synchronized String start(Context context, File firmware, File qemu,
                                     File stateDirectory, String profileJson,
                                     boolean experimentalRex, boolean virtualNetwork,
                        boolean networkHostTime, Double networkStartTime)
            throws IOException {
        KEY_GATE.lock();
        AUDIO_GATE.lock();
        try {
            if (home == null) {
                probe(context);
            }
            try {
                JSONObject request = new JSONObject()
                        .put("firmware", firmware.getPath())
                        .put("profile", new JSONObject(profileJson))
                        .put("qemu", qemu.getPath())
                        .put("state", stateDirectory == null
                                ? JSONObject.NULL : stateDirectory.getPath())
                        .put("experimental_rex", experimentalRex)
                        .put("virtual_network", virtualNetwork)
                        .put("battery_level", context.getSharedPreferences("launcher", Context.MODE_PRIVATE).getInt("battery_level", -1))
                        .put("network_host_time", networkHostTime)
                        .put("network_start_time", networkStartTime == null ? JSONObject.NULL : networkStartTime);
                android.content.SharedPreferences networkPreferences = context.getSharedPreferences("launcher", Context.MODE_PRIVATE);
                request.put("uim_card_present", networkPreferences.getBoolean("uim_card_present", true));
                JSONObject uim = new JSONObject();
                for (String key : new String[] { "uim_mdn", "uim_imsi", "uim_min", "uim_pin", "uim_phonebook", "uim_sms" }) {
                    String fallback = key.equals("uim_imsi") ? "000000000000000" : key.equals("uim_mdn") || key.equals("uim_min") ? "0000000000" : "";
                    uim.put(key, networkPreferences.getString(key, fallback));
                }
                uim.put("uim_sid", networkPreferences.getInt("uim_sid", 0));
                uim.put("uim_nid", networkPreferences.getInt("uim_nid", 0));
                request.put("uim_profile", uim);
                JSONObject networkControls = new JSONObject();
                for (String key : new String[] { "network_signal", "network_sid", "network_nid", "network_timezone" }) {
                    int fallback = key.equals("network_signal") ? 100 : key.equals("network_timezone") ? -33 : -1;
                    networkControls.put(key, networkPreferences.getInt(key, fallback));
                }
                request.put("network_controls", networkControls);
                String identity = new JSONObject(profileJson).getJSONObject("firmware").getString("sha256");
                String edits = context.getSharedPreferences("detailed-settings", Context.MODE_PRIVATE)
                        .getString(identity, "{}");
                request.put("settings", new JSONObject(edits));
                File ma7 = Ma7Library.selected(context);
                if (ma7 != null) {
                    JSONObject audio = new JSONObject().put("ma7", ma7.getPath());
                    File packaged = Ma7Library.packaged(context);
                    if (packaged != null && !packaged.equals(ma7)) audio.put("ma7_fallback", packaged.getPath());
                    File rom = Ma7Library.voiceRom(context);
                    if (rom != null) audio.put("ma5_rom", rom.getPath());
                    request.put("ma_hw_backend", audio);
                }
                File external = context.getExternalFilesDir(null);
                if (external != null && new File(external, "autorun").isFile()) {
                    request.put("session_log", new File(external, "session.log").getPath());
                }
                return nativeStart(request.toString());
            } catch (JSONException error) {
                throw new IOException("session request is invalid", error);
            }
        } finally {
            AUDIO_GATE.unlock();
            KEY_GATE.unlock();
        }
    }

    static synchronized byte[] frame() {
        return nativeFrame();
    }

    static synchronized byte[] secondaryFrame() {
        return nativeSecondaryFrame();
    }

    static synchronized String fold(boolean opened) throws IOException {
        try {
            return nativeFold(new JSONObject().put("open", opened).toString());
        } catch (JSONException error) {
            throw new IOException("fold request is invalid", error);
        }
    }

    static synchronized String refreshNetworkTime(boolean hostTime, Double startTime) throws IOException {
        try {
            return nativeNetworkTime(new JSONObject().put("host_time", hostTime)
                    .put("start_time", startTime == null ? JSONObject.NULL : startTime)
                    .put("refresh", true).toString());
        } catch (JSONException error) {
            throw new IOException("network time request is invalid", error);
        }
    }

    static synchronized void setBatteryLevel(int level) throws IOException {
        if (level < -1 || level > 100) throw new IOException("invalid battery level");
        if (home == null) return;
        nativeBattery("{\"level\":" + level + "}");
    }

    static byte[] audio() {
        AUDIO_GATE.lock();
        try {
            return nativeAudio();
        } finally {
            AUDIO_GATE.unlock();
        }
    }

    static synchronized void backgroundPause(boolean paused) throws IOException {
        try {
            JSONObject result = new JSONObject(nativeBackgroundPause(
                    new JSONObject().put("paused", paused).toString()));
            if (result.getInt("schema") != 1 || result.getBoolean("paused") != paused)
                throw new JSONException("pause rejected");
        } catch (JSONException | RuntimeException error) {
            throw new IOException("Unable to change background state", error);
        }
    }

    static synchronized String status() {
        return nativeStatus();
    }

    static String key(int bit, Integer eventCode, boolean pressed)
            throws IOException {
        long requested = System.nanoTime();
        KEY_GATE.lock();
        long entered = System.nanoTime();
        try {
            Log.i("MSM5xxxInput", "monitor_entry_ns=" + entered
                    + " monitor_wait_us=" + (entered - requested) / 1000
                    + " bit=" + bit + " pressed=" + pressed);
            JSONObject request = new JSONObject()
                    .put("bit", bit)
                    .put("event_code", eventCode == null
                            ? JSONObject.NULL : eventCode)
                    .put("pressed", pressed);
            return nativeKey(request.toString());
        } catch (JSONException error) {
            throw new IOException("input request is invalid", error);
        } finally {
            KEY_GATE.unlock();
        }
    }

    static String canKey(int bit, Integer eventCode)
            throws IOException {
        KEY_GATE.lock();
        try {
            JSONObject request = new JSONObject()
                    .put("bit", bit)
                    .put("event_code", eventCode == null
                            ? JSONObject.NULL : eventCode);
            return nativeCanKey(request.toString());
        } catch (JSONException error) {
            throw new IOException("input query is invalid", error);
        } finally {
            KEY_GATE.unlock();
        }
    }

    static synchronized void stop() {
        KEY_GATE.lock();
        AUDIO_GATE.lock();
        try {
            nativeStop();
        } finally {
            AUDIO_GATE.unlock();
            KEY_GATE.unlock();
        }
    }

    private static File prepare(Context context) throws IOException {
        if (home != null) {
            return home;
        }
        File target = new File(context.getFilesDir(), "python");
        deleteTree(target);
        extract(context, "python", context.getFilesDir());
        File cwd = new File(target, "cwd");
        if (!cwd.isDirectory() && !cwd.mkdirs()) {
            throw new IOException("runtime working directory unavailable");
        }
        home = target;
        return target;
    }

    private static void extract(Context context, String path, File targetRoot)
            throws IOException {
        String[] names = context.getAssets().list(path);
        if (names == null) {
            throw new IOException("runtime asset unavailable");
        }
        File directory = new File(targetRoot, path);
        if (!directory.isDirectory() && !directory.mkdirs()) {
            throw new IOException("runtime directory unavailable");
        }
        for (String name : names) {
            String child = path + "/" + name;
            try (InputStream input = context.getAssets().open(child)) {
                String outputName = name.endsWith("-")
                        ? name.substring(0, name.length() - 1) : name;
                File outputFile = new File(directory, outputName);
                try (FileOutputStream output = new FileOutputStream(outputFile)) {
                    byte[] buffer = new byte[64 * 1024];
                    int read;
                    while ((read = input.read(buffer)) != -1) {
                        output.write(buffer, 0, read);
                    }
                }
            } catch (FileNotFoundException directoryEntry) {
                extract(context, child, targetRoot);
            }
        }
    }

    private static void deleteTree(File file) throws IOException {
        if (!file.exists()) {
            return;
        }
        File[] children = file.listFiles();
        if (children != null) {
            for (File child : children) {
                deleteTree(child);
            }
        }
        if (!file.delete()) {
            throw new IOException("stale runtime could not be replaced");
        }
    }

    private static native String nativeProbe(String home, String nativeDirectory,
                                             String stateDirectory);
    private static native String nativeDetect(String firmware);
    private static native String nativeStart(String request);
    private static native byte[] nativeFrame();
    private static native byte[] nativeAudio();
    private static native byte[] nativeSecondaryFrame();
    private static native String nativeFold(String request);
    private static native String nativeNetworkTime(String request);
    private static native String nativeBattery(String request);
    private static native String nativeStatus();
    private static native String nativeBackgroundPause(String request);
    private static native String nativeCanKey(String request);
    private static native String nativeKey(String request);
    static String matrix(String request) { return nativeMatrix(request); }
    private static native String nativeMatrix(String request);
    private static native String nativeStop();
}
