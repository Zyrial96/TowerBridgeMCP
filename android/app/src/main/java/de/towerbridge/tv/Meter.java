package de.towerbridge.tv;

import android.annotation.SuppressLint;
import android.media.*;
import android.os.Build;
import android.os.Handler;
import android.os.SystemClock;
import org.json.*;
import java.util.Arrays;
import java.util.Locale;

final class Meter {
    private final AudioManager audio;
    private final JSONObject out;
    private final JSONArray routes = new JSONArray();
    private final short[] buffer = new short[4096];
    private AudioRecord record;
    private long started, count, quietCount;
    private double energy, quietEnergy;
    private int peak, transitions;
    private String previous = "";
    String route = "Route unbekannt", reading = "Warte auf Samples";
    int level;
    boolean changed;

    Meter(AudioManager manager, JSONObject result) {
        audio = manager;
        out = result;
    }

    private static JSONObject device(AudioDeviceInfo d) throws JSONException {
        if (d == null) return new JSONObject().put("type", -1);
        String label = String.valueOf(d.getProductName());
        return new JSONObject().put("type", d.getType()).put("id", d.getId())
            .put("name", label.substring(0, Math.min(42, label.length())));
    }

    private static final int[] SOURCES = {MediaRecorder.AudioSource.MIC,
        MediaRecorder.AudioSource.VOICE_RECOGNITION, MediaRecorder.AudioSource.DEFAULT};
    private static final String[] NAMES = {"MIC", "VOICE_RECOGNITION", "DEFAULT"};
    private static final int[] RATES = {16000, 48000, 44100};
    private final JSONArray attempts = new JSONArray();
    private Handler handler;
    private long nextAttempt, firstSample = -1, silentSince;
    String source = "MIC";

    void start(Handler handler) throws JSONException {
        this.handler = handler;
        started = SystemClock.elapsedRealtime();
        out.put("routes", routes).put("attempts", attempts).put("samples", 0);
    }

    @SuppressLint("MissingPermission")
    private void open(long elapsed) throws JSONException {
        nextAttempt = elapsed + 800;
        int index = attempts.length();
        int slot = index % SOURCES.length;
        int rate = RATES[(index / SOURCES.length) % RATES.length];
        source = NAMES[slot];
        JSONObject attempt = new JSONObject().put("ms", elapsed).put("src", source).put("hz", rate);
        attempts.put(attempt);
        int mono = AudioFormat.CHANNEL_IN_MONO;
        int pcm = AudioFormat.ENCODING_PCM_16BIT;
        try {
            int min = AudioRecord.getMinBufferSize(rate, mono, pcm);
            attempt.put("min", min);
            record = new AudioRecord(SOURCES[slot], rate, mono, pcm, Math.max(min*2, 32768));
            if (record.getState() != AudioRecord.STATE_INITIALIZED) {
                attempt.put("error", "uninitialized");
                close();
                return;
            }
            if (Build.VERSION.SDK_INT >= 24) listen(handler);
            record.startRecording();
            silentSince = elapsed;
            out.put("source", source).put("sampleRate", record.getSampleRate())
                .put("channels", record.getChannelCount());
            attempt.put("opened", true);
            changed = true;
        } catch (RuntimeException e) {
            attempt.put("error", e.getClass().getSimpleName());
            close();
        }
    }

    String guidance() {
        if (record == null || firstSample < 0) return "Suche Mikrofon · Test läuft";
        return SystemClock.elapsedRealtime() - started - firstSample < 2000
            ? "Bitte kurz still sein" : "Jetzt Testsatz sprechen";
    }

    @android.annotation.TargetApi(24)
    private void listen(Handler handler) {
        record.addOnRoutingChangedListener((AudioRouting.OnRoutingChangedListener) r -> changed = true, handler);
    }

    void update() throws JSONException {
        long elapsed = SystemClock.elapsedRealtime() - started;
        JSONArray inputs = new JSONArray();
        for (AudioDeviceInfo d : audio.getDevices(AudioManager.GET_DEVICES_INPUTS))
            if (inputs.length() < 10) inputs.put(device(d));
        if (record == null && elapsed >= nextAttempt) open(elapsed);
        if (record != null && record.getRecordingState() != AudioRecord.RECORDSTATE_RECORDING) {
            attempts.getJSONObject(attempts.length()-1).put("error", "stopped");
            close();
        }
        JSONObject active = device(null);
        if (record != null) {
            try {
                active = device(record.getRoutedDevice());
                if (Build.VERSION.SDK_INT >= 29) {
                    AudioRecordingConfiguration config = record.getActiveRecordingConfiguration();
                    if (config != null) {
                        active.put("silenced", config.isClientSilenced());
                        active.put("clientSource", config.getClientAudioSource());
                    }
                }
            } catch (RuntimeException e) {
                out.put("routeError", e.getClass().getSimpleName());
            }
        }
        String signature = active.toString() + inputs;
        if (!previous.equals(signature) || changed) {
            if (!previous.isEmpty()) transitions++;
            previous = signature;
            route = active.optString("name", "Unbekannt") + " · Typ " + active.optInt("type")
                + (active.optBoolean("silenced") ? " · stummgeschaltet" : "");
            if (routes.length() < 12)
                routes.put(new JSONObject().put("ms", elapsed).put("active", active)
                    .put("inputs", inputs).put("source", source).put("samples", count));
            out.put("inputs", inputs).put("active", active).put("routeOrInputEvents", transitions);
            if (!out.has("initialInputs")) out.put("initialInputs", inputs);
            changed = false;
        }
        if (record == null) {
            route = inputs.length() + " Eingänge · Aufnahme nicht verfügbar";
            reading = "Versuch " + attempts.length() + " · Automatischer neuer Versuch";
            level = 0;
            return;
        }
        long blockEnergy = 0;
        int n = 0, blockPeak = 0;
        for (int j = 0; j < 4; j++) {
            int got = record.read(buffer, 0, buffer.length, AudioRecord.READ_NON_BLOCKING);
            if (got < 0) {
                out.put("readError", got);
                attempts.getJSONObject(attempts.length()-1).put("error", got);
                close();
                return;
            }
            if (got == 0) break;
            for (int i = 0; i < got; i++) {
                int value = buffer[i];
                blockEnergy += value * value;
                blockPeak = Math.max(blockPeak, Math.abs(value));
            }
            Arrays.fill(buffer, (short) 0);
            n += got;
        }
        if (n == 0) {
            level = 0;
            reading = "Keine neuen Samples";
            if (elapsed - silentSince >= 1600) {
                attempts.getJSONObject(attempts.length()-1).put("error", "no samples");
                close();
            }
            return;
        }
        silentSince = elapsed;
        if (firstSample < 0) {
            firstSample = elapsed;
            out.put("firstSampleMs", firstSample);
        }
        out.put("captureMs", elapsed - firstSample);
        if (elapsed - firstSample < 2000) {
            quietEnergy += blockEnergy;
            quietCount += n;
        }
        energy += blockEnergy;
        count += n;
        peak = Math.max(peak, blockPeak);
        double rms = Math.sqrt((double)blockEnergy/n);
        level = (int)Math.max(0, 80 + 20*Math.log10(Math.max(1,rms)/32768));
        out.put("samples", count).put("peak", peak).put("rms", Math.sqrt(energy/count))
            .put("allZero", peak == 0).put("lastSamplesMs", elapsed).put("baselineSamples", quietCount);
        if (quietEnergy > 0 && energy > quietEnergy && count > quietCount)
            out.put("speechWindowVsBaselineDb", 10*Math.log10((energy-quietEnergy)/(count-quietCount)
                / (quietEnergy/quietCount)));
        reading = String.format(Locale.GERMANY, "RMS %.0f   ·   Peak %d   ·   %d Samples   ·   %d Hz mono",
            rms, blockPeak, count, record.getSampleRate());
    }

    void close() {
        if (record != null) {
            try { record.stop(); } catch (IllegalStateException ignored) {}
            record.release();
            record = null;
        }
        Arrays.fill(buffer, (short) 0);
    }
}
