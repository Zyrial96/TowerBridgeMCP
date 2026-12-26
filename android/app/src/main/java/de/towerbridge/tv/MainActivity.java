package de.towerbridge.tv;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.media.AudioManager;
import android.os.*;
import android.view.*;
import android.widget.*;
import org.json.*;
import java.io.*;
import java.nio.charset.StandardCharsets;

public final class MainActivity extends Activity {
    private final Handler ui = new Handler(Looper.getMainLooper());
    private TextView status, route, reading, keys;
    private Button mic, buttons, stop;
    private ProgressBar bar;
    private JSONObject result;
    private JSONArray events;
    private Meter meter;
    private boolean running, armed, foreground;
    private long start, end, lastWrite;
    private int duration = 15;

    private static long now() { return SystemClock.elapsedRealtime(); }

    private TextView line(LinearLayout parent, int sp, int color, String value) {
        TextView view = new TextView(this);
        view.setTextSize(sp);
        view.setTextColor(color);
        view.setSingleLine();
        view.setText(value);
        parent.addView(view, -1, -2);
        return view;
    }

    private Button action(LinearLayout row, String text, Runnable click) {
        Button b = new Button(this);
        b.setText(text);
        b.setTextSize(18);
        b.setAllCaps(false);
        b.setBackgroundColor(0xff244057);
        b.setTextColor(Color.WHITE);
        b.setOnFocusChangeListener((view, focus) -> {
            b.setBackgroundColor(focus ? 0xff8ef2bb : 0xff244057);
            b.setTextColor(focus ? 0xff0a1a28 : Color.WHITE);
        });
        b.setOnClickListener(v -> click.run());
        row.addView(b, new LinearLayout.LayoutParams(0, -2, 1));
        return b;
    }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setGravity(Gravity.CENTER_VERTICAL);
        panel.setBackgroundColor(0xff0a1a28);
        int edge = Math.round(40 * getResources().getDisplayMetrics().density);
        panel.setPadding(edge, edge/2, edge, edge/2);
        line(panel, 22, 0xff81d7e8, "TowerBridge TV Diagnostics");
        status = line(panel, 29, Color.WHITE, "Test mit Pfeiltasten und OK auswählen");
        route = line(panel, 19, 0xff8ef2bb, "Mikrofon aus");
        bar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        bar.setMax(80);
        panel.addView(bar, -1, edge);
        reading = line(panel, 18, Color.WHITE, "Nur Messwerte bleiben lokal. Keine Audiodateien.");
        keys = line(panel, 18, 0xfff9d793, "Grüne Taste startet den Mikrofontest");
        LinearLayout row = new LinearLayout(this);
        panel.addView(row, -1, -2);
        buttons = action(row, "Tastentest", () -> prepare("button", "", 15));
        mic = action(row, "Mikrofon starten", this::confirm);
        stop = action(row, "Stopp", () -> finishTest("stopped"));
        stop.setEnabled(false);
        setContentView(panel);
        buttons.requestFocus();
        if (state == null) command(getIntent());
    }

    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        command(intent);
    }

    private void command(Intent intent) {
        String mode = intent.getStringExtra("test");
        if (!"mic".equals(mode) && !"button".equals(mode)) return;
        String id = intent.getStringExtra("runId");
        prepare(mode, id != null && id.matches("[a-zA-Z0-9_-]{1,64}") ? id : "",
            Math.max(5, Math.min(60, intent.getIntExtra("seconds", 15))));
    }

    private void put(String key, Object value) {
        try { result.put(key, value); } catch (JSONException e) { throw new IllegalStateException(e); }
    }

    private void prepare(String mode, String id, int seconds) {
        if (running || armed) finishTest("interrupted");
        duration = seconds;
        result = new JSONObject();
        events = new JSONArray();
        put("test", mode);
        put("runId", id);
        put("keys", events);
        keys.setText("Noch kein relevantes Ereignis");
        route.setText("Mikrofon aus");
        reading.setText("Nur Messwerte bleiben lokal. Keine Audiodateien.");
        if ("button".equals(mode)) {
            begin(false);
        } else {
            armed = true;
            status.setText("OK oder Grün drücken für " + duration + " s Mikrofontest");
            mic.requestFocus();
            stop.setEnabled(true);
            put("state", "armed");
            save();
            ui.postDelayed(() -> { if (armed) finishTest("expired"); }, 60000);
        }
    }

    private void confirm() {
        if (running || !foreground) return;
        if (!armed) prepare("mic", "", 15);
        if (checkSelfPermission(Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.RECORD_AUDIO}, 1);
            return;
        }
        begin(true);
    }

    @Override public void onRequestPermissionsResult(int code, String[] permissions, int[] grants) {
        super.onRequestPermissionsResult(code, permissions, grants);
        if (code != 1 || !armed) return;
        if (grants.length == 0 || grants[0] != PackageManager.PERMISSION_GRANTED) finishTest("denied");
        else status.setText("Mikrofon freigegeben. Zum Start OK drücken.");
    }

    private void begin(boolean audio) {
        ui.removeCallbacksAndMessages(null);
        running = true;
        armed = false;
        start = now();
        end = start + duration * 1000L;
        lastWrite = 0;
        put("state", "running");
        put("startedAtMs", System.currentTimeMillis());
        buttons.setEnabled(false);
        mic.setEnabled(false);
        stop.setEnabled(true);
        stop.requestFocus();
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        try {
            if (audio) {
                meter = new Meter(getSystemService(AudioManager.class), result);
                meter.start(ui);
            } else {
                put("accessibilityRequested", ButtonService.observe(this));
                reading.setText(result.optBoolean("accessibilityRequested")
                    ? "App und Bedienungshilfe" : "Nur App · Bedienungshilfe inaktiv");
            }
            tick();
        } catch (Exception e) { fail(e); }
    }

    private void fail(Exception e) {
        put("error", e.getClass().getSimpleName());
        finishTest("error");
    }

    private void tick() {
        if (!running) return;
        long remaining = end - now();
        if (remaining <= 0) { finishTest("complete"); return; }
        try {
            String prompt = "Tastentest";
            if (meter != null) {
                meter.update();
                route.setText(meter.source + " · " + meter.route);
                reading.setText(meter.reading);
                bar.setProgress(meter.level);
                prompt = meter.guidance();
            }
            status.setText(prompt + "   ·   " + ((remaining+999)/1000) + " s");
            put("elapsedMs", now()-start);
            if (now()-lastWrite >= 500) save();
            ui.postDelayed(this::tick, 70);
        } catch (Exception e) { fail(e); }
    }

    private void finishTest(String state) {
        if (!running && !armed) return;
        ui.removeCallbacksAndMessages(null);
        if (meter != null) {
            meter.close();
            meter = null;
        }
        if (ButtonService.observer == this) ButtonService.observe(null);
        put("elapsedMs", running ? now()-start : 0);
        put("state", state);
        running = armed = false;
        getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        bar.setProgress(0);
        status.setText("complete".equals(state) && "mic".equals(result.optString("test"))
            && result.optLong("samples") == 0 ? "Test beendet · Keine Audiodaten"
            : "Test beendet · " + state + " · Mikrofon aus");
        buttons.setEnabled(true);
        mic.setEnabled(true);
        stop.setEnabled(false);
        buttons.requestFocus();
        save();
    }

    private void save() {
        lastWrite = now();
        File file = new File(getFilesDir(), "result.tmp");
        try {
            byte[] data = result.toString().getBytes(StandardCharsets.UTF_8);
            if (data.length > 24000) {
                put("truncated", true);
                result.remove("initialInputs");
                result.remove("routes");
                data = result.toString().getBytes(StandardCharsets.UTF_8);
            }
            if (data.length > 24000) throw new IOException();
            try (FileOutputStream stream = new FileOutputStream(file)) { stream.write(data); }
            if (!file.renameTo(new File(getFilesDir(), "result.json"))) throw new IOException();
        } catch (IOException e) { keys.setText("Fehler beim Speichern der Messwerte"); }
    }

    void key(KeyEvent event, String origin) {
        if (!running || now() >= end || events.length() >= 32) return;
        int code = event.getKeyCode();
        if (code != KeyEvent.KEYCODE_VOICE_ASSIST && code != KeyEvent.KEYCODE_ASSIST
            && code != KeyEvent.KEYCODE_SEARCH && code != KeyEvent.KEYCODE_MUTE
            && code != KeyEvent.KEYCODE_VOLUME_MUTE && code != KeyEvent.KEYCODE_MEDIA_PLAY_PAUSE
            && (code < KeyEvent.KEYCODE_PROG_RED || code > KeyEvent.KEYCODE_PROG_BLUE)
            && code != KeyEvent.KEYCODE_UNKNOWN && code <= KeyEvent.getMaxKeyCode()) return;
        String action = event.getAction() == KeyEvent.ACTION_DOWN ? "down" : "up";
        try {
            events.put(new JSONObject().put("origin", origin).put("ms", now()-start)
                .put("device", event.getDeviceId()).put("scan", event.getScanCode())
                .put("code", code).put("action", action).put("repeat", event.getRepeatCount())
                .put("heldMs", event.getEventTime()-event.getDownTime()).put("foreground", foreground));
            keys.setText(origin + " · " + KeyEvent.keyCodeToString(code) + " (" + code + ") · " + action);
        } catch (JSONException e) { fail(e); }
    }

    @Override public boolean dispatchKeyEvent(KeyEvent event) {
        if (!running && event.getKeyCode() == KeyEvent.KEYCODE_PROG_GREEN
                && event.getAction() == KeyEvent.ACTION_DOWN && event.getRepeatCount() == 0) {
            confirm();
            return true;
        }
        key(event, "app");
        return super.dispatchKeyEvent(event);
    }

    @Override protected void onResume() { super.onResume(); foreground = true; }
    @Override protected void onPause() {
        foreground = false;
        if (meter != null) finishTest("paused");
        super.onPause();
    }
    @Override protected void onDestroy() {
        finishTest("destroyed");
        super.onDestroy();
    }
}
