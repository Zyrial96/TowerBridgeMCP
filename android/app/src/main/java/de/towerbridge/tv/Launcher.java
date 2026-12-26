package de.towerbridge.tv;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;

/** The public TV launcher never forwards test commands. */
public final class Launcher extends Activity {
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        startActivity(new Intent(this, MainActivity.class));
        finish();
    }
}
