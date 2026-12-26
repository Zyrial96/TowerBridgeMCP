package de.towerbridge.tv;

import java.lang.ref.WeakReference;
import android.accessibilityservice.AccessibilityService;
import android.accessibilityservice.AccessibilityServiceInfo;
import android.view.KeyEvent;
import android.view.accessibility.AccessibilityEvent;

public final class ButtonService extends AccessibilityService {
    private static WeakReference<ButtonService> current = new WeakReference<>(null);
    private static WeakReference<MainActivity> observer = new WeakReference<>(null);

    @Override public void onServiceConnected() {
        current = new WeakReference<>(this);
        observe(observer.get());
    }

    static boolean observe(MainActivity activity) {
        observer = new WeakReference<>(activity);
        ButtonService service = current.get();
        if (service == null) return false;
        AccessibilityServiceInfo info = service.getServiceInfo();
        if (info == null) return false;
        if (activity != null) info.flags |= AccessibilityServiceInfo.FLAG_REQUEST_FILTER_KEY_EVENTS;
        else info.flags &= ~AccessibilityServiceInfo.FLAG_REQUEST_FILTER_KEY_EVENTS;
        service.setServiceInfo(info);
        return activity != null;
    }

    static void stopObserving(MainActivity owner) {
        if (observer.get() == owner) observe(null);
    }

    @Override protected boolean onKeyEvent(KeyEvent event) {
        MainActivity activity = observer.get();
        if (activity != null) activity.key(event, "accessibility");
        return false;
    }

    @Override public void onDestroy() {
        if (current.get() == this) current.clear();
        super.onDestroy();
    }
    @Override public void onAccessibilityEvent(AccessibilityEvent event) {}
    @Override public void onInterrupt() {}
}
