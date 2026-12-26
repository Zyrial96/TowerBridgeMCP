package de.towerbridge.tv;

import android.accessibilityservice.AccessibilityService;
import android.accessibilityservice.AccessibilityServiceInfo;
import android.view.KeyEvent;
import android.view.accessibility.AccessibilityEvent;

public final class ButtonService extends AccessibilityService {
    static ButtonService current;
    static MainActivity observer;

    @Override public void onServiceConnected() {
        current = this;
        observe(observer);
    }

    static boolean observe(MainActivity activity) {
        observer = activity;
        if (current == null) return false;
        AccessibilityServiceInfo info = current.getServiceInfo();
        if (info == null) return false;
        if (activity != null) info.flags |= AccessibilityServiceInfo.FLAG_REQUEST_FILTER_KEY_EVENTS;
        else info.flags &= ~AccessibilityServiceInfo.FLAG_REQUEST_FILTER_KEY_EVENTS;
        current.setServiceInfo(info);
        return activity != null;
    }

    @Override protected boolean onKeyEvent(KeyEvent event) {
        if (observer != null) observer.key(event, "accessibility");
        return false;
    }

    @Override public void onDestroy() {
        current = null;
        super.onDestroy();
    }
    @Override public void onAccessibilityEvent(AccessibilityEvent event) {}
    @Override public void onInterrupt() {}
}
