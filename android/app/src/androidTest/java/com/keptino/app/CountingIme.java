package com.keptino.app;

import android.inputmethodservice.InputMethodService;
import android.text.InputType;
import android.view.inputmethod.EditorInfo;

import java.io.FileDescriptor;
import java.io.PrintWriter;

/** Records only the number of text editor connections Keptino opens. */
public final class CountingIme extends InputMethodService {
    private int editors;

    @Override public void onStartInput(EditorInfo info, boolean restarting) {
        super.onStartInput(info, restarting);
        if ("com.keptino.app".equals(info.packageName) && info.inputType != InputType.TYPE_NULL) {
            editors++;
        }
    }

    @Override protected void dump(FileDescriptor fd, PrintWriter writer, String[] args) {
        writer.println("Keptino editors=" + editors);
    }
}
