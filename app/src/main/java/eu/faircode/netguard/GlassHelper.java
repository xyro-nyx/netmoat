package eu.faircode.netguard;

/*
    This file is part of NetMoat.

    NetMoat is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    NetMoat is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with NetMoat.  If not, see <http://www.gnu.org/licenses/>.

    Copyright 2026 NetMoat contributors.
*/

import android.app.Activity;
import android.content.SharedPreferences;
import android.preference.PreferenceManager;
import android.view.View;

/**
 * Applies or removes the frosted-glass panel background based on the
 * {@code glass_ui} preference. Glass is ON by default; call
 * {@link #apply(Activity)} in each Activity's {@code onCreate} after
 * {@link Activity#setContentView(int)}.
 */
public final class GlassHelper {
    private GlassHelper() {
    }

    public static void apply(Activity activity) {
        applyView(activity, activity.findViewById(R.id.glass_root));
    }

    public static void applyView(Activity activity, View root) {
        if (root == null) return;
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(activity);
        boolean glass = prefs.getBoolean("glass_ui", true);
        root.setBackgroundResource(glass ? R.drawable.glass_panel : 0);
    }
}
