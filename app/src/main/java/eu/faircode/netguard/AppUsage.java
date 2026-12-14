package eu.faircode.netguard;

/*
    This file is part of NetGuard.

    NetGuard is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    NetGuard is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with NetGuard.  If not, see <http://www.gnu.org/licenses/>.

    Copyright 2015-2026 by Marcel Bokhorst (M66B)
*/

import android.graphics.drawable.Drawable;

import java.util.ArrayList;
import java.util.List;

public class AppUsage {
    public int uid;
    public String packageName;
    public String label;
    public Drawable icon;
    public boolean system;
    public boolean launchable;

    // Selected period
    public long mobile = 0;
    public long wifi = 0;
    public long mobileRx = 0;
    public long mobileTx = 0;

    // Last 7 days, for the chart and for anomaly detection
    public long mobile7 = 0;
    public long mobile7Rx = 0;
    public long mobile7Tx = 0;
    public long todayMobile = 0;
    public long prev6Mobile = 0;
    public final long[] dailyMobile = new long[7];

    public long lastUsed = 0;

    public final List<String> flags = new ArrayList<>();
    public int score = 0;

    public long total() {
        return mobile + wifi;
    }
}
