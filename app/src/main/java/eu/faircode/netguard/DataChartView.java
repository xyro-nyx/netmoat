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

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.RectF;
import android.util.AttributeSet;
import android.view.View;

/**
 * Small daily bar chart: mobile data (teal) and Wi-Fi (gray) for the last days.
 */
public class DataChartView extends View {
    private static final int COLOR_MOBILE = Color.parseColor("#009688");
    private static final int COLOR_WIFI = Color.parseColor("#B0BEC5");
    private static final int COLOR_TEXT = Color.parseColor("#888888");
    private static final int COLOR_BASELINE = Color.parseColor("#33888888");

    private long[] mobile = new long[0];
    private long[] wifi = new long[0];
    private String[] labels = new String[0];

    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final RectF rect = new RectF();

    public DataChartView(Context context) {
        super(context);
        init();
    }

    public DataChartView(Context context, AttributeSet attrs) {
        super(context, attrs);
        init();
    }

    public DataChartView(Context context, AttributeSet attrs, int defStyleAttr) {
        super(context, attrs, defStyleAttr);
        init();
    }

    private void init() {
        paint.setStyle(Paint.Style.FILL);
    }

    public void setData(long[] mobile, long[] wifi, String[] labels) {
        this.mobile = (mobile == null ? new long[0] : mobile);
        this.wifi = (wifi == null ? new long[0] : wifi);
        this.labels = (labels == null ? new String[0] : labels);
        invalidate();
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);

        int n = mobile.length;
        if (n == 0)
            return;

        float density = getResources().getDisplayMetrics().density;
        float textSize = 10 * getResources().getDisplayMetrics().scaledDensity;
        float labelHeight = textSize + 8 * density;
        float padTop = 4 * density;
        float padBottom = 2 * density;

        float width = getWidth();
        float height = getHeight();
        float chartHeight = height - labelHeight - padTop - padBottom;
        if (chartHeight <= 0)
            return;

        long max = 0;
        for (int i = 0; i < n; i++) {
            max = Math.max(max, mobile[i]);
            if (i < wifi.length)
                max = Math.max(max, wifi[i]);
        }
        if (max <= 0)
            max = 1;

        paint.setColor(COLOR_BASELINE);
        float baseline = padTop + chartHeight;
        canvas.drawRect(0, baseline, width, baseline + density, paint);

        float slot = width / n;
        float barWidth = Math.max(2 * density, slot * 0.26f);
        float gap = Math.max(density, slot * 0.04f);

        paint.setTextSize(textSize);
        paint.setTextAlign(Paint.Align.CENTER);

        for (int i = 0; i < n; i++) {
            float center = slot * i + slot / 2f;

            long w = (i < wifi.length ? wifi[i] : 0);
            if (w > 0) {
                float h = chartHeight * w / max;
                rect.set(center - barWidth - gap / 2f, baseline - h,
                        center - gap / 2f, baseline);
                paint.setColor(COLOR_WIFI);
                canvas.drawRoundRect(rect, 2 * density, 2 * density, paint);
            }

            long m = mobile[i];
            if (m > 0) {
                float h = chartHeight * m / max;
                rect.set(center + gap / 2f, baseline - h,
                        center + barWidth + gap / 2f, baseline);
                paint.setColor(COLOR_MOBILE);
                canvas.drawRoundRect(rect, 2 * density, 2 * density, paint);
            }

            paint.setColor(COLOR_TEXT);
            String label = (i < labels.length && labels[i] != null ? labels[i] : "");
            canvas.drawText(label, center, height - padBottom - 2 * density, paint);
        }
    }
}
