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
import android.content.res.ColorStateList;
import android.content.res.TypedArray;
import android.graphics.Color;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.BaseAdapter;
import android.widget.ImageView;
import android.widget.ProgressBar;
import android.widget.TextView;

import java.util.ArrayList;
import java.util.List;

public class AdapterData extends BaseAdapter {
    private static final int TYPE_HEADER = 0;
    private static final int TYPE_APP = 1;

    private final Context context;
    private final LayoutInflater inflater;
    private final List<Object> items = new ArrayList<>();
    private long maxTotal = 1;

    private final int colorWarning;
    private final int colorNormal;

    public AdapterData(Context context) {
        this.context = context;
        this.inflater = LayoutInflater.from(context);
        this.colorWarning = Color.parseColor("#F57C00");

        TypedArray ta = context.obtainStyledAttributes(
                new int[]{android.R.attr.textColorSecondary});
        ColorStateList csl = ta.getColorStateList(0);
        this.colorNormal = (csl == null ? Color.GRAY : csl.getDefaultColor());
        ta.recycle();
    }

    public void setItems(List<Object> items, long maxTotal) {
        this.items.clear();
        if (items != null)
            this.items.addAll(items);
        this.maxTotal = Math.max(1, maxTotal);
        notifyDataSetChanged();
    }

    @Override
    public int getCount() {
        return items.size();
    }

    @Override
    public Object getItem(int position) {
        return items.get(position);
    }

    @Override
    public long getItemId(int position) {
        return position;
    }

    @Override
    public int getViewTypeCount() {
        return 2;
    }

    @Override
    public int getItemViewType(int position) {
        return (items.get(position) instanceof AppUsage ? TYPE_APP : TYPE_HEADER);
    }

    @Override
    public View getView(int position, View convertView, ViewGroup parent) {
        Object item = items.get(position);
        if (item instanceof AppUsage)
            return getAppView((AppUsage) item, convertView, parent);
        else
            return getHeaderView((String[]) item, convertView, parent);
    }

    private View getHeaderView(String[] header, View convertView, ViewGroup parent) {
        HeaderHolder holder;
        if (convertView == null) {
            convertView = inflater.inflate(R.layout.item_data_header, parent, false);
            holder = new HeaderHolder();
            holder.tvHeader = convertView.findViewById(R.id.tvHeader);
            holder.tvSubtitle = convertView.findViewById(R.id.tvSubtitle);
            convertView.setTag(holder);
        } else
            holder = (HeaderHolder) convertView.getTag();

        holder.tvHeader.setText(header[0]);
        holder.tvSubtitle.setText(header[1]);
        holder.tvSubtitle.setVisibility(header[1] == null ? View.GONE : View.VISIBLE);
        return convertView;
    }

    private View getAppView(AppUsage app, View convertView, ViewGroup parent) {
        AppHolder holder;
        if (convertView == null) {
            convertView = inflater.inflate(R.layout.item_data, parent, false);
            holder = new AppHolder();
            holder.ivIcon = convertView.findViewById(R.id.ivIcon);
            holder.tvName = convertView.findViewById(R.id.tvName);
            holder.tvDetail = convertView.findViewById(R.id.tvDetail);
            holder.tvTotal = convertView.findViewById(R.id.tvTotal);
            holder.pbShare = convertView.findViewById(R.id.pbShare);
            convertView.setTag(holder);
        } else
            holder = (AppHolder) convertView.getTag();

        holder.tvName.setText(app.label);

        if (app.flags.isEmpty())
            holder.tvDetail.setText(context.getString(R.string.data_stat_line,
                    ActivityData.formatBytes(app.mobile), ActivityData.formatBytes(app.wifi)));
        else {
            String detail = app.flags.get(0);
            if (app.flags.size() > 1)
                detail += " (+" + (app.flags.size() - 1) + ")";
            holder.tvDetail.setText(detail);
        }

        holder.tvTotal.setText(ActivityData.formatBytes(app.total()));
        holder.pbShare.setProgress((int) Math.min(1000, 1000L * app.total() / maxTotal));

        if (app.icon != null) {
            holder.ivIcon.setImageDrawable(app.icon);
            holder.ivIcon.clearColorFilter();
        } else
            holder.ivIcon.setImageResource(android.R.drawable.sym_def_app_icon);

        if (app.score >= 2) {
            holder.ivIcon.setColorFilter(colorWarning);
            holder.tvDetail.setTextColor(colorWarning);
        } else
            holder.tvDetail.setTextColor(colorNormal);

        return convertView;
    }

    private static class HeaderHolder {
        TextView tvHeader;
        TextView tvSubtitle;
    }

    private static class AppHolder {
        ImageView ivIcon;
        TextView tvName;
        TextView tvDetail;
        TextView tvTotal;
        ProgressBar pbShare;
    }
}
