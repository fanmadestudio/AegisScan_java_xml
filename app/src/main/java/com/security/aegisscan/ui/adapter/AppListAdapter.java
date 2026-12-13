package com.security.aegisscan.ui.adapter;

import android.content.Context;
import android.graphics.drawable.Drawable;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;

import androidx.annotation.ColorRes;
import androidx.annotation.NonNull;
import androidx.core.content.ContextCompat;
import androidx.core.graphics.drawable.DrawableCompat;
import androidx.recyclerview.widget.RecyclerView;

import com.security.aegisscan.R;
import com.security.aegisscan.data.model.RiskLevel;
import com.security.aegisscan.data.model.ScannedApp;
import com.security.aegisscan.databinding.ItemScannedAppBinding;

import java.util.ArrayList;
import java.util.List;

/**
 * RecyclerView Adapter berbasis ViewBinding untuk daftar hasil pindaian aplikasi.
 */
public class AppListAdapter extends RecyclerView.Adapter<AppListAdapter.AppViewHolder> {

    public interface OnAppClickListener {
        void onAppClick(@NonNull ScannedApp app);
    }

    private final List<ScannedApp> items = new ArrayList<>();
    private final OnAppClickListener listener;

    public AppListAdapter(@NonNull OnAppClickListener listener) {
        this.listener = listener;
    }

    public void submitList(@NonNull List<ScannedApp> newItems) {
        items.clear();
        items.addAll(newItems);
        notifyDataSetChanged();
    }

    @NonNull
    @Override
    public AppViewHolder onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
        ItemScannedAppBinding binding = ItemScannedAppBinding.inflate(
                LayoutInflater.from(parent.getContext()), parent, false
        );
        return new AppViewHolder(binding);
    }

    @Override
    public void onBindViewHolder(@NonNull AppViewHolder holder, int position) {
        holder.bind(items.get(position), listener);
    }

    @Override
    public int getItemCount() {
        return items.size();
    }

    public static void applyBadgeStyle(
            @NonNull TextView badge,
            @NonNull String text,
            @ColorRes int textColorRes,
            @ColorRes int bgColorRes
    ) {
        Context ctx = badge.getContext();
        badge.setText(text);
        badge.setTextColor(ContextCompat.getColor(ctx, textColorRes));
        Drawable bg = ContextCompat.getDrawable(ctx, R.drawable.bg_badge_pill);
        if (bg != null) {
            Drawable wrapped = DrawableCompat.wrap(bg.mutate());
            DrawableCompat.setTint(wrapped, ContextCompat.getColor(ctx, bgColorRes));
            badge.setBackground(wrapped);
        }
    }

    static class AppViewHolder extends RecyclerView.ViewHolder {
        private final ItemScannedAppBinding binding;

        AppViewHolder(@NonNull ItemScannedAppBinding binding) {
            super(binding.getRoot());
            this.binding = binding;
        }

        void bind(@NonNull final ScannedApp app, @NonNull final OnAppClickListener listener) {
            if (app.getIcon() != null) {
                binding.ivAppIcon.setImageDrawable(app.getIcon());
            } else {
                binding.ivAppIcon.setImageResource(R.drawable.ic_launcher);
            }

            binding.tvAppName.setText(app.getAppName());

            // Installer badge (Play Store vs Sideloaded)
            if (app.isSideloaded()) {
                applyBadgeStyle(binding.tvInstallerBadge, "Sideloaded",
                        R.color.color_risk_medium, R.color.color_risk_medium_bg);
            } else {
                applyBadgeStyle(binding.tvInstallerBadge, "Play Store",
                        R.color.color_risk_low, R.color.color_risk_low_bg);
            }

            // Risk level badge
            RiskLevel level = app.getRiskLevel();
            if (level == RiskLevel.HIGH) {
                applyBadgeStyle(binding.tvRiskBadge, "Risiko " + level.getLabel(),
                        R.color.color_risk_high, R.color.color_risk_high_bg);
            } else if (level == RiskLevel.MEDIUM) {
                applyBadgeStyle(binding.tvRiskBadge, "Risiko " + level.getLabel(),
                        R.color.color_risk_medium, R.color.color_risk_medium_bg);
            } else {
                applyBadgeStyle(binding.tvRiskBadge, "Risiko " + level.getLabel(),
                        R.color.color_risk_low, R.color.color_risk_low_bg);
            }

            int permCount = app.getDangerousPermissions().size();
            if (permCount == 0) {
                binding.tvPermCount.setText("Tidak ada izin berbahaya");
            } else {
                binding.tvPermCount.setText(permCount + " izin berbahaya");
            }

            binding.getRoot().setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    listener.onAppClick(app);
                }
            });
        }
    }
}
