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
import com.security.aegisscan.data.model.InstallSourceType;
import com.security.aegisscan.data.model.RiskLevel;
import com.security.aegisscan.data.model.ScannedApp;
import com.security.aegisscan.databinding.ItemScannedAppBinding;

import java.util.ArrayList;
import java.util.List;

/**
 * RecyclerView Adapter berbasis ViewBinding untuk daftar hasil pindaian aplikasi v1.2.0.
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

    public static void applyInstallSourceBadge(@NonNull TextView badge, @NonNull InstallSourceType type) {
        switch (type) {
            case PLAY_STORE:
                applyBadgeStyle(badge, "Play Store", R.color.color_risk_low, R.color.color_risk_low_bg);
                break;
            case TRUSTED_STORE:
                applyBadgeStyle(badge, "Toko Resmi", R.color.color_badge_info, R.color.color_badge_info_bg);
                break;
            case OEM_VERIFIED:
                applyBadgeStyle(badge, "OEM Verified", R.color.color_badge_info, R.color.color_badge_info_bg);
                break;
            case SIDELOADED:
            default:
                applyBadgeStyle(badge, "Sideloaded", R.color.color_risk_medium, R.color.color_risk_medium_bg);
                break;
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

            // Badge sumber instalasi (Play Store / Toko Resmi / OEM Verified / Sideloaded)
            applyInstallSourceBadge(binding.tvInstallerBadge, app.getInstallSourceType());

            // Badge Whitelist atau Risiko
            if (app.isWhitelisted()) {
                applyBadgeStyle(binding.tvRiskBadge, "Whitelist",
                        R.color.color_badge_info, R.color.color_badge_info_bg);
            } else {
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
            }

            // Badge aplikasi tersembunyi (Hidden App)
            if (app.isHiddenApp()) {
                binding.tvHiddenBadge.setVisibility(View.VISIBLE);
                applyBadgeStyle(binding.tvHiddenBadge, "Tersembunyi",
                        R.color.color_risk_high, R.color.color_risk_high_bg);
            } else {
                binding.tvHiddenBadge.setVisibility(View.GONE);
            }

            int totalPerm = app.getPermissionStatuses().size();
            int grantedPerm = app.getGrantedPermissionCount();
            if (totalPerm == 0) {
                binding.tvPermCount.setText("Tidak ada izin berbahaya");
            } else {
                int inactivePerm = totalPerm - grantedPerm;
                binding.tvPermCount.setText(
                        totalPerm + " izin sensitif (" + grantedPerm + " aktif, " + inactivePerm + " belum aktif)"
                );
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
