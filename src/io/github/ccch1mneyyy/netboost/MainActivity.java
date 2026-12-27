package io.github.ccch1mneyyy.netboost;

import android.Manifest;
import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.widget.CompoundButton;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;

/**
 * Single-screen standalone Net Boost app: start/stop DNS-only VPN, run real
 * link diagnostics, speed test and show Private DNS guidance.
 */
public class MainActivity extends Activity {
    private static final int REQ_VPN = 201;
    private static final int REQ_NOTIFICATIONS = 202;

    private SharedPreferences prefs;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private ExecutorService taskPool;
    private boolean taskRunning;
    private String diagText = "";
    private String speedText = "";
    private String diagBadge = "";
    private int diagBadgeTone;
    private int statusVisualState = -1;

    private View statusDot;
    private LinearLayout statusCard;
    private TextView statusTitle;
    private TextView statusSubtitle;
    private TextView statusStats;
    private TextView mainButton;
    private TextView checkButton;
    private TextView speedButton;
    private TextView clearCacheButton;
    private TextView resultBadge;
    private TextView resultText;
    private TextView privateDnsValue;
    private TextView privateDnsWarning;
    private TextView openPrivateDnsButton;
    private Switch modeSwitch;
    private ProgressBar progress;

    private final Runnable poller = new Runnable() {
        @Override public void run() {
            updateStatus();
            handler.postDelayed(this, 1000L);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        prefs = getSharedPreferences(DnsVpnService.PREFS, MODE_PRIVATE);
        taskPool = Executors.newSingleThreadExecutor(new ThreadFactory() {
            @Override public Thread newThread(Runnable r) {
                Thread t = new Thread(r, "netboost-diag");
                t.setDaemon(true);
                return t;
            }
        });
        if (savedInstanceState != null) {
            diagText = savedInstanceState.getString("diagText", "");
            speedText = savedInstanceState.getString("speedText", "");
            diagBadge = savedInstanceState.getString("diagBadge", "");
            diagBadgeTone = savedInstanceState.getInt("diagBadgeTone", 0);
        }
        setContentView(buildUi());
        modeSwitch.setChecked(prefs.getBoolean(DnsVpnService.PREF_ENCRYPTED, false));
        wireListeners();
        renderResults();
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshPrivateDns();
        handler.removeCallbacks(poller);
        handler.post(poller);
    }

    @Override
    protected void onPause() {
        handler.removeCallbacks(poller);
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        handler.removeCallbacksAndMessages(null);
        if (taskPool != null) taskPool.shutdownNow();
        super.onDestroy();
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        outState.putString("diagText", diagText);
        outState.putString("speedText", speedText);
        outState.putString("diagBadge", diagBadge);
        outState.putInt("diagBadgeTone", diagBadgeTone);
        super.onSaveInstanceState(outState);
    }

    /* ------------------------------------------------------------ UI build */

    private int dp(float value) {
        return Math.round(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, value, getResources().getDisplayMetrics()));
    }

    private int color(int id) { return getColor(id); }

    private Typeface face(boolean bold) {
        return Typeface.create(bold ? "sans-serif-medium" : "sans-serif", bold ? Typeface.BOLD : Typeface.NORMAL);
    }

    private TextView text(String value, float sp, int textColor, boolean bold) {
        TextView v = new TextView(this);
        v.setText(value);
        v.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);
        v.setTextColor(textColor);
        v.setTypeface(face(bold));
        v.setLineSpacing(0, 1.12f);
        return v;
    }

    private GradientDrawable shape(int fill, int radiusDp, int strokeColor, int strokeDp) {
        GradientDrawable g = new GradientDrawable();
        g.setShape(GradientDrawable.RECTANGLE);
        g.setCornerRadius(dp(radiusDp));
        g.setColor(fill);
        if (strokeDp > 0 && strokeColor != 0) g.setStroke(dp(strokeDp), strokeColor);
        return g;
    }

    private Drawable ripple(int fill, int ripple, int radiusDp, int strokeColor, int strokeDp) {
        return new RippleDrawable(ColorStateList.valueOf(ripple), shape(fill, radiusDp, strokeColor, strokeDp), null);
    }

    private TextView actionButton(String label, int fill, int rippleColor, int textColor, int strokeColor, int strokeDp) {
        TextView b = text(label, 15.5f, textColor, true);
        b.setGravity(Gravity.CENTER);
        b.setSingleLine(true);
        b.setEllipsize(TextUtils.TruncateAt.END);
        b.setPadding(dp(12), dp(13), dp(12), dp(13));
        b.setBackground(ripple(fill, rippleColor, 14, strokeColor, strokeDp));
        b.setClickable(true);
        b.setFocusable(true);
        return b;
    }

    private void add(LinearLayout parent, View child, float topDp) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        if (topDp > 0) lp.topMargin = dp(topDp);
        parent.addView(child, lp);
    }

    private LinearLayout card() {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setPadding(dp(17), dp(16), dp(17), dp(16));
        c.setBackground(shape(color(R.color.card), 17, color(R.color.stroke), 1));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = dp(12);
        c.setLayoutParams(lp);
        return c;
    }

    private ScrollView buildUi() {
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(color(R.color.bg));
        scroll.setOverScrollMode(View.OVER_SCROLL_IF_CONTENT_SCROLLS);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(color(R.color.bg));
        root.setLayoutParams(new ScrollView.LayoutParams(
                ScrollView.LayoutParams.MATCH_PARENT, ScrollView.LayoutParams.WRAP_CONTENT));

        root.addView(buildHeader());

        LinearLayout body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setPadding(dp(15), dp(15), dp(15), dp(26));
        root.addView(body, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        // Status card
        statusCard = card();
        LinearLayout titleRow = new LinearLayout(this);
        titleRow.setOrientation(LinearLayout.HORIZONTAL);
        titleRow.setGravity(Gravity.CENTER_VERTICAL);
        statusDot = new View(this);
        LinearLayout.LayoutParams dotLp = new LinearLayout.LayoutParams(dp(10), dp(10));
        dotLp.rightMargin = dp(8);
        statusDot.setLayoutParams(dotLp);
        statusDot.setBackground(shape(color(R.color.muted), 5, 0, 0));
        titleRow.addView(statusDot);
        statusTitle = text("DNS 加速未开启", 19, color(R.color.text), true);
        titleRow.addView(statusTitle);
        statusCard.addView(titleRow);

        statusSubtitle = text("开启后接管系统 DNS；其他流量继续直连。", 13, color(R.color.muted), false);
        add(statusCard, statusSubtitle, 7);
        statusStats = text("仅 DNS：不会代理网页、视频或下载流量。", 12, color(R.color.muted), false);
        add(statusCard, statusStats, 4);

        mainButton = actionButton("开启 DNS 加速", color(R.color.teal), 0x40FFFFFF, Color.WHITE, 0, 0);
        add(statusCard, mainButton, 14);

        LinearLayout buttonRow = new LinearLayout(this);
        buttonRow.setOrientation(LinearLayout.HORIZONTAL);
        checkButton = actionButton("一键体检", color(R.color.card), 0x260F766E, color(R.color.teal), color(R.color.teal), 1);
        speedButton = actionButton("测速", color(R.color.card), 0x260F766E, color(R.color.teal), color(R.color.teal), 1);
        LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        blp.rightMargin = dp(5);
        buttonRow.addView(checkButton, blp);
        LinearLayout.LayoutParams blp2 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        blp2.leftMargin = dp(5);
        buttonRow.addView(speedButton, blp2);
        add(statusCard, buttonRow, 10);

        clearCacheButton = text("清空 DNS 缓存", 13, color(R.color.teal), true);
        clearCacheButton.setGravity(Gravity.CENTER);
        clearCacheButton.setPadding(0, dp(12), 0, dp(2));
        clearCacheButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { clearDnsCache(); }
        });
        clearCacheButton.setVisibility(View.GONE);
        add(statusCard, clearCacheButton, 0);

        progress = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progress.setIndeterminate(true);
        progress.setVisibility(View.GONE);
        add(statusCard, progress, 10);
        body.addView(statusCard);

        // Mode card
        LinearLayout modeCard = card();
        modeCard.addView(text("解析模式", 16, color(R.color.text), true));
        add(modeCard, text("智能：运营商/公共 DNS 与 DoH 竞速，谁快用谁，失败自动兜底。\n加密：DoH 优先，超时约 0.7 秒再回退普通 DNS。", 12.5f, color(R.color.muted), false), 6);
        LinearLayout switchRow = new LinearLayout(this);
        switchRow.setOrientation(LinearLayout.HORIZONTAL);
        switchRow.setGravity(Gravity.CENTER_VERTICAL);
        TextView switchLabel = text("优先加密 DNS（DoH）", 14.5f, color(R.color.text), true);
        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        switchRow.addView(switchLabel, slp);
        modeSwitch = new Switch(this);
        modeSwitch.setShowText(false);
        switchRow.addView(modeSwitch, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        add(modeCard, switchRow, 10);
        add(modeCard, text("DoH 首次连接需要 TLS 握手，之后会复用连接；开启 VPN 时也会预热连接。", 12, color(R.color.muted), false), 6);
        body.addView(modeCard);

        // Results card
        LinearLayout resultCard = card();
        LinearLayout resultTitleRow = new LinearLayout(this);
        resultTitleRow.setOrientation(LinearLayout.HORIZONTAL);
        resultTitleRow.setGravity(Gravity.CENTER_VERTICAL);
        TextView resultTitle = text("网络体检", 16, color(R.color.text), true);
        resultTitleRow.addView(resultTitle, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        resultBadge = text("", 11.5f, Color.WHITE, true);
        resultBadge.setPadding(dp(9), dp(3), dp(9), dp(3));
        resultBadge.setVisibility(View.GONE);
        resultTitleRow.addView(resultBadge);
        resultCard.addView(resultTitleRow);
        resultText = text("", 14, color(R.color.text), false);
        resultText.setTextIsSelectable(true);
        resultText.setLineSpacing(0, 1.22f);
        add(resultCard, resultText, 9);
        TextView resultNote = text("测速会消耗约 1.5MB 流量；体检反映当前物理链路。", 12, color(R.color.muted), false);
        add(resultCard, resultNote, 10);
        body.addView(resultCard);

        // Private DNS card
        LinearLayout dnsCard = card();
        dnsCard.addView(text("系统 Private DNS", 16, color(R.color.text), true));
        privateDnsValue = text("读取中…", 14, color(R.color.text), true);
        add(dnsCard, privateDnsValue, 6);
        add(dnsCard, text("推荐保持“自动”或“关闭”；“指定主机名”可能会绕过本应用。", 12.5f, color(R.color.muted), false), 4);
        privateDnsWarning = text("", 12.5f, color(R.color.warn), true);
        privateDnsWarning.setVisibility(View.GONE);
        add(dnsCard, privateDnsWarning, 5);
        openPrivateDnsButton = actionButton("打开 Private DNS 设置", color(R.color.card), 0x260F766E, color(R.color.teal), color(R.color.teal), 1);
        add(dnsCard, openPrivateDnsButton, 10);
        body.addView(dnsCard);

        // Info card
        LinearLayout infoCard = card();
        infoCard.addView(text("工作方式与范围", 16, color(R.color.text), true));
        TextView info = text(
                "• 通过系统 VPN 通道只接管 DNS 查询，其他 App 流量继续直连。\n" +
                "• 正在使用本应用时，系统 DNS 会指向本机虚拟 DNS；拦截到的查询由智能解析器处理。\n" +
                "• 不提升下载带宽，也不代理网页内容；测速只反映物理链路质量。\n" +
                "• 只在内存里短暂缓存解析结果，不保存上网记录。\n" +
                "• App 自带的 DoH/DoT 可能绕过本应用；系统 Private DNS 指定主机名也会绕过。",
                13, color(R.color.muted), false);
        info.setLineSpacing(0, 1.25f);
        add(infoCard, info, 8);
        body.addView(infoCard);

        TextView footer = text("Net Boost 1.0.0 · 本地 DNS 加速", 12, color(R.color.muted), false);
        footer.setGravity(Gravity.CENTER);
        add(body, footer, 4);

        scroll.addView(root);
        return scroll;
    }

    private LinearLayout buildHeader() {
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.VERTICAL);
        header.setPadding(dp(20), dp(20), dp(20), dp(22));
        GradientDrawable bg = new GradientDrawable(GradientDrawable.Orientation.TL_BR,
                new int[]{color(R.color.teal), color(R.color.teal_dark)});
        header.setBackground(bg);
        TextView eyebrow = text("NET BOOST", 11, 0xCCFFFFFF, true);
        eyebrow.setLetterSpacing(0.14f);
        header.addView(eyebrow);
        TextView title = text("网络加速器", 27, Color.WHITE, true);
        header.addView(title, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        LinearLayout.LayoutParams tlp = (LinearLayout.LayoutParams) title.getLayoutParams();
        tlp.topMargin = dp(4);
        title.setLayoutParams(tlp);
        TextView sub = text("免 Root · 只接管 DNS · 非全局 VPN", 13, 0xDDFFFFFF, false);
        header.addView(sub, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        LinearLayout.LayoutParams slp = (LinearLayout.LayoutParams) sub.getLayoutParams();
        slp.topMargin = dp(6);
        sub.setLayoutParams(slp);
        return header;
    }

    private void wireListeners() {
        mainButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (DnsVpnService.isRunning()) stopVpn();
                else requestStartVpn();
            }
        });
        checkButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { startCheck(); }
        });
        speedButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { startSpeedTest(); }
        });
        openPrivateDnsButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { openPrivateDnsSettings(); }
        });
        modeSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                prefs.edit().putBoolean(DnsVpnService.PREF_ENCRYPTED, isChecked).apply();
                if (DnsVpnService.isRunning()) {
                    Intent i = new Intent(MainActivity.this, DnsVpnService.class);
                    i.setAction(DnsVpnService.ACTION_SET_MODE);
                    i.putExtra(DnsVpnService.EXTRA_ENCRYPTED, isChecked);
                    startService(i);
                }
            }
        });
    }

    /* --------------------------------------------------------- VPN control */

    private void requestStartVpn() {
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTIFICATIONS);
            return;
        }
        proceedStartVpn();
    }

    private void proceedStartVpn() {
        Intent prepare = VpnService.prepare(this);
        if (prepare != null) {
            startActivityForResult(prepare, REQ_VPN);
        } else {
            startVpnService();
        }
    }

    private void startVpnService() {
        Intent i = new Intent(this, DnsVpnService.class);
        i.setAction(DnsVpnService.ACTION_START);
        if (Build.VERSION.SDK_INT >= 26) startForegroundService(i);
        else startService(i);
    }

    private void stopVpn() {
        Intent i = new Intent(this, DnsVpnService.class);
        i.setAction(DnsVpnService.ACTION_STOP);
        try { startService(i); } catch (Exception ignored) {}
    }

    private void clearDnsCache() {
        if (!DnsVpnService.isRunning()) return;
        Intent i = new Intent(this, DnsVpnService.class);
        i.setAction(DnsVpnService.ACTION_CLEAR_CACHE);
        try { startService(i); } catch (Exception ignored) {}
        Toast.makeText(this, "DNS 缓存已清空", Toast.LENGTH_SHORT).show();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VPN) {
            if (resultCode == RESULT_OK) startVpnService();
            else Toast.makeText(this, "未授权 VPN，无法开启 DNS 加速", Toast.LENGTH_LONG).show();
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_NOTIFICATIONS) proceedStartVpn();
    }

    private void openPrivateDnsSettings() {
        Intent i;
        if (Build.VERSION.SDK_INT >= 28) i = new Intent("android.settings.PRIVATE_DNS_SETTINGS");
        else i = new Intent(Settings.ACTION_WIRELESS_SETTINGS);
        try {
            startActivity(i);
        } catch (ActivityNotFoundException e) {
            try { startActivity(new Intent(Settings.ACTION_WIRELESS_SETTINGS)); }
            catch (Exception ignored) { Toast.makeText(this, "找不到系统网络设置", Toast.LENGTH_SHORT).show(); }
        }
    }

    /* --------------------------------------------------------- status view */

    private void updateStatus() {
        boolean running = DnsVpnService.isRunning();
        SmartResolver.Stats stats = DnsVpnService.getStatsSnapshot();
        int visual = running ? 1 : 0;
        if (visual != statusVisualState) {
            statusVisualState = visual;
            statusCard.setBackground(shape(running ? color(R.color.teal_soft) : color(R.color.card), 17,
                    running ? color(R.color.teal) : color(R.color.stroke), 1));
            GradientDrawable dot = (GradientDrawable) statusDot.getBackground();
            dot.mutate();
            dot.setColor(running ? color(R.color.teal) : color(R.color.muted));
            statusTitle.setText(running ? "DNS 加速运行中" : "DNS 加速未开启");
            statusSubtitle.setText(running
                    ? "系统 DNS 已交给本应用，其他流量继续直连。"
                    : "开启后接管系统 DNS；网页、视频和下载仍走原有网络。");
            if (running) {
                mainButton.setText("停止 DNS 加速");
                mainButton.setTextColor(color(R.color.teal));
                mainButton.setBackground(ripple(color(R.color.card), 0x260F766E, 14, color(R.color.teal), 1));
                clearCacheButton.setVisibility(View.VISIBLE);
            } else {
                mainButton.setText("开启 DNS 加速");
                mainButton.setTextColor(Color.WHITE);
                mainButton.setBackground(ripple(color(R.color.teal), 0x40FFFFFF, 14, 0, 0));
                clearCacheButton.setVisibility(View.GONE);
            }
        }
        if (running) {
            StringBuilder sb = new StringBuilder();
            boolean encrypted = (stats != null ? stats.mode == SmartResolver.MODE_ENCRYPTED
                    : prefs.getBoolean(DnsVpnService.PREF_ENCRYPTED, false));
            sb.append(encrypted ? "加密优先" : "智能 DNS");
            if (stats != null) {
                sb.append(" · 已处理 ").append(stats.queries).append(" 次");
                if (stats.cacheHits > 0) sb.append(" · 命中 ").append(stats.cacheHits).append(" 次");
                if (stats.cacheEntries > 0) sb.append(" · 缓存 ").append(stats.cacheEntries).append(" 条");
                if (stats.lastLatencyMs > 0) sb.append(" · 最近 ").append(stats.lastLatencyMs).append(" ms");
            }
            statusStats.setText(sb.toString());
        } else {
            statusStats.setText("仅 DNS：不会代理网页、视频或下载流量。");
        }
        setTaskButtonsEnabled(!taskRunning);
    }

    private void setTaskButtonsEnabled(boolean enabled) {
        checkButton.setClickable(enabled);
        checkButton.setAlpha(enabled ? 1f : 0.45f);
        speedButton.setClickable(enabled);
        speedButton.setAlpha(enabled ? 1f : 0.45f);
    }

    private void refreshPrivateDns() {
        String mode = null;
        String specifier = null;
        try {
            mode = Settings.Global.getString(getContentResolver(), "private_dns_mode");
            specifier = Settings.Global.getString(getContentResolver(), "private_dns_specifier");
        } catch (Exception ignored) {}
        if (mode == null) {
            privateDnsValue.setText("无法读取（请在系统设置中查看）");
            privateDnsWarning.setVisibility(View.GONE);
            return;
        }
        if ("off".equals(mode)) {
            privateDnsValue.setText("关闭");
            privateDnsWarning.setVisibility(View.GONE);
        } else if ("opportunistic".equals(mode)) {
            privateDnsValue.setText("自动（兼容）");
            privateDnsWarning.setVisibility(View.GONE);
        } else if ("hostname".equals(mode)) {
            String value = specifier == null || specifier.trim().length() == 0 ? "指定主机名" : "指定：" + specifier.trim();
            privateDnsValue.setText(value);
            privateDnsWarning.setText("这可能会绕过本应用的 DNS 接管，影响加密/加速效果；建议改为“自动”或“关闭”。");
            privateDnsWarning.setVisibility(View.VISIBLE);
        } else {
            privateDnsValue.setText(mode);
            privateDnsWarning.setVisibility(View.GONE);
        }
    }

    private String currentNetworkType() {
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) return "other";
            NetworkCapabilities caps = cm.getNetworkCapabilities(cm.getActiveNetwork());
            String type = transportOf(caps);
            if ("vpn".equals(type)) {
                for (Network n : cm.getAllNetworks()) {
                    NetworkCapabilities c = cm.getNetworkCapabilities(n);
                    if (c == null || c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                            || !c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue;
                    String t = transportOf(c);
                    if (!"other".equals(t)) return t;
                }
            }
            return type;
        } catch (Exception e) {
            return "other";
        }
    }

    private String transportOf(NetworkCapabilities caps) {
        if (caps == null) return "none";
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return "wifi";
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) return "cellular";
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return "vpn";
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) return "other";
        return "other";
    }

    /* --------------------------------------------------------- diagnostics */

    private void beginTask(String label) {
        taskRunning = true;
        setTaskButtonsEnabled(false);
        progress.setVisibility(View.VISIBLE);
        resultBadge.setVisibility(View.GONE);
        resultText.setText(label);
    }

    private void endTask() {
        taskRunning = false;
        setTaskButtonsEnabled(true);
        progress.setVisibility(View.GONE);
        renderResults();
    }

    private void startCheck() {
        if (taskRunning) return;
        beginTask("正在体检…");
        final String type = currentNetworkType();
        try {
            taskPool.execute(new Runnable() {
                @Override public void run() {
                    final NetDiagnostics.LinkResult link = NetDiagnostics.measureLink(type);
                    runOnUiThread(new Runnable() {
                        @Override public void run() {
                            if (isFinishing() || isDestroyed()) return;
                            diagText = formatLink(link);
                            diagBadge = badgeFor(link);
                            diagBadgeTone = badgeTone(link);
                            endTask();
                        }
                    });
                }
            });
        } catch (Exception e) {
            endTask();
        }
    }

    private void startSpeedTest() {
        if (taskRunning) return;
        beginTask("正在测速，约下载 1.5MB…");
        try {
            taskPool.execute(new Runnable() {
                @Override public void run() {
                    final NetDiagnostics.SpeedResult speed = NetDiagnostics.speedTest();
                    runOnUiThread(new Runnable() {
                        @Override public void run() {
                            if (isFinishing() || isDestroyed()) return;
                            if (speed.ok) {
                                speedText = String.format(Locale.US,
                                        "下载速度  %.1f Mbps\n来源 %s · %.1f MB · 用时 %.1f 秒",
                                        speed.mbps, sourceLabel(speed.source), speed.bytes / 1000000.0, speed.ms / 1000.0);
                            } else {
                                speedText = "测速失败：" + (speed.error == null || speed.error.length() == 0 ? "网络不可用" : speed.error);
                            }
                            endTask();
                        }
                    });
                }
            });
        } catch (Exception e) {
            endTask();
        }
    }

    private String sourceLabel(String source) {
        if ("npmmirror".equals(source)) return "npmmirror 公共源";
        if ("Cloudflare".equals(source)) return "Cloudflare 公共源";
        return source == null ? "公共源" : source;
    }

    private String formatLink(NetDiagnostics.LinkResult link) {
        StringBuilder sb = new StringBuilder();
        sb.append("延迟 ").append(ms(link.latencyMs)).append("   抖动 ").append(ms(link.jitterMs))
                .append("\n连接失败 ").append(String.format(Locale.US, "%.1f%%", link.lossPercent))
                .append("（").append(link.attempts).append(" 次探测）\n");
        sb.append("加密 DNS ").append(link.dohOk ? Math.round(link.dohMs) + " ms" : "不可用");
        if (!link.suggestions.isEmpty()) {
            sb.append("\n\n");
            for (String s : link.suggestions) {
                sb.append("• ").append(s).append("\n");
            }
        }
        return sb.toString().trim();
    }

    private String ms(double value) {
        return value < 0 ? "—" : Math.round(value) + " ms";
    }

    private String badgeFor(NetDiagnostics.LinkResult link) {
        int tone = badgeTone(link);
        return tone == 2 ? "较差" : tone == 1 ? "一般" : "良好";
    }

    private int badgeTone(NetDiagnostics.LinkResult link) {
        if (link.successes == 0) return 2;
        if (link.latencyMs >= 250 || link.jitterMs >= 80 || link.lossPercent >= 20) return 2;
        if (link.latencyMs >= 120 || link.jitterMs >= 35 || link.lossPercent >= 6
                || !link.dohOk || link.dohMs >= 500) return 1;
        return 0;
    }

    private void renderResults() {
        if (resultText == null) return;
        StringBuilder sb = new StringBuilder();
        if (diagText.length() > 0) sb.append(diagText);
        if (speedText.length() > 0) {
            if (sb.length() > 0) sb.append("\n\n");
            sb.append(speedText);
        }
        if (sb.length() == 0) {
            sb.append("点「一键体检」测延迟、抖动、丢包和加密 DNS；点「测速」测下载速度。");
        }
        resultText.setText(sb.toString());
        if (diagBadge.length() > 0) {
            resultBadge.setText(diagBadge);
            int bg;
            int fg;
            if (diagBadgeTone == 2) { bg = color(R.color.bad_soft); fg = color(R.color.bad); }
            else if (diagBadgeTone == 1) { bg = color(R.color.warn_soft); fg = color(R.color.warn); }
            else { bg = color(R.color.good_soft); fg = color(R.color.good); }
            resultBadge.setTextColor(fg);
            resultBadge.setBackground(shape(bg, 9, 0, 0));
            resultBadge.setVisibility(View.VISIBLE);
        } else {
            resultBadge.setVisibility(View.GONE);
        }
    }
}
