package dev.local.uidnetworkguard;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.provider.Settings;
import android.widget.*;
import android.text.Editable;
import android.text.TextWatcher;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;

public final class MainActivity extends Activity {
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final Set<Integer> marked = new TreeSet<>();
    private final TreeMap<Integer, ArrayList<String>> groups = new TreeMap<>();
    private TextView status;
    private EditText search;
    private LinearLayout rows;
    private Button apply, refresh, clear;
    private boolean ready;
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout root = new LinearLayout(this); root.setOrientation(LinearLayout.VERTICAL); root.setPadding(24, 24, 24, 24);
        status = new TextView(this); root.addView(status);
        TextView info = new TextView(this);
        info.setText("选择需要限制普通出站 IP 网络的第三方应用（同 UID 一起管理）。网络状态保持真实。规则仅本次开机有效。"); root.addView(info);
        search = new EditText(this); search.setSingleLine(); search.setHint("搜索应用 / 包名 / UID"); root.addView(search);
        LinearLayout bar = new LinearLayout(this);
        refresh = button("刷新", bar, () -> load());
        clear = button("全放行", bar, () -> { marked.clear(); draw(); confirm(); });
        apply = button("应用规则", bar, this::confirm); root.addView(bar);
        button("VPN 设置（系统始终开启 / 阻止无 VPN 连接）", root,
            () -> startActivity(new Intent(Settings.ACTION_VPN_SETTINGS)));
        ScrollView scrolling = new ScrollView(this); rows = new LinearLayout(this); rows.setOrientation(LinearLayout.VERTICAL); scrolling.addView(rows);
        root.addView(scrolling, new LinearLayout.LayoutParams(-1, 0, 1));
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            android.graphics.Insets bars = insets.getInsets(android.view.WindowInsets.Type.systemBars());
            root.setPadding(24 + bars.left, 24 + bars.top, 24 + bars.right, 24 + bars.bottom);
            return insets;
        });
        setContentView(root);
        search.addTextChangedListener(new TextWatcher() {
            public void beforeTextChanged(CharSequence s, int a, int c, int f) { }
            public void onTextChanged(CharSequence s, int a, int b, int c) { draw(); }
            public void afterTextChanged(Editable e) { }
        });
        load();
    }
    Button button(String label, LinearLayout parent, Runnable action) {
        Button b = new Button(this); b.setText(label); b.setOnClickListener(v -> action.run()); parent.addView(b); return b;
    }
    private void busy(boolean yes) { ready = !yes; apply.setEnabled(!yes); refresh.setEnabled(!yes); clear.setEnabled(!yes); }
    private void load() {
        busy(true); status.setText("检查 KO 与应用 UID…");
        worker.execute(() -> {
            try {
                PackageManager pm = getPackageManager(); TreeMap<Integer, ArrayList<String>> result = new TreeMap<>(); Set<Integer> excluded = new HashSet<>();
                for (ApplicationInfo a : pm.getInstalledApplications(0)) {
                    if (a.uid < Policy.FIRST || a.uid >= Policy.END) continue;
                    if ((a.flags & (ApplicationInfo.FLAG_SYSTEM | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0 || a.packageName.equals(getPackageName())) { excluded.add(a.uid); continue; }
                    String name = String.valueOf(a.loadLabel(pm));
                    result.computeIfAbsent(a.uid, u -> new ArrayList<>()).add(name + "  " + a.packageName);
                }
                for (int uid : excluded) result.remove(uid);
                // Do not block any registered VPN service app; avoid breaking the tunnel itself.
                Intent vpn = new Intent("android.net.VpnService");
                for (android.content.pm.ResolveInfo r : pm.queryIntentServices(vpn, 0)) {
                    if (r.serviceInfo != null && r.serviceInfo.applicationInfo != null) result.remove(r.serviceInfo.applicationInfo.uid);
                }
                String out = root("cat " + Policy.SYSFS + " && cat " + Policy.STATS);
                String[] lines = out.trim().split("\\s+");
                if (lines.length != 2 || !Policy.valid(lines[0]) || !lines[1].matches("[0-9]+")) throw new IOException("KO 输出无效");
                String mask = lines[0]; String stats = lines[1];
                runOnUiThread(() -> {
                    groups.clear(); groups.putAll(result); marked.clear();
                    for (int uid : groups.keySet()) if (Policy.blocked(mask, uid)) marked.add(uid);
                    status.setText("KO 已加载｜累计丢弃 " + stats + " 个数据包｜当前应用 " + groups.size() + " 组 UID");
                    busy(false); draw();
                });
            } catch (Exception e) { runOnUiThread(() -> { ready = false; apply.setEnabled(false); clear.setEnabled(false); refresh.setEnabled(true); status.setText("KO 未加载或 Root 访问失败：" + e.getMessage()); }); }
        });
    }
    private void draw() {
        if (rows == null) return; rows.removeAllViews(); String q = search.getText().toString().toLowerCase(Locale.ROOT);
        List<Map.Entry<Integer,ArrayList<String>>> entries = new ArrayList<>(groups.entrySet());
        entries.sort(Comparator.<Map.Entry<Integer,ArrayList<String>>,Boolean>comparing(e -> marked.contains(e.getKey())).thenComparingInt(Map.Entry::getKey));
        for (Map.Entry<Integer,ArrayList<String>> e : entries) {
            int uid = e.getKey(); String title = "UID " + uid + "\n" + String.join("\n", e.getValue());
            if (!title.toLowerCase(Locale.ROOT).contains(q)) continue;
            CheckBox check = new CheckBox(this); check.setText(title); check.setChecked(marked.contains(uid));
            check.setOnCheckedChangeListener((v, checked) -> { if (checked) marked.add(uid); else marked.remove(uid); apply.setText("应用规则 (" + marked.size() + ")"); }); rows.addView(check);
        }
        apply.setText("应用规则 (" + marked.size() + ")");
    }
    private void confirm() {
        if (!ready) return;
        Set<Integer> target = new TreeSet<>(marked);
        new AlertDialog.Builder(this).setTitle("确认网络限制")
            .setMessage("将对 " + target.size() + " 组 UID 阻止出站 IP 流量。应用会离线，VPN 状态查询不变。规则可随时清空。").setNegativeButton("取消", null)
            .setPositiveButton("应用", (d, i) -> applyMask(target)).show();
    }
    private void applyMask(Set<Integer> target) {
        String mask = Policy.encode(target); busy(true); status.setText("写入并验证网络规则…");
        worker.execute(() -> {
            try {
                String sys = Policy.SYSFS;
                String script = "set -e; old=$(cat " + sys + "); boot=$(settings get global boot_count); "
                    + "case \"$boot\" in ''|*[!0-9]*) exit 2;; esac; "
                    + "rollback() { printf '%s\\n' \"$old\" > " + sys + " || :; settings delete global " + Policy.KEY + " >/dev/null 2>&1 || :; }; "
                    + "trap rollback EXIT; printf '%s\\n' '" + mask + "' > " + sys + "; "
                    + "[ \"$(cat " + sys + ")\" = '" + mask + "' ]; "
                    + "settings put global " + Policy.KEY + " \"$boot:" + mask + "\"; "
                    + "[ \"$(settings get global " + Policy.KEY + ")\" = \"$boot:" + mask + "\" ]; trap - EXIT; printf 'OK\\n'";
                if (!root(script).trim().equals("OK")) throw new IOException("写入校验失败");
                runOnUiThread(this::load);
            } catch (Exception e) { runOnUiThread(() -> { status.setText("规则应用失败：" + e.getMessage()); busy(false); }); }
        });
    }
    private static String root(String script) throws Exception {
        Process p = new ProcessBuilder("su", "-c", script).redirectErrorStream(true).start();
        if (!p.waitFor(30, TimeUnit.SECONDS)) { p.destroyForcibly(); throw new IOException("Root 命令超时"); }
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        if (p.exitValue() != 0) throw new IOException("Root 命令失败 (" + p.exitValue() + ") " + out.trim());
        return out;
    }
    @Override protected void onDestroy() { super.onDestroy(); worker.shutdownNow(); }
}
