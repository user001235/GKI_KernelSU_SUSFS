package dev.local.uidnetworkguard;

import android.app.Activity;
import android.content.Intent;
import android.provider.Settings;
import android.app.AlertDialog;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.*;
import android.widget.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;

public final class MainActivity extends Activity {
    private static final String RUN = "/data/adb/ksu/bin/busybox sh /data/adb/modules/uid_network_guard/guard.sh query-v3 ";
    private static final ExecutorService worker = Executors.newSingleThreadExecutor();
    private static final ExecutorService io = Executors.newCachedThreadPool();
    private final Map<Integer,Group> groups = new TreeMap<>();
    private final List<Group> visible = new ArrayList<>();
    private final Set<Integer> allowed = new HashSet<>();
    private final Set<String> extra = new TreeSet<>();
    private TextView status, summary;
    private EditText search;
    private Button apply, refresh, off;
    private CheckBox filter;
    private ListView list;
    private boolean busy, ready;
    private static final class Group {
        final int uid;
        final List<String> packages = new ArrayList<>();
        String title, match;
        Group(int id) { uid=id; }
    }
    private int dp(int v) { return Math.round(getResources().getDisplayMetrics().density*v); }
    private TextView label(LinearLayout parent, String text, int sp) {
        TextView t=new TextView(this); t.setTextSize(sp); t.setText(text);
        t.setPadding(0,dp(4),0,dp(4)); parent.addView(t); return t;
    }
    private Button action(LinearLayout bar,String name,Runnable run) {
        Button b=new Button(this); b.setText(name); b.setOnClickListener(v->run.run());
        bar.addView(b,new LinearLayout.LayoutParams(0,-2,1)); return b;
    }
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout root=new LinearLayout(this); root.setOrientation(LinearLayout.VERTICAL);
        root.setOnApplyWindowInsetsListener((v,insets)->{
            android.graphics.Insets b=insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
            int x=dp(16);
            v.setPadding(x+b.left,b.top+dp(8),x+b.right,b.bottom+dp(8)); return insets;
        });
        LinearLayout top=new LinearLayout(this); top.setGravity(Gravity.CENTER_VERTICAL); root.addView(top);
        TextView heading=label(top,"网络查询白名单",24);
        heading.setLayoutParams(new LinearLayout.LayoutParams(0,-2,1));
        Button vpn=new Button(this); vpn.setText("VPN 设置"); top.addView(vpn);
        vpn.setOnClickListener(v->{
            try { startActivity(new Intent(Settings.ACTION_VPN_SETTINGS)); }
            catch (RuntimeException e) { Toast.makeText(this,"请从系统设置打开 VPN",Toast.LENGTH_SHORT).show(); }
        });
        status=label(root,"",14);
        label(root,"勾选允许查询网络信息的应用。系统、管理器和 VPN 服务自动放行。相同 UID 一起生效。",14);
        search=new EditText(this); search.setSingleLine(); search.setHint("搜索应用、包名或 UID"); root.addView(search);
        filter=new CheckBox(this); filter.setText("仅看白名单"); root.addView(filter);
        summary=label(root,"",14);
        list=new ListView(this);
        list.setAdapter(adapter); root.addView(list,new LinearLayout.LayoutParams(-1,0,1));
        LinearLayout bar=new LinearLayout(this); root.addView(bar);
        refresh=action(bar,"刷新",this::load);
        off=action(bar,"全放行",()->confirm(false));
        apply=action(bar,"应用白名单",()->confirm(true));
        setContentView(root);
        filter.setOnCheckedChangeListener((v,c)->draw());
        search.addTextChangedListener(new TextWatcher() {
            public void beforeTextChanged(CharSequence s,int a,int b,int c) {}
            public void onTextChanged(CharSequence s,int a,int b,int c) { draw(); }
            public void afterTextChanged(Editable e) {}
        });
        if (android.os.Process.myUid()/100000!=0) {
            status.setText("请在手机主用户中打开此管理器"); setBusy(true); return;
        }
        load();
    }
    private final BaseAdapter adapter=new BaseAdapter() {
        public int getCount(){return visible.size();}
        public Group getItem(int i){return visible.get(i);}
        public long getItemId(int i){return getItem(i).uid;}
        public boolean hasStableIds(){return true;}
        public View getView(int i,View old,ViewGroup parent) {
            CheckBox box=old instanceof CheckBox ? (CheckBox)old : new CheckBox(MainActivity.this);
            Group g=getItem(i);
            box.setOnCheckedChangeListener(null);
            box.setPadding(dp(8),dp(10),dp(4),dp(10));
            box.setText(g.title); box.setChecked(allowed.contains(g.uid)); box.setEnabled(!busy && ready);
            box.setOnCheckedChangeListener((v,yes)->{
                if (busy || !ready) return;
                if (yes) allowed.add(g.uid); else allowed.remove(g.uid);
                if (filter.isChecked()) draw(); else updateCount();
            });
            return box;
        }
    };
    private void setBusy(boolean value) {
        busy=value; apply.setEnabled(!busy && ready); refresh.setEnabled(!busy);
        off.setEnabled(!busy); adapter.notifyDataSetChanged();
    }
    private void updateCount() {
        summary.setText("白名单 "+allowed.size()+" 组  ·  应用后限制查询 "+(groups.size()-allowed.size())+" 组 UID");
    }
    private void draw() {
        String q=search.getText().toString().trim().toLowerCase(Locale.ROOT);
        visible.clear();
        for (Group g:groups.values())
            if ((!filter.isChecked() || allowed.contains(g.uid)) && g.match.contains(q)) visible.add(g);
        visible.sort(Comparator.comparing((Group g)->allowed.contains(g.uid)).thenComparing(g->g.match));
        adapter.notifyDataSetChanged(); updateCount();
    }
    private void load() {
        ready=false; setBusy(true); status.setText("正在读取系统和第三方应用…");
        worker.execute(()->{
            try {
                String[] lines=root("list","").split("\\r?\\n");
                String[] h=lines[0].split(" ");
                if (h.length!=4 || !h[0].equals("STATE") || !h[1].matches("on|off|drift")
                    || !h[2].matches("[0-9]+") || !Policy.valid(h[3])) throw new IOException("KO 返回的状态无效");
                PackageManager pm=getPackageManager();
                Map<String,ApplicationInfo> installed=new HashMap<>();
                Set<Integer> protectedIds=new HashSet<>();
                for (ApplicationInfo a:pm.getInstalledApplications(PackageManager.MATCH_DISABLED_COMPONENTS)) {
                    installed.put(a.packageName,a);
                    if ((a.flags & (ApplicationInfo.FLAG_SYSTEM|ApplicationInfo.FLAG_UPDATED_SYSTEM_APP))!=0 ||
                        a.uid==android.os.Process.myUid()) protectedIds.add(a.uid);
                }
                Map<Integer,Group> next=new TreeMap<>();
                Set<Integer> white=new HashSet<>();
                Set<String> protectedNames=new TreeSet<>();
                for(int i=1;i<lines.length;i++) {
                    String[] t=lines[i].split(" ");
                    if(t.length!=4 || !t[0].equals("ROW") || !t[1].matches("[0-9]+") ||
                       !t[2].matches("[A-Za-z0-9_][A-Za-z0-9_.]*") || !t[3].matches("[01]"))
                        throw new IOException("应用清单格式异常");
                    int uid=Integer.parseInt(t[1]);
                    if(uid<Policy.FIRST || uid>=Policy.END) throw new IOException("UID 超出范围");
                    ApplicationInfo a=installed.get(t[2]);
                    if (a!=null && a.uid!=uid) throw new IOException("应用正在更新，请刷新");
                    if (protectedIds.contains(uid)) {
                        if (a!=null && (a.flags & (ApplicationInfo.FLAG_SYSTEM|ApplicationInfo.FLAG_UPDATED_SYSTEM_APP))!=0)
                            protectedNames.add(t[2]);
                        continue;
                    }
                    next.computeIfAbsent(uid,Group::new).packages.add(t[2]);
                    if (t[3].equals("1")) white.add(uid);
                }
                for(Group g:next.values()) {
                    Collections.sort(g.packages);
                    List<String> names=new ArrayList<>();
                    for(String p:g.packages) {
                        ApplicationInfo a=installed.get(p);
                        String n=a==null?p:String.valueOf(a.loadLabel(pm)).replace('\n',' ');
                        names.add(n.equals(p)?p:n+"  ·  "+p);
                    }
                    g.title=String.join("\n",names)+"\nUID "+g.uid+(Policy.blocked(h[3],g.uid)?"  ·  限制查询":"  ·  允许查询");
                    g.match=g.title.toLowerCase(Locale.ROOT);
                }
                int count=0;
                for(int u=Policy.FIRST;u<Policy.END;u++) if(Policy.blocked(h[3],u)) count++;
                String report=(h[1].equals("drift")?"规则状态异常，请先点全放行":(h[1].equals("on")?"白名单规则已写入":"白名单未启用"))
                    +"  ·  内核限制 "+count+" 组  ·  内核拒绝查询 "+h[2]+" 次";
                runOnUiThread(()->{
                    if(isDestroyed() || isFinishing()) return;
                    groups.clear(); groups.putAll(next); allowed.clear(); allowed.addAll(white);
                    extra.clear(); extra.addAll(protectedNames);
                    status.setText(report); ready=true; setBusy(false); draw();
                });
            } catch(Exception e) { failed(e); }
        });
    }
    private void failed(Exception e) {
        runOnUiThread(()->{
            if(isDestroyed() || isFinishing()) return;
            ready=false; setBusy(false);
            status.setText("操作失败，请检查 KSU 授权和 0.3.1 模块，再刷新。"+e.getMessage());
        });
    }
    private void confirm(boolean enable) {
        if(busy || (enable && !ready)) return;
        Set<Integer> blocked=new TreeSet<>(groups.keySet()); blocked.removeAll(allowed);
        StringBuilder input=new StringBuilder();
        if(enable) {
            input.append(Policy.encode(blocked)).append('\n');
            for(int uid:allowed) for(String p:groups.get(uid).packages) input.append("A ").append(p).append('\n');
            for(String p:extra) input.append("P ").append(p).append('\n');
        }
        String message=enable ? "将限制 "+blocked.size()+" 组第三方 UID 读取网络信息，白名单放行 "+allowed.size()+" 组。"
             +"不拦截流量或系统代理读取。部分应用可能因其他查询被拒而报错或暂停联网。重启后需再次启用。"
             : "立即解除查询限制，保留上次应用的白名单。";
        new AlertDialog.Builder(this).setTitle(enable?"启用网络查询白名单？":"全部放行？").setMessage(message)
            .setNegativeButton("取消",null).setPositiveButton(enable?"确认启用":"全放行",(d,i)->{
                setBusy(true); status.setText("正在写入并核对规则…");
                worker.execute(()->{
                    try {
                        String result=root(enable?"on":"off",input.toString()).trim();
                        if (!enable && result.equals("OK_NO_KO")) {
                            runOnUiThread(()->{
                                if (isDestroyed() || isFinishing()) return;
                                ready=false; groups.clear(); allowed.clear(); draw(); setBusy(false);
                                status.setText("框架限制已清除。KO 未加载，请检查内核和模块。");
                            });
                            return;
                        }
                        if (!result.equals("OK")) throw new IOException("写入结果异常");
                        runOnUiThread(()->{ if(!isDestroyed() && !isFinishing()) load(); });
                    } catch(Exception e){ failed(e); }
                });
            }).show();
    }
    private static String root(String command,String data) throws Exception {
        String prefix=command.equals("off")?"":"test -e /sys/module/uid_network_guard/parameters/query_mask || exit 15; ";
        Process proc=new ProcessBuilder("su","-c",prefix+RUN+command).redirectErrorStream(true).start();
        Future<String> reader=io.submit(()->{
            try (InputStream in=proc.getInputStream(); ByteArrayOutputStream bytes=new ByteArrayOutputStream()) {
                byte[] b=new byte[8192]; int n;
                while ((n=in.read(b))!=-1) {
                    if (bytes.size()+n>4194304) throw new IOException("Root 输出过大");
                    bytes.write(b,0,n);
                }
                return bytes.toString("UTF-8");
            }
        });
        Future<?> writer=io.submit(()->{
            try(OutputStream out=proc.getOutputStream()) { out.write(data.getBytes(StandardCharsets.UTF_8)); }
            return null;
        });
        try {
            if(!proc.waitFor(45,TimeUnit.SECONDS)) throw new IOException("Root 操作超时");
            String out=reader.get(5,TimeUnit.SECONDS);
            if(proc.exitValue()!=0) throw new IOException("("+proc.exitValue()+") "+out.substring(0,Math.min(180,out.length())).trim());
            writer.get(5,TimeUnit.SECONDS);
            return out;
        } finally {
            if(proc.isAlive()) proc.destroyForcibly();
            reader.cancel(true); writer.cancel(true);
        }
    }
}
