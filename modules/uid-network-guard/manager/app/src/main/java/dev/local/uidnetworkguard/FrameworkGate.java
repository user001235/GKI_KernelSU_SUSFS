package dev.local.uidnetworkguard;

import android.content.Context;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.os.Binder;
import android.os.IBinder;
import android.os.Messenger;
import android.provider.Settings;
import io.github.libxposed.api.XposedModule;
import io.github.libxposed.api.XposedInterface.ExceptionMode;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.concurrent.atomic.AtomicBoolean;

/** Deny actual active network requests for explicitly disconnected UIDs only.
 *  Does not hook network queries, capabilities, default-network listeners, or proxies. */
public final class FrameworkGate extends XposedModule {
    private final AtomicBoolean installed = new AtomicBoolean(false);
    @Override public void onSystemServerStarting(SystemServerStartingParam param) {
        attempt(param.getClassLoader());
        if (installed.get()) return;
        try {
            Class<?> serviceManager = Class.forName("com.android.server.SystemServiceManager", false, param.getClassLoader());
            Method start = serviceManager.getDeclaredMethod("startService", Class.class);
            hook(start).setExceptionMode(ExceptionMode.PROTECTIVE).intercept(chain -> {
                Object result = chain.proceed();
                try {
                    Class<?> service = (Class<?>) chain.getArg(0);
                    if (!installed.get() && service.getName().equals("com.android.server.ConnectivityServiceInitializer")) {
                        attempt(service.getClassLoader());
                    }
                } catch (Exception | LinkageError ignored) { }
                return result;
            });
        } catch (Exception | LinkageError e) {
            android.util.Log.w("UidNetworkGuard", "Optional framework gate not available", e);
        }
    }
    private void attempt(ClassLoader loader) {
        if (installed.get()) return;
        try {
            Class<?> service = Class.forName("com.android.server.ConnectivityService", false, loader);
            Method request = service.getDeclaredMethod("requestNetwork", int.class, NetworkCapabilities.class,
                int.class, Messenger.class, int.class, IBinder.class, int.class, int.class, String.class, String.class);
            if (request.getReturnType() != NetworkRequest.class) return;
            Field ctx = service.getDeclaredField("mContext");
            ctx.setAccessible(true);
            Class<?> type = Class.forName("android.net.NetworkRequest$Type", false, loader);
            Object[] types = type.getEnumConstants();
            if (types == null) return;
            int activeOrdinal = -1;
            for (Object t : types) if (((Enum<?>) t).name().equals("REQUEST")) activeOrdinal = ((Enum<?>) t).ordinal();
            if (activeOrdinal < 0 || !installed.compareAndSet(false, true)) return;
            final int active = activeOrdinal;
            try {
                hook(request).setExceptionMode(ExceptionMode.PASSTHROUGH).intercept(chain -> {
                    final int uid = Binder.getCallingUid();
                    boolean deny = false;
                    if (uid >= Policy.FIRST && uid < Policy.END && (Integer) chain.getArg(2) == active) {
                        long identity = Binder.clearCallingIdentity();
                        try {
                            Context context = (Context) ctx.get(chain.getThisObject());
                            int boot = Settings.Global.getInt(context.getContentResolver(), Settings.Global.BOOT_COUNT, -1);
                            String entry = Settings.Global.getString(context.getContentResolver(), Policy.KEY);
                            String prefix = boot + ":";
                            deny = boot >= 0 && entry != null && entry.startsWith(prefix)
                                && Policy.blocked(entry.substring(prefix.length()), uid);
                        } catch (Exception | LinkageError ignored) { }
                        finally { Binder.restoreCallingIdentity(identity); }
                    }
                    if (deny) throw new SecurityException("Network access disabled by device owner");
                    return chain.proceed();
                });
            } catch (Exception | LinkageError e) {
                installed.set(false);
                throw e;
            }
            android.util.Log.i("UidNetworkGuard", "Active request gate installed; network information remains unchanged");
        } catch (ClassNotFoundException | NoSuchMethodException | NoSuchFieldException ignored) {
            // OEM signature differs: leave framework untouched. KO remains independent.
        } catch (Exception | LinkageError e) {
            android.util.Log.w("UidNetworkGuard", "Framework gate unavailable", e);
        }
    }
}
