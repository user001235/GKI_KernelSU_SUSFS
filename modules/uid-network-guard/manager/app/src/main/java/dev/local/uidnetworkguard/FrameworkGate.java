package dev.local.uidnetworkguard;

import android.content.Context;
import android.os.Binder;
import android.os.Bundle;
import android.provider.Settings;
import android.util.Log;
import io.github.libxposed.api.XposedModule;
import io.github.libxposed.api.XposedInterface.ExceptionMode;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.concurrent.atomic.AtomicBoolean;

/** System-server permission checks for metadata access. Active requests pass through. */
public final class FrameworkGate extends XposedModule {
    private static final String TAG="UidNetworkQuery";
    private final AtomicBoolean installed=new AtomicBoolean();

    @Override public void onSystemServerStarting(SystemServerStartingParam param) {
        ClassLoader loader=param.getClassLoader();
        attempt(loader);
        if(installed.get()) return;
        try {
            Class<?> manager=Class.forName("com.android.server.SystemServiceManager",false,loader);
            Method start=manager.getDeclaredMethod("startService",Class.class);
            hook(start).setExceptionMode(ExceptionMode.PROTECTIVE).intercept(chain->{
                Object result=chain.proceed();
                try {
                    Class<?> service=(Class<?>)chain.getArg(0);
                    if(!installed.get() && service.getName().startsWith("com.android.server.ConnectivityServiceInitializer"))
                        attempt(service.getClassLoader());
                } catch(Exception | LinkageError e) { Log.w(TAG,"Initializer unavailable",e); }
                return result;
            });
        } catch(Exception | LinkageError e){Log.w(TAG,"Cannot observe connectivity initialization",e);}
    }

    private static boolean restricted(Object service,Field ctx,int uid) {
        if(uid<Policy.FIRST || uid>=Policy.END) return false;
        long token=Binder.clearCallingIdentity();
        try {
            Context context=(Context)ctx.get(service);
            int boot=Settings.Global.getInt(context.getContentResolver(),Settings.Global.BOOT_COUNT,-1);
            String value=Settings.Global.getString(context.getContentResolver(),Policy.KEY);
            return Policy.inForce(value,boot,uid);
        } catch(Exception | LinkageError ignored) {return false;}
        finally { Binder.restoreCallingIdentity(token); }
    }

    private void attempt(ClassLoader loader) {
        if(installed.get()) return;
        try {
            Class<?> service=Class.forName("com.android.server.ConnectivityService",false,loader);
            Field ctx=service.getDeclaredField("mContext"); ctx.setAccessible(true);
            Method[] methods=service.getDeclaredMethods();
            if(!installed.compareAndSet(false,true)) return;
            int queries=0,callbacks=0;
            for(Method m:methods) {
                if(Modifier.isStatic(m.getModifiers()) || m.isSynthetic() || m.isBridge()) continue;
                try {
                    if(Modifier.isPublic(m.getModifiers()) && Policy.isQuery(m.getName()) &&
                       m.getReturnType()!=void.class) {
                        hook(m).setExceptionMode(ExceptionMode.PASSTHROUGH).intercept(chain->{
                            if(restricted(chain.getThisObject(),ctx,Binder.getCallingUid()))
                                throw new SecurityException("Network metadata access restricted by device owner");
                            return chain.proceed();
                        });
                        queries++;
                    } else if(m.getName().equals("callCallbackForRequest") && m.getReturnType()==void.class) {
                        Class<?>[] p=m.getParameterTypes();
                        if(p.length!=4 || p[1]!=int.class || p[2]!=Bundle.class || p[3]!=int.class ||
                           !p[0].getSimpleName().equals("NetworkRequestInfo")) continue;
                        Field recipient=p[0].getDeclaredField("mUid"); recipient.setAccessible(true);
                        Method request=p[0].getDeclaredMethod("getNetworkRequestForCallback"); request.setAccessible(true);
                        Field type=request.getReturnType().getDeclaredField("type"); type.setAccessible(true);
                        hook(m).setExceptionMode(ExceptionMode.PROTECTIVE).intercept(chain->{
                            // Delivery runs on a handler. The Binder caller here is not the recipient.
                            boolean deny=false;
                            try {
                                Object info=chain.getArg(0);
                                int uid=recipient.getInt(info);
                                if(uid>=Policy.FIRST && uid<Policy.END) {
                                    Object req=request.invoke(info);
                                    Object kind=req==null?null:type.get(req);
                                    deny=kind instanceof Enum && Policy.passive(((Enum<?>)kind).name())
                                            && restricted(chain.getThisObject(),ctx,uid);
                                }
                            } catch(Exception | LinkageError ignored) {}
                            if(deny) return null;
                            return chain.proceed();
                        });
                        callbacks++;
                    }
                } catch(Exception | LinkageError e) { Log.w(TAG,"Skipped "+m.getName(),e); }
            }
            if(queries==0 && callbacks==0) installed.set(false);
            Log.i(TAG,"Installed metadata checks="+queries+", passive delivery checks="+callbacks);
        } catch(ClassNotFoundException ignored) {
            // The connectivity module may have its own class loader.
        } catch(Exception | LinkageError e) { Log.w(TAG,"Metadata checks unavailable",e); }
    }
}
