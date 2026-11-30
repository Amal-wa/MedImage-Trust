package tn.medimagetrust.common.testsupport;

import jakarta.ws.rs.container.ResourceInfo;

import java.lang.reflect.Method;

/** {@link ResourceInfo} fixe : la méthode {@code methodName} (sans paramètre) de {@code type}. */
public final class FakeResourceInfo implements ResourceInfo {

    private final Class<?> type;
    private final Method method;

    public FakeResourceInfo(Class<?> type, String methodName) {
        this.type = type;
        try {
            this.method = type.getDeclaredMethod(methodName);
        } catch (NoSuchMethodException e) {
            throw new IllegalArgumentException(methodName, e);
        }
    }

    @Override
    public Method getResourceMethod() {
        return method;
    }

    @Override
    public Class<?> getResourceClass() {
        return type;
    }
}
