package tn.medimagetrust.iam.testsupport;

import tn.medimagetrust.iam.oauth.GrantTokens;

import java.util.Objects;
import java.util.Optional;

/** {@link GrantTokens} qui compte les émissions dans {@link InMemoryIamStore} (tests de contournement). */
public final class CountingGrantTokens implements GrantTokens {

    private final GrantTokens delegate;
    private final InMemoryIamStore counters;

    public CountingGrantTokens(GrantTokens delegate, InMemoryIamStore counters) {
        this.delegate = Objects.requireNonNull(delegate, "delegate");
        this.counters = Objects.requireNonNull(counters, "counters");
    }

    @Override
    public String sealCode(Code code) {
        String token = delegate.sealCode(code);
        counters.countCode();
        return token;
    }

    @Override
    public Optional<Code> openCode(String token, String clientId, String redirectUri) {
        return delegate.openCode(token, clientId, redirectUri);
    }

    @Override
    public String sealRefresh(Refresh refresh) {
        String token = delegate.sealRefresh(refresh);
        counters.countRefresh();
        return token;
    }

    @Override
    public Optional<Refresh> openRefresh(String token) {
        return delegate.openRefresh(token);
    }
}
