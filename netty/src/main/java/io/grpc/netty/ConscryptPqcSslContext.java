/*
 * Copyright 2026 The gRPC Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package io.grpc.netty;

import io.netty.buffer.ByteBufAllocator;
import io.netty.handler.ssl.SslContext;
import java.util.List;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSessionContext;

final class ConscryptPqcSslContext extends SslContext {
  private final SslContext delegate;

  ConscryptPqcSslContext(SslContext delegate) {
    this.delegate = delegate;
  }

  @Override
  public boolean isClient() {
    return delegate.isClient();
  }

  @Override
  public List<String> cipherSuites() {
    return delegate.cipherSuites();
  }

  @Override
  public long sessionCacheSize() {
    return delegate.sessionCacheSize();
  }

  @Override
  public long sessionTimeout() {
    return delegate.sessionTimeout();
  }

  @Override
  public SSLSessionContext sessionContext() {
    return delegate.sessionContext();
  }

  @Override
  public io.netty.handler.ssl.ApplicationProtocolNegotiator applicationProtocolNegotiator() {
    return delegate.applicationProtocolNegotiator();
  }

  private SSLEngine configureEngine(SSLEngine engine) {
    SSLParameters params = engine.getSSLParameters();
    try {
      java.lang.reflect.Method setNamedGroups = params.getClass().getMethod("setNamedGroups", String[].class);
      setNamedGroups.invoke(params, (Object) new String[] {"X25519MLKEM768"});
      engine.setSSLParameters(params);
    } catch (Exception e) {
      // Ignore or log
    }
    return engine;
  }

  @Override
  public SSLEngine newEngine(ByteBufAllocator alloc) {
    return configureEngine(delegate.newEngine(alloc));
  }

  @Override
  public SSLEngine newEngine(ByteBufAllocator alloc, String peerHost, int peerPort) {
    return configureEngine(delegate.newEngine(alloc, peerHost, peerPort));
  }
}
