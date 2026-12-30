# TCP keepalive on GNU/Hurd

Hurd's `pfinet` implements `SO_KEEPALIVE` with one global policy (two hours
idle, nine probes, 75 seconds apart) and rejects the per-socket
`TCP_KEEPIDLE`, `TCP_KEEPINTVL`, and `TCP_KEEPCNT` options with
`ENOPROTOOPT`. Linux clients such as libuv/Node set those options before
connecting and treat `setsockopt` failure as a connection error.

`pkg/sentry/socket/hostinet` accepts and returns those three options on Hurd
and preserves the guest-visible values. Because pfinet cannot honor them,
hostinet additionally enforces an explicit fallback idle timeout for TCP
streams with `SO_KEEPALIVE` enabled:

```
fallback deadline = TCP_KEEPIDLE + TCP_KEEPINTVL * TCP_KEEPCNT
```

Accepted sockets inherit the listener's keepalive options, and a listener's
keepalive options are re-applied when its host socket is re-created on restore.
The deadline resets on successful reads or writes. When it expires, hostinet
shuts down the host socket and reports the socket as timed out (`ETIMEDOUT`,
with error/hangup readiness), mirroring the worst-case Linux keepalive timeout.
The host `SO_KEEPALIVE` option is still enabled, so pfinet's default probes keep
working alongside the fallback.

This is a conservative approximation, not a keepalive probe implementation: an
idle but healthy connection is also closed when the deadline passes. Long-lived
connections should use an upper-layer idle timeout or reconnect policy, and
they should not rely on keepalive alone. On Linux hosts, hostinet continues to
pass the timer options directly to the host kernel.

The Hurd unit tests in `keepalive_hurd_test.go` cover option acceptance and
validation, guest-visible get/set round trips, listener inheritance, deadline
resets on activity, timeout wakeups and error reporting, and probe latching.
