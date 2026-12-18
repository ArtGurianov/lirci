ARG BASE_IMAGE
FROM ${BASE_IMAGE}
ARG DEMO_BUILD_MODE=core
RUN case "$DEMO_BUILD_MODE" in core|extra) ;; *) exit 2 ;; esac && test "$(uname -m)" = x86_64
CMD ["/bin/sh", "-ec", "test \"$(uname -m)\" = x86_64; printf '%s\\n' amd64-smoke-ok"]
