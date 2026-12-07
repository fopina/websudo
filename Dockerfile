FROM alpine:3.25
ARG TARGETPLATFORM
COPY $TARGETPLATFORM/websudo /usr/bin
ENTRYPOINT ["/usr/bin/websudo"]
