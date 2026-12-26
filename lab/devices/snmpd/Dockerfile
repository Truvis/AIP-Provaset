# snmpd of Net-SNMP, http://www.net-snmp.org/. The certificate and the proxy are only for
# machines that reach the package list of Alpine through one.
FROM alpine:3.23
ARG HTTPS_PROXY
ARG HTTP_PROXY
COPY ca.cr[t] /etc/ssl/certs/ca-certificates.crt
RUN apk add --no-cache net-snmp net-snmp-tools
