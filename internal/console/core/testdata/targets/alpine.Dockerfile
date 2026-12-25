# Alpine with an ssh server. It is built without PAM, so an account that is
# locked with "!" cannot log in at all.
FROM alpine:3.19.1
RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    if [ -s /run/lab/ca.crt ]; then export SSL_CERT_FILE=/run/lab/ca.crt; fi \
 && apk add --no-cache openssh-server && ssh-keygen -A
CMD ["/usr/sbin/sshd", "-D", "-e"]
