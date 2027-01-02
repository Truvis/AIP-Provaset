# Many servers in one container, for recordings of what they say to everybody.
# Built by lab/outside/record.py and removed after it. No secret is in it, and
# it runs only in a network that the script has made for itself. The script puts
# start.sh into it.
ARG BASE
FROM ${BASE}
COPY install.sh /
RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 sh /install.sh
CMD ["sh", "/start.sh"]
