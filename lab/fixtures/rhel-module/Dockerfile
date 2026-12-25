# rhel-module: Red Hat Enterprise Linux 8.10 with Node.js from the module
# stream nodejs:18.
#
# Red Hat's own image. Every package of the stream has a MODULARITYLABEL, and
# the fixed versions of the stream nodejs:20 and of packages outside of modules
# say nothing about it. nodejs is 1:18.20.8-1.module+el8.10.0+23091+f8fc3a53.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/rhel-module/Dockerfile lab/fixtures
FROM registry.access.redhat.com/ubi8/nodejs-18-minimal@sha256:47c5528b5e0d533fd723749e853ceb5464a1b444286d5efc3bacbb4326112562

ENTRYPOINT []
CMD ["sleep", "infinity"]
