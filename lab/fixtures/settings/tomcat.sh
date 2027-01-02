#!/bin/sh
# Unpack a release of Apache Tomcat to /opt/tomcat during an image build.
#
# usage: tomcat.sh <version> <sha512 of the .tar.gz>
#
# archive.apache.org keeps every release. The digest is the one published next
# to the file, and it alone makes sure that the file is the right one: a slim
# base image has no certificates, so nobody vouches for the server. With a CA
# bundle at /run/lab/ca.crt curl trusts that one, which is what a TLS-inspecting
# proxy needs. curl reads HTTPS_PROXY by itself.
set -eu
version=$1
digest=$2
file=/tmp/tomcat.tar.gz
set -- --fail --silent --show-error --location --retry 3 -o "$file"
if [ -s /run/lab/ca.crt ]; then
    set -- "$@" --cacert /run/lab/ca.crt
elif [ ! -s /etc/ssl/certs/ca-certificates.crt ]; then
    set -- "$@" --insecure
fi
curl "$@" "https://archive.apache.org/dist/tomcat/tomcat-${version%%.*}/v$version/bin/apache-tomcat-$version.tar.gz"
echo "$digest  $file" | sha512sum -c -
mkdir -p /opt/tomcat
tar -xzf "$file" -C /opt/tomcat --strip-components=1 --no-same-owner
rm -rf "$file" /opt/tomcat/webapps
