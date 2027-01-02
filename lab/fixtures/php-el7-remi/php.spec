# Stand-in packages of the lab. They hold no program.
Name: php
Version: 7.2.10
Release: 1.el7.remi
Summary: Package entry for a test, without a program
License: none
%description
%{summary}.
%package common
Summary: %{summary}
%description common
%{summary}.
%package fpm
Summary: %{summary}
Requires: php-common = %{version}-%{release}
%description fpm
%{summary}.
%files common
%files fpm
