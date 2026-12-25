package vercmp

import (
	"errors"
	"strings"
	"testing"

	"provaset/internal/model"
)

// Where the examples come from.
const (
	srcPolicy   = "Debian Policy 5.6.12 Version"
	srcEpoch    = "Debian Policy 5.6.12.1 Epochs should be used sparingly"
	srcConv     = "Debian Policy 5.6.12.2 Special version conventions"
	srcRPM      = "rpm-version(7)"
	srcRPMBugs  = "rpm-version(7) BUGS"
	srcAPK      = "apk-package(5) version"
	srcAPKBUILD = "APKBUILD(5) pkgver"
	srcDistro   = "distribution practice, checked with the native tool"
	srcGeneric  = "generic.go rule"
)

type versionCase struct {
	scheme string
	a, b   string
	want   int
	src    string
	// apk3 marks an apk case where apk-tools 2.14 gives a different answer
	// or rejects the version. See the note in apk.go.
	apk3 bool
}

// cases is the table of published examples. Every deb, rpm and apk row was
// checked against the native tool (dpkg 1.22.6, rpm 4.18.2, apk-tools 3.0.15
// and, unless apk3 is set, apk-tools 2.14.15) with TestOracleTable.
var cases = []versionCase{
	// ---- deb: the algorithm text of Policy 5.6.12 ----
	// "the following parts are in sorted order from earliest to latest:
	// ~~, ~~a, ~, the empty part, a"
	{scheme: "deb", a: "1.0~~", b: "1.0~~a", want: -1, src: srcPolicy},
	{scheme: "deb", a: "1.0~~a", b: "1.0~", want: -1, src: srcPolicy},
	{scheme: "deb", a: "1.0~", b: "1.0", want: -1, src: srcPolicy},
	{scheme: "deb", a: "1.0", b: "1.0a", want: -1, src: srcPolicy},
	{scheme: "deb", a: "1.0~~", b: "1.0a", want: -1, src: srcPolicy},
	// "1.0~beta1~svn1245 sorts earlier than 1.0~beta1, which sorts earlier
	// than 1.0"
	{scheme: "deb", a: "1.0~beta1~svn1245", b: "1.0~beta1", want: -1, src: srcPolicy},
	{scheme: "deb", a: "1.0~beta1", b: "1.0", want: -1, src: srcPolicy},
	{scheme: "deb", a: "1.0~beta1~svn1245", b: "1.0", want: -1, src: srcPolicy},
	// "epoch ... may be omitted, in which case zero is assumed"
	{scheme: "deb", a: "0:1.0-1", b: "1.0-1", want: 0, src: srcPolicy},
	// "first the epoch of each are compared"
	{scheme: "deb", a: "1:1.0-1", b: "2.0-1", want: 1, src: srcPolicy},
	{scheme: "deb", a: "1:0.9", b: "9.9", want: 1, src: srcPolicy},
	{scheme: "deb", a: "2:1.0", b: "10:0.1", want: -1, src: srcPolicy},
	{scheme: "deb", a: "1:1.2.3-1", b: "1:1.2.3-2", want: -1, src: srcPolicy},
	// "The absence of a debian_revision is equivalent to a debian_revision
	// of 0"
	{scheme: "deb", a: "1.0", b: "1.0-0", want: 0, src: srcPolicy},
	{scheme: "deb", a: "1.0", b: "1.0-1", want: -1, src: srcPolicy},
	{scheme: "deb", a: "1.0-0", b: "1.0-0a", want: -1, src: srcPolicy},
	// "break the version number apart at the last hyphen"
	{scheme: "deb", a: "1.0-1-2", b: "1.0-1", want: 1, src: srcPolicy},
	{scheme: "deb", a: "1.0-1-2", b: "1.0-1-10", want: -1, src: srcPolicy},
	// "The numerical values of these two parts are compared"
	{scheme: "deb", a: "1.9", b: "1.10", want: -1, src: srcPolicy},
	{scheme: "deb", a: "1.09", b: "1.9", want: 0, src: srcPolicy},
	{scheme: "deb", a: "1.0-9", b: "1.0-10", want: -1, src: srcPolicy},
	{scheme: "deb", a: "1.0.20240101123456789012345", b: "1.0.20240101123456789012346", want: -1, src: srcPolicy},
	// "all the letters sort earlier than all the non-letters"
	{scheme: "deb", a: "1.0a", b: "1.0+a", want: -1, src: srcPolicy},
	{scheme: "deb", a: "1.0alpha", b: "1.0.1", want: -1, src: srcPolicy},
	{scheme: "deb", a: "1.0z", b: "1.0+", want: -1, src: srcPolicy},
	{scheme: "deb", a: "1.0A", b: "1.0a", want: -1, src: srcPolicy},
	// "an empty string ... counts as zero"
	{scheme: "deb", a: "1.0", b: "1.0.0", want: -1, src: srcPolicy},
	{scheme: "deb", a: "1", b: "1.0", want: -1, src: srcPolicy},
	// 5.6.12.1: "if you uploaded 2.3-3 and now you need to go backwards to
	// upstream 2.2, call your reverting upload something like
	// 2.3+really2.2-1. Eventually, when we upload upstream 2.4, the +really
	// part can go away."
	{scheme: "deb", a: "2.3-3", b: "2.3+really2.2-1", want: -1, src: srcEpoch},
	{scheme: "deb", a: "2.3+really2.2-1", b: "2.4-1", want: -1, src: srcEpoch},
	// 5.6.12.2: non-maintainer uploads
	{scheme: "deb", a: "1.0-1", b: "1.0-1.1", want: -1, src: srcConv},
	{scheme: "deb", a: "1.0-1.1", b: "1.0-2", want: -1, src: srcConv},
	{scheme: "deb", a: "1.0", b: "1.0+nmu1", want: -1, src: srcConv},
	{scheme: "deb", a: "1.0+nmu1", b: "1.1", want: -1, src: srcConv},
	// 5.6.12.2: binary NMU, "+b followed by a number"
	{scheme: "deb", a: "2.3.4-3", b: "2.3.4-3+b1", want: -1, src: srcConv},
	{scheme: "deb", a: "2.3.4-3+b1", b: "2.3.4-3+b2", want: -1, src: srcConv},
	{scheme: "deb", a: "2.3.4-3+b2", b: "2.3.4-3+b10", want: -1, src: srcConv},
	{scheme: "deb", a: "2.3.4-3+b1", b: "2.3.4-4", want: -1, src: srcConv},
	{scheme: "deb", a: "2.3.4-3+b1", b: "2.3.4-3.1", want: -1, src: srcConv},
	{scheme: "deb", a: "1.0+b1", b: "1.0+nmu1", want: -1, src: srcConv},
	// 5.6.12.2: stable updates. "suppose Debian 10 released with a package
	// with version 1.4-5 ... the first update would have the version
	// 1.4-5+deb10u1. A subsequent update would have version 1.4-5+deb10u2."
	{scheme: "deb", a: "1.4-5", b: "1.4-5+deb10u1", want: -1, src: srcConv},
	{scheme: "deb", a: "1.4-5+deb10u1", b: "1.4-5+deb10u2", want: -1, src: srcConv},
	{scheme: "deb", a: "1.4-5+deb10u2", b: "1.4-6", want: -1, src: srcConv},
	{scheme: "deb", a: "1.4-5+deb10u9", b: "1.4-5+deb10u10", want: -1, src: srcConv},
	// "a stable update based on a 1.5-1 unstable package ... 1.5-1~deb10u1
	// and a subsequent update would have the version 1.5-1~deb10u2"
	{scheme: "deb", a: "1.5-1~deb10u1", b: "1.5-1~deb10u2", want: -1, src: srcConv},
	{scheme: "deb", a: "1.5-1~deb10u2", b: "1.5-1", want: -1, src: srcConv},
	// "If there were no unstable 1.5-1 package ... 1.5-0+deb10u1"
	{scheme: "deb", a: "1.5-0+deb10u1", b: "1.5-1", want: -1, src: srcConv},
	{scheme: "deb", a: "1.4-5+deb10u2", b: "1.5-0+deb10u1", want: -1, src: srcConv},
	// native packages: "1.4 ... 1.4+deb10u1 ... 1.4+deb10u2. These versions
	// are chosen to sort before 1.5 ... or 1.4+deb11u1"
	{scheme: "deb", a: "1.4", b: "1.4+deb10u1", want: -1, src: srcConv},
	{scheme: "deb", a: "1.4+deb10u1", b: "1.4+deb10u2", want: -1, src: srcConv},
	{scheme: "deb", a: "1.4+deb10u2", b: "1.5", want: -1, src: srcConv},
	{scheme: "deb", a: "1.4+deb10u2", b: "1.4+deb11u1", want: -1, src: srcConv},
	// backports: "~bpoNuX ... ensuring a backported version sorts earlier
	// than a stable update with the same upstream version" and the stacked
	// example 1.4-5+deb10u1~bpo9u1
	{scheme: "deb", a: "1.4-5~bpo9+1", b: "1.4-5", want: -1, src: srcConv},
	{scheme: "deb", a: "1.5-1~bpo10+1", b: "1.5-1~deb10u1", want: -1, src: srcConv},
	{scheme: "deb", a: "1.4-5+deb10u1~bpo9u1", b: "1.4-5+deb10u1", want: -1, src: srcConv},
	{scheme: "deb", a: "1.4-5", b: "1.4-5+deb10u1~bpo9u1", want: -1, src: srcConv},
	// the same rules on versions from real archives
	{scheme: "deb", a: "1.28.17-3", b: "1.28.17-3+deb12u1", want: -1, src: srcDistro},
	{scheme: "deb", a: "1.28.17-3~rc1", b: "1.28.17-3", want: -1, src: srcDistro},
	{scheme: "deb", a: "1.28.17-3", b: "1.28.17-3ubuntu1", want: -1, src: srcDistro},
	{scheme: "deb", a: "2.4.52-1ubuntu4.9", b: "2.4.52-1ubuntu4.10", want: -1, src: srcDistro},
	{scheme: "deb", a: "1.2.3-1ubuntu0.1", b: "1.2.3-1ubuntu1", want: -1, src: srcDistro},
	{scheme: "deb", a: "1:9.2p1-2+deb12u2", b: "1:9.2p1-2+deb12u3", want: -1, src: srcDistro},
	{scheme: "deb", a: "1:9.2p1-2+deb12u3", b: "1:9.6p1-3", want: -1, src: srcDistro},
	{scheme: "deb", a: "1:1.0:2-1", b: "1:1.0-1", want: 1, src: srcPolicy},

	// ---- rpm: rpm-version(7) ----
	// EXAMPLES: "123 ... Newer than 99, older than 321."
	{scheme: "rpm", a: "123", b: "99", want: 1, src: srcRPM},
	{scheme: "rpm", a: "123", b: "321", want: -1, src: srcRPM},
	// "1.0.1 ... Newer than 1.0, older than 1.0.2."
	{scheme: "rpm", a: "1.0.1", b: "1.0", want: 1, src: srcRPM},
	{scheme: "rpm", a: "1.0.1", b: "1.0.2", want: -1, src: srcRPM},
	// "2.60.1-1 ... Newer than 2.0 or 2.60, but older than 3.0."
	{scheme: "rpm", a: "2.60.1-1", b: "2.0", want: 1, src: srcRPM},
	{scheme: "rpm", a: "2.60.1-1", b: "2.60", want: 1, src: srcRPM},
	{scheme: "rpm", a: "2.60.1-1", b: "3.0", want: -1, src: srcRPM},
	// "1.0-5 ... newer than 1.0 or 1.0-1, older than 1.0.1."
	{scheme: "rpm", a: "1.0-5", b: "1.0", want: 1, src: srcRPM},
	{scheme: "rpm", a: "1.0-5", b: "1.0-1", want: 1, src: srcRPM},
	{scheme: "rpm", a: "1.0-5", b: "1.0.1", want: -1, src: srcRPM},
	// "5:3.0-1 ... Newer than for 6.0-1, or 4:6.0-1, older than 5:3.1-1."
	{scheme: "rpm", a: "5:3.0-1", b: "6.0-1", want: 1, src: srcRPM},
	{scheme: "rpm", a: "5:3.0-1", b: "4:6.0-1", want: 1, src: srcRPM},
	{scheme: "rpm", a: "5:3.0-1", b: "5:3.1-1", want: -1, src: srcRPM},
	// "1.0~beta2 ... Newer than 0.99 and 1.0~beta1, older than 1.0."
	{scheme: "rpm", a: "1.0~beta2", b: "0.99", want: 1, src: srcRPM},
	{scheme: "rpm", a: "1.0~beta2", b: "1.0~beta1", want: 1, src: srcRPM},
	{scheme: "rpm", a: "1.0~beta2", b: "1.0", want: -1, src: srcRPM},
	// "2.0^20250611 ... Newer than 2.0, older than 2.0.1."
	{scheme: "rpm", a: "2.0^20250611", b: "2.0", want: 1, src: srcRPM},
	{scheme: "rpm", a: "2.0^20250611", b: "2.0.1", want: -1, src: srcRPM},
	// Comparing: "An omitted EPOCH has an implicit value of zero."
	{scheme: "rpm", a: "0:1.0-1", b: "1.0-1", want: 0, src: srcRPM},
	// "abc123 ... is equal to abc0123, abc.123 and abc.000123"
	{scheme: "rpm", a: "abc123", b: "abc0123", want: 0, src: srcRPM},
	{scheme: "rpm", a: "abc123", b: "abc.123", want: 0, src: srcRPM},
	{scheme: "rpm", a: "abc123", b: "abc.000123", want: 0, src: srcRPM},
	// "0.0 is newer than 0 and 1.xyz is older than 1.0 but newer than 1"
	{scheme: "rpm", a: "0.0", b: "0", want: 1, src: srcRPM},
	{scheme: "rpm", a: "1.xyz", b: "1.0", want: -1, src: srcRPM},
	{scheme: "rpm", a: "1.xyz", b: "1", want: 1, src: srcRPM},
	// "1.0 is equal to 1+0 and 1+.+0"
	{scheme: "rpm", a: "1.0", b: "1+0", want: 0, src: srcRPM},
	{scheme: "rpm", a: "1.0", b: "1+.+0", want: 0, src: srcRPM},
	{scheme: "rpm", a: "1.0", b: "1_0", want: 0, src: srcRPM},
	// "2.0~beta1 is older than 2.0 or 2.0~rc1, and newer than 1.0"
	{scheme: "rpm", a: "2.0~beta1", b: "2.0", want: -1, src: srcRPM},
	{scheme: "rpm", a: "2.0~beta1", b: "2.0~rc1", want: -1, src: srcRPM},
	{scheme: "rpm", a: "2.0~beta1", b: "1.0", want: 1, src: srcRPM},
	// "2.0^150825 is newer than 2.0 but older than 2.0.1"
	{scheme: "rpm", a: "2.0^150825", b: "2.0", want: 1, src: srcRPM},
	{scheme: "rpm", a: "2.0^150825", b: "2.0.1", want: -1, src: srcRPM},
	// BUGS: "1.f is newer than 1c.f"
	{scheme: "rpm", a: "1.f", b: "1c.f", want: 1, src: srcRPMBugs},
	// "Numeric segments are compared numerically as integers with leading
	// zeros ignored"
	{scheme: "rpm", a: "1.010", b: "1.10", want: 0, src: srcRPM},
	{scheme: "rpm", a: "1.9", b: "1.10", want: -1, src: srcRPM},
	{scheme: "rpm", a: "1.0.20240101123456789012345", b: "1.0.20240101123456789012346", want: -1, src: srcRPM},
	// "Numeric segments are considered newer than alphabetic segments"
	{scheme: "rpm", a: "1.0.a", b: "1.0.1", want: -1, src: srcRPM},
	{scheme: "rpm", a: "1.0a", b: "1.0", want: 1, src: srcRPM},
	// tilde and caret together
	{scheme: "rpm", a: "1.0~rc1", b: "1.0^git1", want: -1, src: srcRPM},
	{scheme: "rpm", a: "1.0~rc1^git1", b: "1.0~rc1", want: 1, src: srcRPM},
	{scheme: "rpm", a: "1.0~rc1^git1", b: "1.0", want: -1, src: srcRPM},
	{scheme: "rpm", a: "1.0^git1", b: "1.0^git2", want: -1, src: srcRPM},
	{scheme: "rpm", a: "1.0~~", b: "1.0~", want: -1, src: srcRPM},
	{scheme: "rpm", a: "1.0-1~rc1", b: "1.0-1", want: -1, src: srcRPM},
	// "if eg. the epochs differ, the rest of the EVR is not considered"
	{scheme: "rpm", a: "2:1.0-1", b: "1:9.0-1", want: 1, src: srcRPM},
	{scheme: "rpm", a: "1:1.0", b: "1.0-1", want: 1, src: srcRPM},
	// the same rules on versions from real repositories
	{scheme: "rpm", a: "1.28.7-17.el9", b: "1.28.7-17.el9_4", want: -1, src: srcDistro},
	{scheme: "rpm", a: "1.28.7-17.el9_4.1", b: "1.28.7-17.el9_4", want: 1, src: srcDistro},
	{scheme: "rpm", a: "1.28.7-9.el9", b: "1.28.7-17.el9", want: -1, src: srcDistro},
	{scheme: "rpm", a: "1:3.0.7-24.el9", b: "1:3.0.7-25.el9_3", want: -1, src: srcDistro},
	{scheme: "rpm", a: "8.7p1-38.el9", b: "8.7p1-38.el9_4.4", want: -1, src: srcDistro},

	// ---- apk: apk-package(5) and APKBUILD(5) ----
	// "The list of valid suffixes (and their sorting order) is: alpha, beta,
	// pre, rc, <no suffix>, cvs, svn, git, hg, p."
	{scheme: "apk", a: "1.0_alpha", b: "1.0_beta", want: -1, src: srcAPK},
	{scheme: "apk", a: "1.0_beta", b: "1.0_pre", want: -1, src: srcAPK},
	{scheme: "apk", a: "1.0_pre", b: "1.0_rc", want: -1, src: srcAPK},
	{scheme: "apk", a: "1.0_rc", b: "1.0", want: -1, src: srcAPK},
	{scheme: "apk", a: "1.0", b: "1.0_cvs", want: -1, src: srcAPK},
	{scheme: "apk", a: "1.0_cvs", b: "1.0_svn", want: -1, src: srcAPK},
	{scheme: "apk", a: "1.0_svn", b: "1.0_git", want: -1, src: srcAPK},
	{scheme: "apk", a: "1.0_git", b: "1.0_hg", want: -1, src: srcAPK},
	{scheme: "apk", a: "1.0_hg", b: "1.0_p", want: -1, src: srcAPK},
	{scheme: "apk", a: "1.0_alpha", b: "1.0_p", want: -1, src: srcAPK},
	// APKBUILD(5): a pre-release suffix "is considered to be earlier than
	// the version without this suffix", a post-release one later
	{scheme: "apk", a: "1.24.0_rc1-r0", b: "1.24.0-r0", want: -1, src: srcAPKBUILD},
	{scheme: "apk", a: "1.24.0_p1-r0", b: "1.24.0-r0", want: 1, src: srcAPKBUILD},
	{scheme: "apk", a: "1.0_git20240101", b: "1.0_git20231231", want: 1, src: srcAPKBUILD},
	// "_suffix{number}": the number
	{scheme: "apk", a: "1.0_rc1", b: "1.0_rc2", want: -1, src: srcAPK},
	{scheme: "apk", a: "1.0_rc2", b: "1.0_rc10", want: -1, src: srcAPK},
	{scheme: "apk", a: "1.0_rc", b: "1.0_rc1", want: -1, src: srcAPK},
	{scheme: "apk", a: "1.0_p", b: "1.0_p0", want: -1, src: srcAPK},
	{scheme: "apk", a: "1.0_alpha1", b: "1.0_alpha01", want: 0, src: srcAPK},
	// "one or more _suffix{number} components can follow"
	{scheme: "apk", a: "1.0_rc1", b: "1.0_rc1_p1", want: -1, src: srcAPK},
	{scheme: "apk", a: "1.0_rc1_p1", b: "1.0_rc2", want: -1, src: srcAPK},
	{scheme: "apk", a: "1.0_p1_rc1", b: "1.0_p1", want: -1, src: srcAPK},
	{scheme: "apk", a: "1.0_p1", b: "1.0_p1_git1", want: -1, src: srcAPK},
	{scheme: "apk", a: "1.0_rc1", b: "1.0_rc_p1", want: -1, src: srcAPK},
	// "number{.number}..."
	{scheme: "apk", a: "1.9.0-r0", b: "1.10.0-r0", want: -1, src: srcAPK},
	{scheme: "apk", a: "1.0", b: "1.0.0", want: -1, src: srcAPK},
	{scheme: "apk", a: "1", b: "1.0", want: -1, src: srcAPK},
	{scheme: "apk", a: "1.2.3", b: "1.2.3.0", want: -1, src: srcAPK},
	{scheme: "apk", a: "01", b: "1", want: 0, src: srcAPK},
	{scheme: "apk", a: "10", b: "9", want: 1, src: srcAPK},
	{scheme: "apk", a: "1.01", b: "1.1", want: -1, src: srcAPK},
	{scheme: "apk", a: "1.09", b: "1.1", want: -1, src: srcAPK},
	{scheme: "apk", a: "1.01", b: "1.001", want: 1, src: srcAPK},
	{scheme: "apk", a: "1.20", b: "1.2", want: 1, src: srcAPK},
	{scheme: "apk", a: "1.0", b: "1.00", want: -1, src: srcAPK, apk3: true},
	{scheme: "apk", a: "1.00", b: "1.0.1", want: 1, src: srcAPK, apk3: true},
	// "{letter}": "a single lower case letter", APKBUILD(5): "such as 1.5a,
	// 1.5b, 1.5c"
	{scheme: "apk", a: "1.5a", b: "1.5b", want: -1, src: srcAPKBUILD},
	{scheme: "apk", a: "1.5b", b: "1.5c", want: -1, src: srcAPKBUILD},
	{scheme: "apk", a: "1.5", b: "1.5a", want: -1, src: srcAPKBUILD},
	{scheme: "apk", a: "1.5a", b: "1.5.1", want: -1, src: srcAPKBUILD},
	{scheme: "apk", a: "1.5a", b: "1.5_p1", want: 1, src: srcAPKBUILD},
	{scheme: "apk", a: "1.5a_rc1", b: "1.5a", want: -1, src: srcAPKBUILD},
	{scheme: "apk", a: "1.5a_rc1", b: "1.5", want: 1, src: srcAPKBUILD},
	{scheme: "apk", a: "1.1.1w-r1", b: "1.1.1x-r0", want: -1, src: srcAPKBUILD},
	// "{-r#}": the build revision
	{scheme: "apk", a: "1.24.0-r15", b: "1.24.0-r16", want: -1, src: srcAPK},
	{scheme: "apk", a: "1.0-r9", b: "1.0-r10", want: -1, src: srcAPK},
	{scheme: "apk", a: "1.0", b: "1.0-r0", want: -1, src: srcAPK},
	{scheme: "apk", a: "1.0-r1", b: "1.0-r01", want: 0, src: srcAPK},
	{scheme: "apk", a: "1.0-r5", b: "1.0.1-r0", want: -1, src: srcAPK},
	{scheme: "apk", a: "1.0_rc1-r5", b: "1.0-r0", want: -1, src: srcAPK},
	{scheme: "apk", a: "1.0-r100", b: "1.0_p1", want: -1, src: srcAPK},
	{scheme: "apk", a: "1.0-r100", b: "1.0a", want: -1, src: srcAPK},
	// "{~hash}": apk-tools 3 only
	{scheme: "apk", a: "1.0~abc", b: "1.0", want: 1, src: srcAPK, apk3: true},
	{scheme: "apk", a: "1.0~abc", b: "1.0~abd", want: -1, src: srcAPK, apk3: true},
	{scheme: "apk", a: "1.0~ab", b: "1.0~abc", want: -1, src: srcAPK, apk3: true},
	{scheme: "apk", a: "1.0~abc", b: "1.0-r0", want: 1, src: srcAPK, apk3: true},
	{scheme: "apk", a: "1.0~abc", b: "1.0_p1", want: -1, src: srcAPK, apk3: true},
	{scheme: "apk", a: "1.0~abc-r1", b: "1.0~abc-r2", want: -1, src: srcAPK, apk3: true},
	{scheme: "apk", a: "1.0_p1~abc", b: "1.0_p1", want: 1, src: srcAPK, apk3: true},

	// ---- generic: the rule in generic.go ----
	{scheme: "generic", a: "1.20.0", b: "1.20.1", want: -1, src: srcGeneric},
	{scheme: "generic", a: "1.20", b: "1.20.0", want: 0, src: srcGeneric},
	{scheme: "generic", a: "1.20", b: "1.20.1", want: -1, src: srcGeneric},
	{scheme: "generic", a: "1.9.9", b: "1.10.0", want: -1, src: srcGeneric},
	{scheme: "generic", a: "0.6.18", b: "1.20.0", want: -1, src: srcGeneric},
	{scheme: "generic", a: "1.02", b: "1.2", want: 0, src: srcGeneric},
	{scheme: "generic", a: "2", b: "10", want: -1, src: srcGeneric},
	{scheme: "generic", a: "9.2", b: "9.2p1", want: -1, src: srcGeneric},
	{scheme: "generic", a: "9.2p1", b: "9.2p2", want: -1, src: srcGeneric},
	{scheme: "generic", a: "9.2p2", b: "9.2p10", want: -1, src: srcGeneric},
	{scheme: "generic", a: "9.2p1", b: "9.3", want: -1, src: srcGeneric},
	{scheme: "generic", a: "9.2p1", b: "9.3p1", want: -1, src: srcGeneric},
	{scheme: "generic", a: "8.5p1", b: "9.6p1", want: -1, src: srcGeneric},
	{scheme: "generic", a: "9.6p1", b: "9.8p1", want: -1, src: srcGeneric},
	{scheme: "generic", a: "9.2p", b: "9.2p0", want: 0, src: srcGeneric},
	{scheme: "generic", a: "9.2P1", b: "9.2p1", want: 0, src: srcGeneric},
	{scheme: "generic", a: "1.1.1", b: "1.1.1a", want: -1, src: srcGeneric},
	{scheme: "generic", a: "1.1.1a", b: "1.1.1w", want: -1, src: srcGeneric},
	{scheme: "generic", a: "1.1.1w", b: "1.1.2", want: -1, src: srcGeneric},
	{scheme: "generic", a: "2.4.0rc1", b: "2.4.0", want: -1, src: srcGeneric},
	{scheme: "generic", a: "2.4.0rc1", b: "2.4.0rc2", want: -1, src: srcGeneric},
	{scheme: "generic", a: "2.4.0beta3", b: "2.4.0rc1", want: -1, src: srcGeneric},
	{scheme: "generic", a: "2.4.0alpha", b: "2.4.0beta", want: -1, src: srcGeneric},
	{scheme: "generic", a: "2.4.0dev", b: "2.4.0alpha", want: -1, src: srcGeneric},
	{scheme: "generic", a: "2.4.0pre1", b: "2.4.0rc1", want: -1, src: srcGeneric},
	{scheme: "generic", a: "2.4.0RC1", b: "2.4.0", want: -1, src: srcGeneric},
	{scheme: "generic", a: "2.4.0", b: "2.4.0p1", want: -1, src: srcGeneric},
	{scheme: "generic", a: "2.3.9", b: "2.4.0rc1", want: -1, src: srcGeneric},
	{scheme: "generic", a: "2.4", b: "2.4.0rc1", want: 1, src: srcGeneric},
	{scheme: "generic", a: "1.0.20240101123456789012345", b: "1.0.20240101123456789012346", want: -1, src: srcGeneric},
	// the numbers are compared before the tag
	{scheme: "generic", a: "6.6p1", b: "6.6.1p1", want: -1, src: srcGeneric},
	{scheme: "generic", a: "6.6p1", b: "6.6.0p1", want: 0, src: srcGeneric},
	{scheme: "generic", a: "9.2p2", b: "9.2.1p1", want: -1, src: srcGeneric},
	{scheme: "generic", a: "1.0w", b: "1.0.1", want: -1, src: srcGeneric},
}

func TestCompareTable(t *testing.T) {
	counts := map[string]int{}
	for _, c := range cases {
		counts[c.scheme]++
		got, err := Compare(c.scheme, c.a, c.b)
		if err != nil {
			t.Errorf("%s: Compare(%q, %q): %v (%s)", c.scheme, c.a, c.b, err, c.src)
			continue
		}
		if got != c.want {
			t.Errorf("%s: Compare(%q, %q) = %d, want %d (%s)", c.scheme, c.a, c.b, got, c.want, c.src)
		}
		// The reverse comparison must be the mirror image.
		rev, err := Compare(c.scheme, c.b, c.a)
		if err != nil || rev != -c.want {
			t.Errorf("%s: Compare(%q, %q) = %d, %v, want %d (reverse of the case above)", c.scheme, c.b, c.a, rev, err, -c.want)
		}
		// Every version equals itself.
		for _, v := range []string{c.a, c.b} {
			if self, err := Compare(c.scheme, v, v); err != nil || self != 0 {
				t.Errorf("%s: Compare(%q, %q) = %d, %v, want 0", c.scheme, v, v, self, err)
			}
		}
	}
	// The task asks for at least 60 cases from the three published formats.
	if n := counts["deb"] + counts["rpm"] + counts["apk"]; n < 60 {
		t.Errorf("only %d deb, rpm and apk cases, want at least 60", n)
	}
	for _, scheme := range Schemes() {
		if counts[scheme] < 15 {
			t.Errorf("scheme %s has only %d cases", scheme, counts[scheme])
		}
	}
	t.Logf("cases: deb %d, rpm %d, apk %d, generic %d", counts["deb"], counts["rpm"], counts["apk"], counts["generic"])
}

// chains lists versions in strictly ascending order. Every pair is checked,
// which also checks that the order is transitive over each chain.
var chains = []struct {
	scheme   string
	apk3     bool
	versions []string
}{
	{scheme: "deb", versions: []string{
		"1.0~~", "1.0~~a", "1.0~", "1.0", "1.0-0+b1", "1.0-1~bpo12+1", "1.0-1~deb12u1", "1.0-1",
		"1.0-1ubuntu1", "1.0-1+b1", "1.0-1+deb12u1", "1.0-1+deb12u2", "1.0-1.1", "1.0-2", "1.0-10",
		"1.0a", "1.0+nmu1", "1.0+really0.9-1", "1.0.1", "1.1~rc1", "1.1", "1.10", "2", "1:0.1", "2:0.0.1",
	}},
	{scheme: "rpm", versions: []string{
		"0.99", "1.0~~", "1.0~alpha1", "1.0~beta1", "1.0~beta2", "1.0~rc1", "1.0~rc1^git1", "1.0",
		"1.0-1", "1.0-1.el9", "1.0-1.el9_4", "1.0-1.el9_4.1", "1.0-2", "1.0-10", "1.0^20250611", "1.0^20250611.1",
		"1.0a", "1.0.1", "1.0.2", "1.1", "1.10", "2.0", "1:0.1", "2:0.0.1-1",
	}},
	{scheme: "apk", versions: []string{
		"0.9", "1.0_alpha", "1.0_alpha1", "1.0_alpha2", "1.0_beta", "1.0_pre", "1.0_rc", "1.0_rc1",
		"1.0_rc1_p1", "1.0_rc2", "1.0", "1.0-r0", "1.0-r1", "1.0-r10", "1.0_cvs", "1.0_svn", "1.0_git",
		"1.0_git20240101", "1.0_hg", "1.0_p", "1.0_p0", "1.0_p1", "1.0_p1-r0", "1.0_p1_git1", "1.0_p2",
		"1.0a", "1.0a-r1", "1.0b", "1.0.0", "1.0.1", "1.1", "1.9", "1.10", "2",
	}},
	{scheme: "apk", apk3: true, versions: []string{
		"1.0_rc1", "1.0", "1.0-r5", "1.0~0a1b", "1.0~0a1b-r1", "1.0~0a1c", "1.0_p1", "1.0_p1~0a1b", "1.0a",
	}},
	{scheme: "generic", versions: []string{
		"0.6.18", "1.0dev", "1.0alpha1", "1.0beta1", "1.0pre1", "1.0rc1", "1.0rc2", "1.0", "1.0a", "1.0p1",
		"1.0p2", "1.0w", "1.0.1", "1.1", "1.9", "1.10", "1.20.0rc1", "1.20", "1.20.1", "2", "9.2", "9.2p1", "10",
	}},
}

func TestCompareChains(t *testing.T) {
	for _, chain := range chains {
		for i, a := range chain.versions {
			for j, b := range chain.versions {
				want := 0
				if i < j {
					want = -1
				} else if i > j {
					want = 1
				}
				got, err := Compare(chain.scheme, a, b)
				if err != nil || got != want {
					t.Errorf("%s: Compare(%q, %q) = %d, %v, want %d", chain.scheme, a, b, got, err, want)
				}
			}
		}
	}
}

var invalid = map[string][]string{
	"deb": {
		"", " ", "1.0 ", " 1.0", "1.0-", ":1.0", "x:1.0", "1.0:2", "1:", "-1", "1_0", "1.0-1_2", "1.0-a:b",
		"1.0/2", "1.0\n", "1.0\x00", "1.0é", "1.0-1!", "-", "1:-1",
	},
	"rpm": {
		"", " ", "1.0 ", ":1.0", "x:1.0", "1.0-", "-1", "1.0-1-2", "1:", "1.0:2-1:3", "1.1.α", "1.0/1", "1.0-1 ",
		"1.0\n", "1.0-1:2", "1:2:3",
	},
	"apk": {
		"", " ", "1.0 ", "a", ".1", "1.", "1..0", "1.0ab", "1a.0", "1.0A", "1.0_foo", "1.0_RC1", "1.0_", "1.0_rc1a",
		"1.0-1", "1.0-r", "1.0-r0-r1", "1.0~", "1.0~xyz", "1.0~ABC", "1.0~abc~def", "1.0-r1~abc", "1.0+1", "1:1.0",
		"1.0.a", "1.0-r1_p1", "v1.0",
	},
	"generic": {
		"", " ", "1.0 ", "v1.0", "1.", ".1", "1..0", "a", "a.1", "1.0-rc1", "1.0_1", "1.0+1", "1.0~rc1", "1:1.0",
		"1.0p1a", "1.0/2", "1.0\n", "1.0é", "1a.2", "1.0rc1.2", "1.0p1.", "1.0.p1",
	},
}

func TestInvalidVersions(t *testing.T) {
	for scheme, list := range invalid {
		for _, v := range list {
			for _, pair := range [][2]string{{v, "1.0"}, {"1.0", v}, {v, v}} {
				got, err := Compare(scheme, pair[0], pair[1])
				if !errors.Is(err, ErrInvalidVersion) {
					t.Errorf("%s: Compare(%q, %q) = %d, %v, want ErrInvalidVersion", scheme, pair[0], pair[1], got, err)
				}
				if got != 0 {
					t.Errorf("%s: Compare(%q, %q) returned %d together with an error", scheme, pair[0], pair[1], got)
				}
			}
		}
	}
}

func TestVersionLengthLimit(t *testing.T) {
	long := "1." + strings.Repeat("1", MaxVersionLen)
	for _, scheme := range Schemes() {
		if _, err := Compare(scheme, long, "1.0"); !errors.Is(err, ErrInvalidVersion) {
			t.Errorf("%s: a %d byte version: got %v, want ErrInvalidVersion", scheme, len(long), err)
		}
		ok := strings.Repeat("1", MaxVersionLen)
		if got, err := Compare(scheme, ok, ok); err != nil || got != 0 {
			t.Errorf("%s: a %d byte version: got %d, %v", scheme, len(ok), got, err)
		}
	}
}

func TestUnknownScheme(t *testing.T) {
	for _, scheme := range []string{"", "semver", "DEB", "dpkg", "pep440"} {
		got, err := Compare(scheme, "1.0", "1.1")
		if !errors.Is(err, ErrUnknownScheme) {
			t.Errorf("Compare(%q): got %v, want ErrUnknownScheme", scheme, err)
		}
		if errors.Is(err, ErrInvalidVersion) {
			t.Errorf("Compare(%q): an unknown scheme must not look like an invalid version", scheme)
		}
		if got != 0 {
			t.Errorf("Compare(%q) returned %d together with an error", scheme, got)
		}
	}
}

func TestSchemes(t *testing.T) {
	want := []string{model.SchemeDeb, model.SchemeRPM, model.SchemeAPK, model.SchemeGeneric}
	got := Schemes()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("Schemes() = %v, want %v", got, want)
	}
	for _, s := range got {
		if _, err := Compare(s, "1.0", "1.1"); err != nil {
			t.Errorf("scheme %s is listed and does not compare: %v", s, err)
		}
	}
	// Every ecosystem a row can name maps to a scheme this package accepts.
	for _, e := range []model.Ecosystem{model.EcosystemDeb, model.EcosystemRPM, model.EcosystemAPK, model.EcosystemProduct} {
		if _, err := Compare(e.Scheme(), "1.0", "1.1"); err != nil {
			t.Errorf("ecosystem %s uses scheme %q, which does not compare: %v", e, e.Scheme(), err)
		}
	}
}

// Compare has no state, so the result for a pair never depends on what was
// compared before. This test also holds the order to be total and
// antisymmetric over a generated set of valid versions.
func TestGeneratedPairsAreConsistent(t *testing.T) {
	for _, scheme := range Schemes() {
		g := newGenerator(scheme, 1)
		var versions []string
		for len(versions) < 120 {
			versions = append(versions, g.version())
		}
		for _, a := range versions {
			for _, b := range versions {
				ab, err1 := Compare(scheme, a, b)
				ba, err2 := Compare(scheme, b, a)
				if err1 != nil || err2 != nil {
					t.Fatalf("%s: generated version rejected: %q, %q: %v %v", scheme, a, b, err1, err2)
				}
				if ab != -ba {
					t.Errorf("%s: Compare(%q, %q) = %d but the reverse is %d", scheme, a, b, ab, ba)
				}
			}
		}
		// Transitivity: a < b and b < c implies a < c. apk and deb, rpm,
		// generic all define total orders.
		for i := 0; i < len(versions); i += 3 {
			for j := 1; j < len(versions); j += 5 {
				for k := 2; k < len(versions); k += 7 {
					a, b, c := versions[i], versions[j], versions[k]
					ab, _ := Compare(scheme, a, b)
					bc, _ := Compare(scheme, b, c)
					ac, _ := Compare(scheme, a, c)
					if ab <= 0 && bc <= 0 && ac > 0 {
						t.Errorf("%s: %q <= %q <= %q but Compare(first, last) = %d", scheme, a, b, c, ac)
					}
				}
			}
		}
	}
}

func TestLaterMinor(t *testing.T) {
	for _, c := range []struct {
		release, version string
		want             bool
	}{
		{"9.4", "0:8.7p1-43.el9_5.2", true},
		{"9.4", "8.7p1-38.el9_4.1", false},
		{"9.4", "8.7p1-30.el9_2", false},
		{"9.4", "8.7p1-44.el9", false},
		{"9.4", "8.7p1-43.el9_10", true},
		{"9.10", "8.7p1-43.el9_9", false},
		{"9.4", "8.7p1-43.el8_10", false}, // another major release
		{"9", "8.7p1-43.el9_5", false},
		{"8.6", "1:18.20.4-1.module+el8.10.0+22195+c221878e", true},
		{"8.10", "1:18.20.4-1.module+el8.10.0+22195+c221878e", false},
		{"8.6", "4.18.0-372.91.1.el8_6.x86_64", false},
		{"8.6", "1.0-1.el8_10.x86_64", true},
		{"8.6", "1.0-1.rhel8_10", false},
		{"9.x", "1.0-1.el9_5", false},
		{"9.4", "", false},
	} {
		if got := LaterMinor(c.release, c.version); got != c.want {
			t.Errorf("LaterMinor(%q, %q) = %v", c.release, c.version, got)
		}
	}
}
