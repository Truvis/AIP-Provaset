// Package rows reads the bundle files of the content index (docs/SPEC.md
// section 7.1) and decides them for one host (section 5.1).
//
// A bundle holds facts that code took from one public feed: which versions of
// which packages of one distribution release have which CVE, the titles and
// severities of CVEs, and the catalogue of known exploited ones. The scanner
// has no opinion of its own about them. It compares versions.
//
// The package has three parts:
//
//   - Reading. Unpack takes the compressed bytes of a file whose digest was
//     already checked and never unpacks more than the index allows. Parse
//     turns the text into a File. A bad line costs one package, which is
//     named. A bad file is an error, and the caller keeps an older copy.
//   - Data puts the files of one content set together and answers questions
//     by distribution, release and package. It is read-only once it is built,
//     so that several targets can use it at the same time.
//   - Data.Host decides one host. It looks up the packages the host has, and
//     nothing else, so its cost does not depend on how many CVEs are loaded.
//
// What the package never does: say "not affected" or nothing at all about
// something it could not check. A package whose line was skipped, whose
// version cannot be compared or whose module stream is not known is in
// HostResult.NotChecked, and a release without a file has no Files.
//
// rows does no I/O. It imports model, vercmp and kernels and nothing else from
// provaset.
package rows
