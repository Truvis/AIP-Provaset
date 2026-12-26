// Package demo has a stand-in for every service of the console, filled with
// the sample estates of the design: no user yet, no machine, 3, 41 and 500
// machines. Pages can be built, looked at and tested with it before a service
// exists, and later without a machine, a key or a database.
//
// Nothing here is part of the product. The provaset binary does not contain
// this package, which a test checks, so no configuration can switch it on.
// The command provaset/internal/tools/consoledemo runs it, on a loopback
// address only, and every page then says that it shows sample data.
//
// The stand-ins follow the rules of the interfaces in internal/console/core:
// roles, fields of errors, order and paging of lists. They keep everything in
// memory, decide no verdict and look at no machine. Every visitor gets an
// estate of its own, so that tests do not disturb each other. The clock stands
// still on 25 December 2026, 07:40 UTC, the moment of the design. Work that
// takes time, such as a scan, goes on in real time and is quick.
//
// Machines, people and dates are invented. The verdicts were computed by
// "provaset eval" from the detections in content/detections on invented facts,
// and the version data of the large estate are real rows of the feeds. The
// files in sample/ were written once from the generator of the design.
package demo
