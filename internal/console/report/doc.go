// Package report makes the reports of the console (CONSOLE.md section 13,
// docs/research/reporting.md sections 4 and 5).
//
// A report is a frozen answer. collect.go and its neighbours read the data of a
// report once, from one snapshot of the store, into a frozen.Document. The
// document is stored with its digest, and every file is made from it: the
// package page turns it into sections and sentences, htmlout and pdfout draw
// these, and lists writes CSV and XLSX. So two formats of one report cannot
// show different numbers, and a format that is asked for later says what the
// others said.
//
// The evidence pack is the exception: it holds every row of a period, so
// evidence.go writes it row by row from the same kind of snapshot.
//
//	service.go   the methods that pages and API call
//	library.go   templates, brands, plans and settings
//	worker.go    makes queued and planned reports, removes old ones
package report
