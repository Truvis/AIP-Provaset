// Package console puts the web console together: it reads the configuration,
// opens the database, builds the services in the right order and runs them
// until it is told to stop. It decides nothing about machines, scans or users.
//
//	config.go     the configuration file and its rules
//	check.go      what the files and directories it names must look like
//	console.go    New and Run: start, run, orderly end
//	wire.go       who gets what: the only place where the parts meet
//	tls.go        the certificate
//	admin.go      the subcommands that are not the server
//
// docs/CONSOLE.md is the contract, docs/CONSOLE_API.md describes the parts.
package console
