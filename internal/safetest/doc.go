// Package safetest asks a service a harmless question from outside and compares
// the answer with what a detection says about flawed ones (docs/SAFE_TESTS.md).
//
// Every question is one of a closed list, and each is harmless by the way it is
// built and not by the care of an author:
//
//   - The bytes that go out are written here. Content chooses a question by name,
//     a page from a list of three, and says which answers matter. No text of
//     content is ever sent.
//   - A question ends before a login, a session, a transaction or a key exchange
//     begins. No question sends a name of an account, a password, a file, a
//     command or anything longer than a usual client sends.
//   - MaxSent and MaxRead are held by the connection itself (wire.go), so a
//     mistake in a question or a hostile server cannot pass them.
//   - Devices are left in peace: one connection at a time, a pause between two,
//     a few in ten minutes, never a second try, and nothing more after a device
//     that did not answer (gate.go). A service that answered and is gone at the
//     next question is reported, because a question may have been too much for it.
//   - Nothing is asked unless a rule switches it on for the network or the tag of
//     the device, and never on a device that is marked careful, industrial or
//     medical (rules.go).
//
// What an answer can say:
//
//	seen               the answers of a flawed service
//	not_seen           other answers. This proves nothing
//	service_repaired   an answer that decides, by the words of the vendor or the
//	                   source code. It is about this one service and never takes a
//	                   finding away
//	no_answer          nothing that can be used
//	not_asked          nothing was sent
//
// A finding has the verdict exposed only when all answers behind it are behaviour
// (what the service offers or allows) and a vendor or the source code says that
// this behaviour is the flaw. A version that a service announces gives potential,
// because distributions repair without changing it. So do answers of two connections,
// because a load balancer can lead them to two servers.
//
// Text of a service is hostile. Lists are cut and cleaned, a version is taken only
// when it looks like one, and no other text of a page leaves this package.
package safetest
