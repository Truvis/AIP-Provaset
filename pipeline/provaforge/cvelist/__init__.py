"""One reader for the CVE List: rows about Windows and about network systems.

The vendors write into their own records which version ends a flaw. This
package reads those records from one archive of the whole list and writes rows
in the form of SPEC section 7.1, format 1.2 (docs/PLATFORMS.md sections 2.4 and
4.2).

It is not a part of "provaforge bundle" and nothing here can put a file where
a scanner finds it: write.py refuses a directory that belongs to the content or
holds an index. Its files become content only when a release takes them, with
the gate and the approval of docs/COVERAGE.md section 1, and that step does not
exist yet.
"""
